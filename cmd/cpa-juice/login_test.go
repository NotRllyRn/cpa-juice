package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestAuthLoginStartAndPollFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"key_oauth_1","name":"oauth-wallet","prefix":"ms_live_oaut"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3.0,"balance_usd":3.0,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	authDir := t.TempDir()
	var listed []pluginapi.HostAuthFileEntry
	app := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":`+mustMarshal(t, listed)+`}`), dst)
		}
		return nil
	})
	defer app.stop()

	_ = callApp(t, app, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})

	// 1. StartLogin returns root-relative fragment URL and 64-hex state.
	startEnv := callApp(t, app, pluginabi.MethodAuthLoginStart, pluginapi.AuthLoginStartRequest{
		Provider: "juice",
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	if !startEnv.OK {
		t.Fatalf("login_start failed: %+v", startEnv.Error)
	}
	var startResp pluginapi.AuthLoginStartResponse
	if err := json.Unmarshal(startEnv.Result, &startResp); err != nil {
		t.Fatalf("decode startResp: %v", err)
	}
	if !loginStatePattern.MatchString(startResp.State) {
		t.Fatalf("unexpected state format: %q", startResp.State)
	}
	if startResp.URL != "/v0/resource/plugins/cpa-juice/status#login="+startResp.State {
		t.Fatalf("unexpected login URL: %q", startResp.URL)
	}

	// 2. Poll before callback returns pending.
	pollEnv := callApp(t, app, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: "juice",
		State:    startResp.State,
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	if !pollEnv.OK {
		t.Fatalf("login_poll failed: %+v", pollEnv.Error)
	}
	var pollResp pluginapi.AuthLoginPollResponse
	_ = json.Unmarshal(pollEnv.Result, &pollResp)
	if pollResp.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("expected pending before callback, got %+v", pollResp)
	}

	// 3. Write callback file (simulating CPA's POST /v0/management/oauth-callback).
	cbPath := app.oauthCallbackFilePath(authDir, startResp.State)
	cbPayload := mustMarshal(t, map[string]string{
		"code":  `{"api_key":"ms_live_oauth_valid_key_1234","label":"My OAuth Key"}`,
		"state": startResp.State,
	})
	if err := os.WriteFile(cbPath, []byte(cbPayload), 0o600); err != nil {
		t.Fatalf("write callback file: %v", err)
	}

	// 4. Poll completes with AuthLoginStatusSuccess, deletes callback file, and keeps ProxyURL empty.
	pollEnv2 := callApp(t, app, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: "juice",
		State:    startResp.State,
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	if !pollEnv2.OK {
		t.Fatalf("login_poll2 failed: %+v", pollEnv2.Error)
	}
	var pollResp2 pluginapi.AuthLoginPollResponse
	_ = json.Unmarshal(pollEnv2.Result, &pollResp2)
	if pollResp2.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("expected success, got %+v", pollResp2)
	}
	if _, err := os.Stat(cbPath); !os.IsNotExist(err) {
		t.Fatalf("callback file was not deleted after poll: err=%v", err)
	}
	if pollResp2.Auth.ProxyURL != "" {
		t.Fatalf("expected empty Auth.ProxyURL so CPA controls session proxy, got %q", pollResp2.Auth.ProxyURL)
	}
	if pollResp2.Auth.Label != "My OAuth Key" {
		t.Fatalf("unexpected label: %q", pollResp2.Auth.Label)
	}
	if _, hasSecret := pollResp2.Auth.Metadata["api_key"]; hasSecret {
		t.Fatalf("api_key leaked into Auth.Metadata")
	}

	// 5. Repeat/concurrent poll returns consistent Success (not expired/error).
	pollEnv3 := callApp(t, app, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: "juice",
		State:    startResp.State,
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	var pollResp3 pluginapi.AuthLoginPollResponse
	_ = json.Unmarshal(pollEnv3.Result, &pollResp3)
	if pollResp3.Status != pluginapi.AuthLoginStatusSuccess || pollResp3.Auth.FileName != pollResp2.Auth.FileName {
		t.Fatalf("repeat poll did not return consistent success: %+v", pollResp3)
	}

	// 6. Duplicate key via a second OAuth session returns AuthLoginStatusError instead of overwriting.
	if err := os.WriteFile(filepath.Join(authDir, pollResp2.Auth.FileName), pollResp2.Auth.StorageJSON, 0o600); err != nil {
		t.Fatalf("write existing auth file: %v", err)
	}
	startEnvDup := callApp(t, app, pluginabi.MethodAuthLoginStart, pluginapi.AuthLoginStartRequest{
		Provider: "juice",
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	var startDup pluginapi.AuthLoginStartResponse
	_ = json.Unmarshal(startEnvDup.Result, &startDup)
	cbDup := app.oauthCallbackFilePath(authDir, startDup.State)
	_ = os.WriteFile(cbDup, []byte(mustMarshal(t, map[string]string{
		"code":  "ms_live_oauth_valid_key_1234",
		"state": startDup.State,
	})), 0o600)
	pollDupEnv := callApp(t, app, pluginabi.MethodAuthLoginPoll, pluginapi.AuthLoginPollRequest{
		Provider: "juice",
		State:    startDup.State,
		Host:     pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	var pollDup pluginapi.AuthLoginPollResponse
	_ = json.Unmarshal(pollDupEnv.Result, &pollDup)
	if pollDup.Status != pluginapi.AuthLoginStatusError || !strings.Contains(pollDup.Message, "already registered") {
		t.Fatalf("expected duplicate error, got %+v", pollDup)
	}
}

func TestBuildQuotaResponseSemantics(t *testing.T) {
	now := time.Now()
	// 1. Healthy pay-as-you-go with 1 design left: short description, no unit on Designs Left, slots free.
	q1 := buildQuotaResponse(juice.AccountState{
		AuthID:                "a.json",
		Enabled:               true,
		State:                 juice.StateAvailable,
		BalanceUSD:            1.18,
		AvailableUSD:          1.18,
		DesignsLeft:           1,
		EstimatedPerDesignUSD: 0.91,
		ActiveJobs:            0,
		MaxActiveJobs:         12,
		LastCheckedAt:         now,
	})
	if q1.Subscription.TierName != "Pay-As-You-Go" {
		t.Fatalf("unexpected tier: %+v", q1.Subscription)
	}
	if len(q1.Summary) != 2 || q1.Summary[1].Unit != "" {
		t.Fatalf("expected 2 summary metrics without unit on designs_left, got %+v", q1.Summary)
	}
	if len(q1.Groups) != 2 {
		t.Fatalf("expected 2 groups, got %+v", q1.Groups)
	}
	if desc := q1.Groups[0].Buckets[0].Description; len(desc) > 32 || !strings.Contains(desc, "1 design") {
		t.Fatalf("unexpected credits description (%d chars): %q", len(desc), desc)
	}
	if desc := q1.Groups[1].Buckets[0].Description; desc != "12 / 12 slots free" {
		t.Fatalf("unexpected concurrency description: %q", desc)
	}

	// 2. Exhausted dust ($0.10 available, 0 designs left) MUST show 0% remaining, NOT 100%!
	qDust := buildQuotaResponse(juice.AccountState{
		AuthID:                "dust.json",
		Enabled:               true,
		State:                 juice.StateExhausted,
		BalanceUSD:            0.10,
		AvailableUSD:          0.10,
		DesignsLeft:           0,
		EstimatedPerDesignUSD: 0.60,
		MaxActiveJobs:         12,
	})
	if qDust.Groups[0].Buckets[0].RemainingFraction != 0.0 {
		t.Fatalf("exhausted dust balance should show 0%% remaining, got %v", qDust.Groups[0].Buckets[0].RemainingFraction)
	}
	if qDust.Subscription.TierName != "Pay-As-You-Go" {
		t.Fatalf("exhausted state should not overwrite plan tier, got %q", qDust.Subscription.TierName)
	}

	// 3. Disabled account: 0% credits and omits green concurrency bar.
	qDis := buildQuotaResponse(juice.AccountState{
		AuthID:        "dis.json",
		Enabled:       false,
		State:         juice.StateDisabled,
		BalanceUSD:    5.0,
		AvailableUSD:  5.0,
		DesignsLeft:   8,
		MaxActiveJobs: 12,
	})
	if qDis.Groups[0].Buckets[0].RemainingFraction != 0.0 || len(qDis.Groups) != 1 {
		t.Fatalf("disabled account should have 0%% credits and no concurrency group: %+v", qDis.Groups)
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}
