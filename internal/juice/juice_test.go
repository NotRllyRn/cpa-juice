package juice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func TestParseConfigStrictAndCPAPriority(t *testing.T) {
	// Stock CPA v8.1.2 injects enabled + priority into plugin-scoped YAML.
	cpaInjected := []byte("enabled: true\npriority: 10\nbase_url: https://api.tryjuice.ai\n")
	cfg, err := ParseConfig(cpaInjected)
	if err != nil {
		t.Fatalf("expected CPA-injected priority field to be accepted, got: %v", err)
	}
	if !cfg.Enabled || cfg.Priority != 10 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	badCases := []struct {
		name string
		yaml string
	}{
		{"non-loopback http", "base_url: http://api.tryjuice.ai\n"},
		{"unknown field typo", "base_urll: https://api.tryjuice.ai\n"},
		{"scalar plugins.configs", "plugins:\n  configs: invalid\n"},
		{"null plugin section", "plugins:\n  configs:\n    cpa-juice: null\n"},
		{"trailing document", "base_url: https://api.tryjuice.ai\n---\nextra: 1\n"},
		{"invalid routing_strategy", "routing_strategy: bogus\n"},
	}
	for _, tc := range badCases {
		if _, err := ParseConfig([]byte(tc.yaml)); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}
}

func TestTrackerPendingReservationProbeLimitAndFencing(t *testing.T) {
	cfg := DefaultConfig()
	tr := NewTracker(cfg)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	maxJobs := 12

	// Unknown account allows at most 1 concurrent probe.
	if !tr.TryReserve("unk", "probe-1", now) {
		t.Fatal("expected first probe on unknown account to succeed")
	}
	if tr.TryReserve("unk", "probe-2", now) {
		t.Fatal("expected second concurrent probe on unknown account to be rejected")
	}
	tr.ReleaseReservation("unk", "probe-1", now.Add(time.Second))

	// Snapshot started while POST is still pending MUST NOT reopen the last slot!
	_, fB := tr.BeginObservation("b", "fp-b", now)
	tr.RecordAccount("b", "acct-b", "ms_live_bbbb...", "fp-b", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fB, now)

	if !tr.TryReserve("b", "res-1", now.Add(time.Second)) {
		t.Fatal("expected TryReserve on 1-design account to succeed")
	}
	// Snapshot starts at t+2s while res-1 POST is still pending (acceptedAt is zero).
	_, fSnap := tr.BeginObservation("b", "fp-b", now.Add(2*time.Second))
	tr.RecordAccount("b", "acct-b", "ms_live_bbbb...", "fp-b", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fSnap, now.Add(2*time.Second))

	// Second concurrent TryReserve must STILL fail because res-1 is still pending!
	if tr.TryReserve("b", "res-2", now.Add(3*time.Second)) {
		t.Fatal("snapshot taken while POST was pending reopened the last slot")
	}

	// Mark accepted at t+4s, then release at t+5s -> must stay exhausted because last snapshot was at t+2s < t+5s.
	tr.MarkReservationAccepted("b", "res-1", now.Add(4*time.Second))
	tr.ReleaseReservation("b", "res-1", now.Add(5*time.Second))
	stB, _ := tr.Get("b", now.Add(5*time.Second))
	if stB.State != StateExhausted || stB.DesignsLeft != 0 {
		t.Fatalf("expected released accepted last-slot to stay exhausted, got %+v", stB)
	}

	// Stale error from earlier request started before a newer snapshot must be ignored.
	_, staleFence := tr.BeginObservation("c", "fp-c", now)
	_, freshFence := tr.BeginObservation("c", "fp-c", now.Add(10*time.Second))
	tr.RecordAccount("c", "acct-c", "ms_live_cccc...", "fp-c", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, freshFence, now.Add(11*time.Second))
	tr.RecordAPIError("c", "fp-c", &APIError{HTTPStatus: 402, Code: "INSUFFICIENT_FUNDS"}, staleFence, now.Add(12*time.Second))
	stC, _ := tr.Get("c", now.Add(12*time.Second))
	if stC.State != StateAvailable || stC.DesignsLeft != 5 {
		t.Fatalf("stale error overwrote fresher snapshot: %+v", stC)
	}

	// Inventory version prevents stale refresh from pruning newly added account.
	invV := tr.InventoryVersion()
	tr.BumpInventoryVersion()
	tr.Prune(map[string]struct{}{}, invV)
	if _, ok := tr.Get("c", now.Add(12*time.Second)); !ok {
		t.Fatal("stale inventory version pruned account after inventory bump")
	}
}

func TestParseChatRequestStrictValidationAndUsage(t *testing.T) {
	badPayloads := []string{
		`{"model":"juice-1","n":2,"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"juice-1","tools":[{"type":"function","function":{"name":"f"}}],"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"juice-1","response_format":{},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"juice-1","response_format":{"type":"json_object"},"messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"juice-1","messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"input_audio","data":"abc"}]}]}`,
	}
	for _, p := range badPayloads {
		if _, err := ParseChatRequest([]byte(p), "juice-1"); err == nil {
			t.Errorf("expected error for unsupported request shape: %s", p)
		}
	}

	// Partial usage (prompt_tokens only, missing completion_tokens) must NOT fabricate 0.
	pt := 10
	respBytes, err := BuildChatCompletionResponse(Generation{
		ID: "gen_123456789012345678901234", Model: "juice-1", Status: "completed",
		Usage: &GenerationUsage{PromptTokens: &pt, CompletionTokens: nil},
	}, "<html>ok</html>", "juice-1")
	if err != nil {
		t.Fatalf("BuildChatCompletionResponse failed: %v", err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(respBytes, &parsed)
	if _, exists := parsed["usage"]; exists {
		t.Fatalf("expected partial usage with missing completion_tokens to be omitted, got %+v", parsed["usage"])
	}
}

func TestClientStickyAmbiguityTypedDecodeIDRetentionHTMLTypeAndRequestIDRedaction(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generations":
			if r.Header.Get("Authorization") == "Bearer ms_live_typed_err_key_1234" {
				// Valid ID, but status is an integer (typed decode error) -> ID MUST be retained!
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","status":12345,"model":"juice-1"}`))
				return
			}
			// First attempt 503 (ambiguous), second attempt 401 -> ambiguity must stay sticky!
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"PLATFORM_UNAVAILABLE","message":"down"}}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"revoked","request_id":"ms_live_LEAKED_KEY_123456789"}}`))

		case r.Method == http.MethodGet && r.URL.Path == "/v1/generations/gen_123456789012345678901234/html":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"unexpected":"json"}`))
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, srv.Client())

	// Typed decode error in status must still retain valid gen ID.
	gen, err := client.CreateGeneration(context.Background(), "ms_live_typed_err_key_1234", CreateGenerationRequest{
		Prompt: "test", Model: "juice-1", Wait: "none",
	}, "")
	if err != nil || gen.ID != "gen_123456789012345678901234" || gen.Status != "pending" {
		t.Fatalf("expected typed decode error to retain ID, got gen=%+v err=%v", gen, err)
	}

	// Ambiguous 503 followed by 401 must remain AmbiguousCreateError -> request_scoped (no failover!)
	// AND ms_live_... in request_id must be rejected/redacted.
	_, err = client.CreateGeneration(context.Background(), "ms_live_sticky_ambig_1234", CreateGenerationRequest{
		Prompt: "test", Model: "juice-1", Wait: "none",
	}, "")
	var ambig *AmbiguousCreateError
	if !errors.As(err, &ambig) {
		t.Fatalf("expected sticky AmbiguousCreateError, got %T: %v", err, err)
	}
	pe := MapErrorToPluginError(err, DefaultConfig(), false)
	if pe.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("expected request_scoped for sticky ambiguous create, got %+v", pe)
	}
	if strings.Contains(pe.Message, "ms_live_") {
		t.Fatalf("leaked ms_live_ key via request_id: %s", pe.Message)
	}

	// Quiesce/cancel after create MUST return request_scoped (never connection_lifecycle failover).
	peCancel := MapErrorToPluginError(context.Canceled, DefaultConfig(), true)
	if peCancel.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("expected post-create cancel to be request_scoped, got %+v", peCancel)
	}

	// Non-HTML 200 content-type from /html must be rejected.
	if _, err := client.GetGenerationHTML(context.Background(), "ms_live_typed_err_key_1234", "gen_123456789012345678901234"); err == nil {
		t.Fatal("expected non-HTML Content-Type from /html to be rejected")
	}
}
