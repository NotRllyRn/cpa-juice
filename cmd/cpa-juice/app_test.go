package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func callApp(t *testing.T, a *application, method string, payload any) pluginabi.Envelope {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", method, err)
	}
	out := a.handle(method, raw)
	var env pluginabi.Envelope
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("unmarshal %s envelope: %v", method, err)
	}
	return env
}

func TestAccountAddNoClobberAndSymlinkRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"key_abc","name":"acct","prefix":"ms_live_fund"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	authDir := t.TempDir()
	// Pre-create an unregistered malformed file at the target path.
	target := filepath.Join(authDir, "juice-key_abc.json")
	if err := os.WriteFile(target, []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}

	host := func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[]}`), dst)
		}
		if method == pluginabi.MethodHostAuthSave && dst != nil {
			return json.Unmarshal([]byte(`{"path":"`+target+`"}`), dst)
		}
		return nil
	}

	a := newApplication(host)
	defer a.stop()

	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	// Populate cachedAuthDir via model.static just like stock CPA does at startup.
	_ = callApp(t, a, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: authDir},
	})

	// Without replace=true, must return 409 Conflict and NOT overwrite unregistered file!
	env := callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_funded_key_1234567"}`),
	})
	var mr pluginapi.ManagementResponse
	_ = json.Unmarshal(env.Result, &mr)
	if mr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for unregistered file on disk, got %d: %s", mr.StatusCode, string(mr.Body))
	}
	data, _ := os.ReadFile(target)
	if string(data) != "{malformed" {
		t.Fatalf("unregistered file was overwritten: %q", string(data))
	}

	// Replace=true on a symlink target must be rejected with 400!
	_ = os.Remove(target)
	if err := os.Symlink("/etc/hosts", target); err != nil {
		t.Fatal(err)
	}
	env = callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_funded_key_1234567","replace":true}`),
	})
	_ = json.Unmarshal(env.Result, &mr)
	if mr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 refusing symlink replace, got %d: %s", mr.StatusCode, string(mr.Body))
	}

	// Replace=true on a regular file atomically replaces it on disk without host.auth.save!
	_ = os.Remove(target)
	if err := os.WriteFile(target, []byte(`{"old":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env = callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_funded_key_1234567","replace":true}`),
	})
	_ = json.Unmarshal(env.Result, &mr)
	if mr.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for atomic regular-file replace, got %d: %s", mr.StatusCode, string(mr.Body))
	}
	replaced, _ := os.ReadFile(target)
	if !strings.Contains(string(replaced), "ms_live_funded_key_1234567") {
		t.Fatalf("expected replaced file to contain new key, got %q", string(replaced))
	}
}

func TestEndToEndRegressions(t *testing.T) {
	var (
		polls            atomic.Int32
		callbackClosed   atomic.Bool
		canceledOnServer atomic.Bool
		blockPoll        atomic.Bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer ms_live_empty_key_12345678" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"error":{"code":"INSUFFICIENT_FUNDS","message":"No credits left","details":{"balance_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6}}}`))
			return
		}
		if auth != "Bearer ms_live_funded_key_1234567" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"bad key"}}`))
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/mcp":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"key_1","name":"funded","prefix":"ms_live_fund"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generations":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","object":"generation","status":"pending","model":"juice-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/generations/gen_123456789012345678901234":
			if blockPoll.Load() {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
			n := polls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n < 2 {
				_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","object":"generation","status":"processing","model":"juice-1"}`))
			} else {
				_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","object":"generation","status":"completed","model":"juice-1","usage":{"prompt_tokens":10,"completion_tokens":20,"images_generated":2},"stages":{"page":{"status":"completed","finish_reason":"stop"}}}`))
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generations/gen_123456789012345678901234/cancel":
			canceledOnServer.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","status":"canceled"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/generations/gen_123456789012345678901234/html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Hello Juice</h1></body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var (
		mu           sync.Mutex
		streamChunks []string
		streamClosed = make(chan struct{})
	)

	host := func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"juice-empty.json","name":"juice-empty.json","auth_index":"idx-empty","provider":"juice","type":"juice","disabled":false},{"id":"juice-funded.json","name":"juice-funded.json","auth_index":"idx-funded","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			b, _ := json.Marshal(payload)
			if strings.Contains(string(b), "idx-empty") {
				return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_empty_key_12345678","label":"empty"}}`), dst)
			}
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_funded_key_1234567","label":"funded"}}`), dst)
		case pluginabi.MethodHostHTTPOperationOpen:
			if callbackClosed.Load() {
				return errors.New("host callback ID is not open")
			}
			if dst != nil {
				_ = json.Unmarshal([]byte(`{"operation_id":"op-1"}`), dst)
			}
			return nil
		case pluginabi.MethodHostHTTPCancel:
			return nil
		case pluginabi.MethodHostStreamEmit:
			b, _ := json.Marshal(payload)
			var req struct {
				Payload []byte `json:"payload"`
			}
			_ = json.Unmarshal(b, &req)
			mu.Lock()
			streamChunks = append(streamChunks, string(req.Payload))
			mu.Unlock()
			return nil
		case pluginabi.MethodHostStreamClose:
			select {
			case <-streamClosed:
			default:
				close(streamClosed)
			}
			return nil
		}
		return nil
	}

	a := newApplication(host)
	defer a.stop()

	cfgYAML := "enabled: true\npriority: 5\nstore:\n  id: cpa-juice\nbase_url: " + srv.URL + "\npoll_interval_seconds: 1\n"
	env := callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte(cfgYAML),
	})
	if !env.OK {
		t.Fatalf("register failed: %+v", env.Error)
	}

	// Host proxy clear must overwrite cached host proxy.
	_ = callApp(t, a, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{ProxyURL: "http://127.0.0.1:8888"},
	})
	if p, _ := a.getCachedHostInfo(); p != "http://127.0.0.1:8888" {
		t.Fatalf("expected cached host proxy to be set, got %q", p)
	}
	_ = callApp(t, a, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{ProxyURL: ""},
	})
	if p, _ := a.getCachedHostInfo(); p != "" {
		t.Fatalf("expected cached host proxy clear to overwrite old value, got %q", p)
	}

	// Exhausted account hitting verified 402 returns retryable transient_rate_limit (allowing CPA failover),
	// and scheduler.pick subsequently rejects with 503 juice_pool_exhausted when no funded wallets remain.
	emptyStorage := []byte(`{"type":"juice","api_key":"ms_live_empty_key_12345678","label":"empty"}`)
	env = callApp(t, a, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthID":          "juice-empty.json",
		"AuthProvider":    "juice",
		"Model":           "juice-1",
		"OriginalRequest": []byte(`{"model":"juice-1","messages":[{"role":"user","content":"Make a page"}]}`),
		"StorageJSON":     emptyStorage,
	})
	if env.OK || env.Error == nil || env.Error.Code != pluginabi.ErrorCodeTransientRateLimit || !env.Error.Retryable {
		t.Fatalf("expected retryable transient_rate_limit on verified 402, got ok=%v err=%+v", env.OK, env.Error)
	}
	pickEnv := callApp(t, a, pluginabi.MethodSchedulerPick, pluginapi.SchedulerPickRequest{
		Candidates: []pluginapi.SchedulerAuthCandidate{{ID: "juice-empty.json", Provider: "juice", Priority: 1}},
	})
	if pickEnv.OK || pickEnv.Error == nil || pickEnv.Error.HTTPStatus != http.StatusServiceUnavailable || !strings.Contains(pickEnv.Error.Message, `"code":"juice_pool_exhausted"`) {
		t.Fatalf("expected scheduler.pick 503 juice_pool_exhausted when all wallets exhausted, got ok=%v err=%+v", pickEnv.OK, pickEnv.Error)
	}

	// Disconnect during blocked poll interrupts HTTP I/O and invokes /cancel.
	fundedStorage := []byte(`{"type":"juice","api_key":"ms_live_funded_key_1234567","label":"funded"}`)
	blockPoll.Store(true)
	callbackClosed.Store(false)
	canceledOnServer.Store(false)
	go func() {
		time.Sleep(1200 * time.Millisecond)
		callbackClosed.Store(true)
	}()
	start := time.Now()
	env = callApp(t, a, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthID":           "juice-funded.json",
		"AuthProvider":     "juice",
		"Model":            "juice-1",
		"host_callback_id": "cb-1",
		"OriginalRequest":  []byte(`{"model":"juice-1","messages":[{"role":"user","content":"Make a page"}]}`),
		"StorageJSON":      fundedStorage,
	})
	elapsed := time.Since(start)
	blockPoll.Store(false)
	callbackClosed.Store(false)
	if env.OK || !canceledOnServer.Load() || elapsed > 3500*time.Millisecond {
		t.Fatalf("expected blocked poll to be interrupted and canceled quickly; ok=%v canceled=%v elapsed=%v err=%+v", env.OK, canceledOnServer.Load(), elapsed, env.Error)
	}

	// Streaming execute emits consistent model juice-1 + usage:null + total_tokens=30.
	polls.Store(0)
	env = callApp(t, a, pluginabi.MethodExecutorExecuteStream, map[string]any{
		"AuthID":          "juice-funded.json",
		"AuthProvider":    "juice",
		"Model":           "juice-latest",
		"Stream":          true,
		"stream_id":       "stream-1",
		"OriginalRequest": []byte(`{"model":"juice-latest","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"Make a bakery page"}]}`),
		"StorageJSON":     fundedStorage,
	})
	if !env.OK {
		t.Fatalf("executor.execute_stream failed: %+v", env.Error)
	}
	select {
	case <-streamClosed:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for stream to close")
	}
	mu.Lock()
	joined := strings.Join(streamChunks, "")
	mu.Unlock()
	if !strings.Contains(joined, "Hello Juice") || !strings.Contains(joined, `"total_tokens":30`) ||
		!strings.Contains(joined, `"usage":null`) || !strings.Contains(joined, `"model":"juice-1"`) ||
		strings.Contains(joined, `"model":"juice-latest"`) || !strings.Contains(joined, "data: [DONE]") {
		t.Fatalf("unexpected stream output: %s", joined)
	}
}

func TestRound5QuotaFractionAndEmitStreamCancelJoin(t *testing.T) {
	// Quota creditFraction must reflect AvailableUSD/BalanceUSD even when DesignsLeft == 0 ($0.50/$0.50).
	resp := buildQuotaResponse(juice.AccountState{
		Enabled:      true,
		State:        juice.StateExhausted,
		BalanceUSD:   0.50,
		AvailableUSD: 0.50,
		DesignsLeft:  0,
	})
	if len(resp.Groups) == 0 || len(resp.Groups[0].Buckets) == 0 || resp.Groups[0].Buckets[0].RemainingFraction != 1.0 {
		t.Fatalf("expected RemainingFraction=1.0 for $0.50/$0.50 with 0 designs left, got %+v", resp.Groups)
	}

	// emitStreamBounded must close the stream and join the emit goroutine on ctx cancellation.
	unblockEmit := make(chan struct{})
	var closeCalled atomic.Bool
	var emitExited atomic.Bool
	host := func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostStreamEmit:
			<-unblockEmit
			emitExited.Store(true)
			return errors.New("stream closed")
		case pluginabi.MethodHostStreamClose:
			if closeCalled.CompareAndSwap(false, true) {
				close(unblockEmit)
			}
			return nil
		}
		return nil
	}
	a := newApplication(host)
	defer a.stop()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := a.emitStreamBounded(ctx, "stream-cancel", []byte("data: {}\n\n"))
	if !errors.Is(err, context.DeadlineExceeded) || !closeCalled.Load() || !emitExited.Load() {
		t.Fatalf("expected emitStreamBounded to close stream and join emit goroutine; err=%v closed=%v exited=%v", err, closeCalled.Load(), emitExited.Load())
	}

	// Unload safety: if host.stream.close fails (CPA callback gate already closed) while emit is blocked,
	// emitStreamBounded must still return within bounded grace period instead of deadlocking shutdown.
	stuckCh := make(chan struct{})
	defer close(stuckCh)
	aUnload := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostStreamEmit {
			<-stuckCh
			return nil
		}
		return errors.New("callback gate closed")
	})
	defer aUnload.stop()
	uCtx, uCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer uCancel()
	start := time.Now()
	uErr := aUnload.emitStreamBounded(uCtx, "stream-unload", []byte("data: {}\n\n"))
	if !errors.Is(uErr, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("expected bounded return when stream.close fails on unload; err=%v elapsed=%v", uErr, time.Since(start))
	}

	// Delayed auth.parse must NOT overwrite cachedHostProxy/cachedAuthDir or rotate active keys.
	aParse := newApplication(func(method string, payload any, dst any) error { return nil })
	defer aParse.stop()
	_ = callApp(t, aParse, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\n"),
	})
	_ = callApp(t, aParse, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{ProxyURL: "http://127.0.0.1:9999", AuthDir: "/new-auth-dir"},
	})
	// Prime active key in tracker.
	_, _, _ = aParse.tracker.BeginObservation("juice-a.json", juice.KeyFingerprint("ms_live_working_key_123456"), time.Now())
	// Deliver delayed/failed upload auth.parse with old host summary and different key.
	_ = callApp(t, aParse, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "juice-a.json",
		Provider: "juice",
		RawJSON:  []byte(`{"type":"juice","api_key":"ms_live_uncommitted_key_999"}`),
		Host:     pluginapi.HostConfigSummary{ProxyURL: "http://127.0.0.1:1111", AuthDir: "/old-auth-dir"},
	})
	if p, dir := aParse.getCachedHostInfo(); p != "http://127.0.0.1:9999" || dir != "/new-auth-dir" {
		t.Fatalf("delayed auth.parse overwrote cached host info: proxy=%q dir=%q", p, dir)
	}
	if _, _, matched := aParse.tracker.BeginObservation("juice-a.json", juice.KeyFingerprint("ms_live_working_key_123456"), time.Now()); !matched {
		t.Fatal("uncommitted auth.parse rotated working key offline")
	}

	// Invalid config must exclude Juice candidates on mixed-provider routes instead of blocking healthy providers.
	aBad := newApplication(func(method string, payload any, dst any) error { return nil })
	defer aBad.stop()
	_ = callApp(t, aBad, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("bogus_invalid_key: true\n"),
	})
	mixedEnv := callApp(t, aBad, pluginabi.MethodSchedulerPick, pluginapi.SchedulerPickRequest{
		Candidates: []pluginapi.SchedulerAuthCandidate{
			{ID: "juice-1.json", Provider: "juice", Priority: 10},
			{ID: "openai-1.json", Provider: "openai", Priority: 1},
		},
	})
	var pickResp pluginapi.SchedulerPickResponse
	_ = json.Unmarshal(mixedEnv.Result, &pickResp)
	if !mixedEnv.OK || pickResp.Handled || len(pickResp.ExcludeCandidates) != 1 || pickResp.ExcludeCandidates[0] != "juice-1.json" {
		t.Fatalf("expected invalid config to exclude Juice on mixed-provider route, got ok=%v resp=%+v", mixedEnv.OK, pickResp)
	}
}

func TestRound7RotationFenceReplacementAndStaleRefreshNoResurrect(t *testing.T) {
	// 1. Delayed verification (A -> B -> C): pre-fence captured while A was active must NOT adopt B after C is reconciled.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	maxJobs := 12
	_, fA, _ := tr.BeginObservation("slot.json", "fp-A", now)
	tr.RecordAccount("slot.json", "slot", "ms_live_A...", "fp-A", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0, BalanceUSD: 0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 0},
	}, fA, now)
	// Caller B arrives while A is active, gets matched=false + preFenceB.
	_, preFenceB, matched := tr.BeginObservation("slot.json", "fp-B", now.Add(time.Second))
	if matched {
		t.Fatal("expected matched=false for B while A is active")
	}
	// Meanwhile, C is reconciled and funded.
	_, fC := tr.RecordAuthoritativeKey("slot.json", "fp-C", now.Add(2*time.Second))
	tr.RecordAccount("slot.json", "slot", "ms_live_C...", "fp-C", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fC, now.Add(2*time.Second))
	// Delayed caller B finishes verifyCommittedKey and tries AdoptKeyWithFence(preFenceB) -> MUST fail!
	if _, _, adopted := tr.AdoptKeyWithFence("slot.json", "fp-B", preFenceB, now.Add(3*time.Second)); adopted {
		t.Fatal("delayed B verification rolled back newer funded C credential")
	}
	if st, ok := tr.Get("slot.json", now.Add(3*time.Second)); !ok || st.State != juice.StateAvailable || st.DesignsLeft != 5 {
		t.Fatalf("expected C to remain available with 5 designs, got ok=%v st=%+v", ok, st)
	}

	// 2. Replacing an exhausted key under the same AuthID refreshes via model.for_auth so scheduler unblocks immediately.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/mcp" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_new","name":"funded","prefix":"ms_live_new"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"models":[{"id":"juice-1","name":"Juice 1","aliases":["juice-latest"]}]}`))
	}))
	defer srv.Close()

	committedKey := "ms_live_new_funded_key_12345"
	host := func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"slot.json","name":"slot.json","provider":"juice","type":"juice","auth_index":"idx-1"}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"`+committedKey+`"}}`), dst)
		}
		return nil
	}
	a := newApplication(host)
	defer a.stop()
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	// Mark slot.json exhausted with old key.
	_, fOld, _ := a.tracker.BeginObservation("slot.json", juice.KeyFingerprint("ms_live_old_empty_key_12345"), time.Now())
	a.tracker.RecordAccount("slot.json", "slot", "ms_live_old...", juice.KeyFingerprint("ms_live_old_empty_key_12345"), juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0, BalanceUSD: 0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 0},
	}, fOld, time.Now())
	// CPA invokes model.for_auth with the newly uploaded funded key.
	_ = callApp(t, a, pluginabi.MethodModelForAuth, pluginapi.AuthModelRequest{
		AuthID:       "slot.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"` + committedKey + `"}`),
	})
	// Scheduler must now pick slot.json instead of returning 503 juice_pool_exhausted!
	pickEnv := callApp(t, a, pluginabi.MethodSchedulerPick, pluginapi.SchedulerPickRequest{
		Candidates: []pluginapi.SchedulerAuthCandidate{{ID: "slot.json", Provider: "juice", Priority: 1}},
	})
	var pResp pluginapi.SchedulerPickResponse
	_ = json.Unmarshal(pickEnv.Result, &pResp)
	if !pickEnv.OK || !pResp.Handled || pResp.AuthID != "slot.json" {
		t.Fatalf("expected funded replacement to be picked immediately after model.for_auth, got ok=%v err=%+v resp=%+v", pickEnv.OK, pickEnv.Error, pResp)
	}

	// 3. Older refresh listing {A, B} must NOT resurrect B after a newer refresh pruned B.
	inv1, seq1, _ := a.tracker.BeginInventorySnapshot()
	inv2, seq2, _ := a.tracker.BeginInventorySnapshot()
	_ = inv1
	a.tracker.Prune(map[string]struct{}{"slot.json": {}}, inv2, seq2, time.Now())
	if _, ok := a.tracker.BeginRefreshObservation("deleted-B.json", seq1, time.Now()); ok {
		t.Fatal("expected stale refresh listSeq to be rejected by BeginRefreshObservation")
	}
	if _, exists := a.tracker.Get("deleted-B.json", time.Now()); exists {
		t.Fatal("stale refresh resurrected deleted-B.json")
	}
}

func TestRound8ParsePreserveFieldsStaleRefreshRejectAndAdoptListSeq(t *testing.T) {
	// 1. auth.parse preserves extra CPA fields (prefix, excluded_models) and exposes non-secret api_key fingerprint + auth_kind=oauth.
	a := newApplication(func(method string, payload any, dst any) error { return nil })
	defer a.stop()
	rawAuth := []byte(`{"type":"juice","api_key":"ms_live_keep_fields_123456","label":"acct","prefix":"custom-pfx","excluded_models":["juice-latest"]}`)
	parseEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "acct.json",
		Provider: "juice",
		RawJSON:  rawAuth,
	})
	var pResp pluginapi.AuthParseResponse
	if !parseEnv.OK || json.Unmarshal(parseEnv.Result, &pResp) != nil || !pResp.Handled {
		t.Fatalf("auth.parse failed: ok=%v err=%+v", parseEnv.OK, parseEnv.Error)
	}
	if !strings.Contains(string(pResp.Auth.StorageJSON), `"excluded_models":["juice-latest"]`) ||
		!strings.Contains(string(pResp.Auth.StorageJSON), `"prefix":"custom-pfx"`) {
		t.Fatalf("auth.parse stripped CPA fields from StorageJSON: %s", string(pResp.Auth.StorageJSON))
	}
	wantFP := juice.KeyFingerprint("ms_live_keep_fields_123456")
	if pResp.Auth.Attributes["api_key"] != wantFP || pResp.Auth.Attributes["auth_kind"] != "oauth" {
		t.Fatalf("expected Attributes api_key=%s auth_kind=oauth, got %+v", wantFP, pResp.Auth.Attributes)
	}

	// 2. Older reconciliation (ListSeq=1, CredVersion=0) must NOT roll back newer refresh (ListSeq=2) that adopted B.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	_, seq1, _ := tr.BeginInventorySnapshot()
	pre1, ok1 := tr.BeginRefreshObservation("untracked.json", seq1, now)
	if !ok1 || pre1.CredVersion != 0 {
		t.Fatalf("expected untracked preFence with CredVersion=0, got ok=%v fence=%+v", ok1, pre1)
	}
	_, seq2, _ := tr.BeginInventorySnapshot()
	pre2, ok2 := tr.BeginRefreshObservation("untracked.json", seq2, now.Add(time.Second))
	if !ok2 {
		t.Fatal("expected seq2 observation to succeed")
	}
	if _, _, adopted2 := tr.AdoptKeyWithFence("untracked.json", "fp-B", pre2, now.Add(time.Second)); !adopted2 {
		t.Fatal("expected seq2 to adopt fp-B")
	}
	// Delayed seq1 tries to adopt fp-A -> MUST be rejected!
	if _, _, adopted1 := tr.AdoptKeyWithFence("untracked.json", "fp-A", pre1, now.Add(2*time.Second)); adopted1 {
		t.Fatal("older reconciliation rolled back newly adopted fp-B to fp-A")
	}

	// 3. Stale auth.refresh must return 409 Conflict instead of returning stale StorageJSON.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k1","name":"old","prefix":"ms_live_old"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()
	aRef := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"rot.json","name":"rot.json","provider":"juice","type":"juice","auth_index":"idx-1"}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_newer_key_9999999"}}`), dst)
		}
		return nil
	})
	defer aRef.stop()
	_ = callApp(t, aRef, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	aRef.tracker.RecordAuthoritativeKey("rot.json", juice.KeyFingerprint("ms_live_newer_key_9999999"), time.Now())
	refEnv := callApp(t, aRef, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "rot.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_stale_old_key_1234"}`),
	})
	if refEnv.OK || refEnv.Error == nil || refEnv.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for stale auth.refresh, got ok=%v err=%+v", refEnv.OK, refEnv.Error)
	}
}

func TestRound9MalformedParseDeletedRPCAndConcurrentQuotaRefresh(t *testing.T) {
	// 1. Malformed Juice credential {"type":"juice","api_key":123} must return 400 error (NOT Handled:false).
	a := newApplication(func(method string, payload any, dst any) error { return nil })
	defer a.stop()
	malEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "bad.json",
		Provider: "juice",
		RawJSON:  []byte(`{"type":"juice","api_key":123}`),
	})
	if malEnv.OK || malEnv.Error == nil || malEnv.Error.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 error for malformed juice JSON with non-string api_key, got ok=%v err=%+v", malEnv.OK, malEnv.Error)
	}

	// 2. Delayed auth.refresh for a pruned/deleted wallet must return 409 and NOT resurrect it in pool totals.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k1","name":"del","prefix":"ms_live_del"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	aDel := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[]}`), dst)
		}
		return nil
	})
	defer aDel.stop()
	_ = callApp(t, aDel, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	// Track then prune deleted.json.
	_, fDel, _ := aDel.tracker.BeginObservation("deleted.json", juice.KeyFingerprint("ms_live_deleted_key_123456"), time.Now())
	maxJobs := 12
	aDel.tracker.RecordAccount("deleted.json", "del", "ms_live_del...", juice.KeyFingerprint("ms_live_deleted_key_123456"), juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDel, time.Now())
	inv, seq, _ := aDel.tracker.BeginInventorySnapshot()
	aDel.tracker.Prune(map[string]struct{}{}, inv, seq, time.Now())
	// Now deliver delayed auth.refresh for deleted.json.
	delRef := callApp(t, aDel, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "deleted.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_deleted_key_123456"}`),
	})
	if delRef.OK || delRef.Error == nil || delRef.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 for deleted wallet auth.refresh, got ok=%v err=%+v", delRef.OK, delRef.Error)
	}
	if sum := aDel.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("delayed auth.refresh resurrected deleted wallet: %+v", sum)
	}

	// 3. Concurrent quota.fetch advancing watermark for the SAME healthy key must NOT cause auth.refresh to fail with 409!
	inRefresh := make(chan struct{})
	releaseRefresh := make(chan struct{})
	var reqCount atomic.Int32
	srvConc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n == 1 {
			close(inRefresh)
			<-releaseRefresh
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_ok","name":"ok","prefix":"ms_live_ok"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srvConc.Close()

	storage := []byte(`{"type":"juice","api_key":"ms_live_healthy_key_123456"}`)
	aConc := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"healthy.json","name":"healthy.json","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_healthy_key_123456"}}`), dst)
		}
		return nil
	})
	defer aConc.stop()
	_ = callApp(t, aConc, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvConc.URL + "\n"),
	})
	refDone := make(chan pluginabi.Envelope, 1)
	go func() {
		refDone <- callApp(t, aConc, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
			AuthID:       "healthy.json",
			AuthProvider: "juice",
			StorageJSON:  storage,
		})
	}()
	<-inRefresh
	// Complete quota.fetch for the same key while auth.refresh is in flight.
	qEnv := callApp(t, aConc, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "healthy.json",
		Provider:    "juice",
		StorageJSON: storage,
	})
	if !qEnv.OK {
		t.Fatalf("quota.fetch failed: %+v", qEnv.Error)
	}
	close(releaseRefresh)
	rEnv := <-refDone
	if !rEnv.OK {
		t.Fatalf("concurrent quota.fetch caused healthy auth.refresh to fail: %+v", rEnv.Error)
	}
}

func TestRound10PruneReservationTombstoneRetryLabelAndEpochRefresh(t *testing.T) {
	// 1. Prune must NEVER erase an account with a live reservation or created after BeginInventorySnapshot.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	maxJobs := 12
	inv, seq, _ := tr.BeginInventorySnapshot()
	_, fNew, _ := tr.BeginObservation("brand-new.json", "fp-new", now)
	tr.RecordAccount("brand-new.json", "custom-label", "ms_live_new...", "fp-new", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fNew, now)
	if !tr.TryReserve("brand-new.json", "res-1", fNew, now) {
		t.Fatal("expected TryReserve to succeed")
	}
	// Old inventory listing does not include brand-new.json -> Prune must NOT delete it!
	tr.Prune(map[string]struct{}{}, inv, seq, now)
	if st, ok := tr.Get("brand-new.json", now); !ok || st.LocalReservations != 1 {
		t.Fatalf("Prune erased newly created account with live reservation: ok=%v st=%+v", ok, st)
	}

	// 2. Unrelated deletion of B must NOT block re-adding tombstoned A.
	_, fA, _ := tr.BeginObservation("A.json", "fp-A", now)
	_, fB, _ := tr.BeginObservation("B.json", "fp-B", now)
	_ = fA
	_ = fB
	inv1, seq1, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{"brand-new.json": {}, "B.json": {}}, inv1, seq1, now) // deletes A (tombSeq=1)
	inv2, seq2, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{"brand-new.json": {}}, inv2, seq2, now) // deletes B (tombSeq=2, global pruneSeq=2)
	// Re-add A: BeginObservation sees A's tombSeq=1 -> PruneSeq=0; AdoptVerifiedKey must succeed despite B advancing global pruneSeq to 2!
	_, preA, matchedA := tr.BeginObservation("A.json", "fp-A", now.Add(time.Second))
	if matchedA {
		t.Fatal("expected matched=false for tombstoned A")
	}
	if _, _, adoptedA := tr.AdoptVerifiedKey("A.json", "fp-A", preA, now.Add(time.Second)); !adoptedA {
		t.Fatal("unrelated deletion of B blocked re-adding tombstoned A")
	}

	// 3. Quota fetch must NOT overwrite custom label, and base_url change must fail stale auth.refresh with 409 (not zero balance).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_lbl","name":"JuiceKeyName","prefix":"ms_live_lbl"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	authDir := t.TempDir()
	var resetCooldownCalls atomic.Int32
	a := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[]}`), dst)
		case pluginabi.MethodHostRoutingResetCooldown:
			resetCooldownCalls.Add(1)
		}
		return nil
	})
	defer a.stop()
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	_ = callApp(t, a, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: authDir},
	})
	// Add account with custom label -> 201, then immediate retry before watcher sees it -> idempotent 200!
	addBody := []byte(`{"api_key":"ms_live_label_key_1234567","label":"My Custom Wallet"}`)
	env1 := callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost, Path: "/v0/management/cpa-juice/accounts", Body: addBody,
	})
	var mr1 pluginapi.ManagementResponse
	_ = json.Unmarshal(env1.Result, &mr1)
	if mr1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on first add, got %d: %s", mr1.StatusCode, string(mr1.Body))
	}
	env2 := callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost, Path: "/v0/management/cpa-juice/accounts", Body: addBody,
	})
	var mr2 pluginapi.ManagementResponse
	_ = json.Unmarshal(env2.Result, &mr2)
	if mr2.StatusCode != http.StatusOK || !strings.Contains(string(mr2.Body), `"already_exists":true`) {
		t.Fatalf("expected idempotent 200 on immediate retry before watcher sync, got %d: %s", mr2.StatusCode, string(mr2.Body))
	}
	// Quota fetch must preserve "My Custom Wallet" instead of overwriting with "JuiceKeyName".
	_ = callApp(t, a, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "juice-k_lbl.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_label_key_1234567","label":"My Custom Wallet"}`),
	})
	if st, ok := a.tracker.Get("juice-k_lbl.json", time.Now()); !ok || st.Label != "My Custom Wallet" {
		t.Fatalf("quota.fetch overwrote custom label: ok=%v label=%q", ok, st.Label)
	}
	// Quota reset must NOT call host.routing.reset_cooldown (CPA's management handler resets once).
	qrEnv := callApp(t, a, pluginabi.MethodQuotaReset, pluginapi.QuotaResetRequest{
		AuthID:      "juice-k_lbl.json",
		AuthIndex:   "idx-1",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_label_key_1234567"}`),
	})
	if !qrEnv.OK || resetCooldownCalls.Load() != 0 {
		t.Fatalf("expected quota.reset to succeed without duplicate host.routing.reset_cooldown; ok=%v calls=%d", qrEnv.OK, resetCooldownCalls.Load())
	}
	// IsCurrentKey must reject stale epoch.
	if a.tracker.IsCurrentKey("juice-k_lbl.json", juice.KeyFingerprint("ms_live_label_key_1234567"), a.tracker.Epoch()-1) {
		t.Fatal("IsCurrentKey matched stale epoch")
	}
}

func TestRound11TombstoneFlagDiskRotationMetadataFIFOAndPendingPrune(t *testing.T) {
	// 1. Live pre-prune fence (ObservedTombstone=false) must NOT resurrect a later-pruned credential.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	_, _, _ = tr.BeginObservation("live.json", "fp-old", now)
	_, preLive, matched := tr.BeginObservation("live.json", "fp-new", now.Add(time.Second))
	if matched || preLive.ObservedTombstone {
		t.Fatalf("expected live mismatch with ObservedTombstone=false, got matched=%v fence=%+v", matched, preLive)
	}
	inv, seq, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{}, inv, seq, now.Add(2*time.Second))
	if _, _, adopted := tr.AdoptVerifiedKey("live.json", "fp-new", preLive, now.Add(3*time.Second)); adopted {
		t.Fatal("live pre-prune fence resurrected pruned credential")
	}

	// 2. Pending registration grace window protects freshly saved account from immediate Prune.
	_, fFresh, _ := tr.BeginObservation("fresh.json", "fp-fresh", now.Add(4*time.Second))
	maxJobs := 12
	tr.RecordAccount("fresh.json", "fresh", "ms_live_fr...", "fp-fresh", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fFresh, now.Add(4*time.Second))
	tr.MarkPendingRegistration("fresh.json", now.Add(19*time.Second))
	invP, seqP, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{}, invP, seqP, now.Add(5*time.Second))
	if _, ok := tr.Get("fresh.json", now.Add(5*time.Second)); !ok {
		t.Fatal("Prune deleted freshly added account during pending-registration grace window")
	}

	// 3. auth.refresh preserves CPA runtime metadata (request_retry) AND rejects on-disk key rotation.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k1","name":"k","prefix":"ms_live_ref"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	authPath := filepath.Join(dir, "ref.json")
	if err := os.WriteFile(authPath, []byte(`{"type":"juice","api_key":"ms_live_ref_key_A_123456"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"ref.json","name":"ref.json","provider":"juice","type":"juice","path":`+mustJSONString(authPath)+`,"disabled":false}]}`), dst)
		}
		return nil
	})
	defer a.stop()
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	refOK := callApp(t, a, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "ref.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_ref_key_A_123456"}`),
		Attributes:   map[string]string{"path": authPath},
		Metadata:     map[string]any{"request_retry": 4, "prefix": "my-pfx"},
	})
	var refResp pluginapi.AuthRefreshResponse
	if !refOK.OK || json.Unmarshal(refOK.Result, &refResp) != nil {
		t.Fatalf("auth.refresh failed: %+v", refOK.Error)
	}
	if refResp.Auth.Metadata["request_retry"] != float64(4) || refResp.Auth.Metadata["prefix"] != "my-pfx" {
		t.Fatalf("auth.refresh dropped CPA runtime metadata: %+v", refResp.Auth.Metadata)
	}
	// Now rotate file on disk to key B and ensure auth.refresh for key A returns 409!
	if err := os.WriteFile(authPath, []byte(`{"type":"juice","api_key":"ms_live_ref_key_B_999999"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	refStale := callApp(t, a, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "ref.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_ref_key_A_123456"}`),
		Attributes:   map[string]string{"path": authPath},
	})
	if refStale.OK || refStale.Error == nil || refStale.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 when auth file on disk was rotated, got ok=%v err=%+v", refStale.OK, refStale.Error)
	}

	// 4. readRegularFileLimited must reject a FIFO without blocking.
	fifoPath := filepath.Join(dir, "pipe.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularFileLimited(fifoPath, 1<<20); err == nil {
		t.Fatal("expected readRegularFileLimited to reject FIFO")
	}

	// 5. Same-key disk edit (e.g. excluded_models changed) must cause auth.refresh to fail closed with 409!
	if err := os.WriteFile(authPath, []byte(`{"type":"juice","api_key":"ms_live_ref_key_A_123456","excluded_models":["juice-latest"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	refEdit := callApp(t, a, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "ref.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_ref_key_A_123456"}`),
		Attributes:   map[string]string{"path": authPath},
	})
	if refEdit.OK || refEdit.Error == nil || refEdit.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 when same-key auth file was edited on disk, got ok=%v err=%+v", refEdit.OK, refEdit.Error)
	}

	// 6. auth-dir transition (cachedDir != liveAuthDir from host.auth.list) must return 409 Conflict instead of writing to old dir.
	oldDir := t.TempDir()
	newDir := t.TempDir()
	aTrans := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"other.json","name":"other.json","provider":"openai","path":"`+filepath.Join(oldDir, "other.json")+`"}]}`), dst)
		}
		return nil
	})
	defer aTrans.stop()
	_ = callApp(t, aTrans, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	_ = callApp(t, aTrans, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: newDir},
	})
	transEnv := callApp(t, aTrans, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_trans_key_1234567"}`),
	})
	var mrTrans pluginapi.ManagementResponse
	_ = json.Unmarshal(transEnv.Result, &mrTrans)
	if mrTrans.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 during auth-dir transition, got %d: %s", mrTrans.StatusCode, string(mrTrans.Body))
	}

	// 7. Listed FIFO path must fail readAuthJSON without calling host.auth.get.
	var hostGetCalled atomic.Bool
	aFIFO := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthGet {
			hostGetCalled.Store(true)
		}
		return nil
	})
	defer aFIFO.stop()
	if _, err := aFIFO.readAuthJSON(pluginapi.HostAuthFileEntry{Path: fifoPath, AuthIndex: "idx-fifo"}); err == nil || hostGetCalled.Load() {
		t.Fatalf("expected FIFO path to be rejected locally without host.auth.get; err=%v called=%v", err, hostGetCalled.Load())
	}
}

func TestRound13FreshRefreshRelativeAuthDirSymlinkReadAndNoMutateOn409(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_fresh","name":"fresh","prefix":"ms_live_fres"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// 1. Fresh minimal auth file parsed via auth.parse -> CPA merges key_prefix into StorageJSON -> auth.refresh MUST succeed!
	minimalJSON := []byte(`{"type":"juice","api_key":"ms_live_fresh_key_1234567"}`)
	freshPath := filepath.Join(dir, "fresh.json")
	if err := os.WriteFile(freshPath, minimalJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	a := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"fresh.json","name":"fresh.json","provider":"juice","type":"juice","path":`+mustJSONString(freshPath)+`,"disabled":false}]}`), dst)
		}
		return nil
	})
	defer a.stop()
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	pEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "fresh.json",
		Provider: "juice",
		RawJSON:  minimalJSON,
	})
	var pResp pluginapi.AuthParseResponse
	if !pEnv.OK || json.Unmarshal(pEnv.Result, &pResp) != nil || pResp.Auth.Attributes["raw_json_sha256"] == "" {
		t.Fatalf("auth.parse missing raw_json_sha256: ok=%v attrs=%+v", pEnv.OK, pResp.Auth.Attributes)
	}
	pResp.Auth.Attributes["path"] = freshPath
	// Simulate CPA merging Metadata["key_prefix"] into StorageJSON before calling auth.refresh.
	mergedStorage := []byte(`{"type":"juice","api_key":"ms_live_fresh_key_1234567","key_prefix":"ms_live_fres..."}`)
	refEnv := callApp(t, a, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "fresh.json",
		AuthProvider: "juice",
		StorageJSON:  mergedStorage,
		Attributes:   pResp.Auth.Attributes,
	})
	if !refEnv.OK {
		t.Fatalf("fresh auth file failed auth.refresh when CPA merged key_prefix: %+v", refEnv.Error)
	}

	// 2. Rejected auth.refresh (file deleted on disk) must NOT mutate tracker balance!
	deletedPath := filepath.Join(dir, "gone.json")
	goneEnv := callApp(t, a, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "gone.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_gone_key_12345678"}`),
		Attributes:   map[string]string{"path": deletedPath},
	})
	if goneEnv.OK || goneEnv.Error == nil || goneEnv.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 for deleted file auth.refresh, got ok=%v err=%+v", goneEnv.OK, goneEnv.Error)
	}
	if st, ok := a.tracker.Get("gone.json", time.Now()); ok && st.State != juice.StateUnknown {
		t.Fatalf("rejected auth.refresh mutated tracker state: %+v", st)
	}

	// 3. Symlink targeting a regular JSON file must succeed in readRegularFileLimited.
	linkPath := filepath.Join(dir, "symlink.json")
	if err := os.Symlink(freshPath, linkPath); err != nil {
		t.Fatal(err)
	}
	gotBytes, err := readRegularFileLimited(linkPath, 1<<20)
	if err != nil || string(gotBytes) != string(minimalJSON) {
		t.Fatalf("expected symlink to regular file to succeed, err=%v got=%q", err, string(gotBytes))
	}

	// 4. Relative auth-dir vs absolute live file path must normalize to the same directory.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relDir, err := filepath.Rel(wd, dir)
	if err == nil {
		if normalizeDirPath(relDir) != normalizeDirPath(dir) {
			t.Fatalf("normalizeDirPath mismatch: rel=%q abs=%q", normalizeDirPath(relDir), normalizeDirPath(dir))
		}
	}

	// 5. Rejected auth.refresh for an untracked deleted file must NOT insert it into pool summary.
	if sum := a.tracker.Summary(time.Now()); sum.TotalAccounts != 1 {
		t.Fatalf("expected only fresh.json in pool summary (not gone.json), got %+v", sum)
	}

	// 6. auth.parse preserves request_retry=0 in AuthData.Metadata without exposing api_key.
	retryEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "retry.json",
		Provider: "juice",
		RawJSON:  []byte(`{"type":"juice","api_key":"ms_live_retry_key_1234567","request_retry":0}`),
	})
	var rResp pluginapi.AuthParseResponse
	if !retryEnv.OK || json.Unmarshal(retryEnv.Result, &rResp) != nil {
		t.Fatalf("auth.parse failed: %+v", retryEnv.Error)
	}
	if rResp.Auth.Metadata["request_retry"] != float64(0) {
		t.Fatalf("expected request_retry=0 in AuthData.Metadata, got %+v", rResp.Auth.Metadata)
	}
	if _, leaked := rResp.Auth.Metadata["api_key"]; leaked {
		t.Fatal("api_key leaked into AuthData.Metadata")
	}

	// 7. Nested auth file under auth-dir root must NOT block adding new Juice keys.
	nestedDir := filepath.Join(dir, "team")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aNested := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"team/a.json","name":"a.json","provider":"openai","path":"`+filepath.Join(nestedDir, "a.json")+`"}]}`), dst)
		}
		return nil
	})
	defer aNested.stop()
	_ = callApp(t, aNested, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	_ = callApp(t, aNested, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: dir},
	})
	addEnv := callApp(t, aNested, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_nested_ok_1234567"}`),
	})
	var mrAdd pluginapi.ManagementResponse
	_ = json.Unmarshal(addEnv.Result, &mrAdd)
	if mrAdd.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 when existing credential is in nested subdir, got %d: %s", mrAdd.StatusCode, string(mrAdd.Body))
	}

	// 8. ReleaseReservation must NOT overwrite StateUnauthorized with StateExhausted,
	// and snapshot taken after create started must NOT be double-debited on release.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	maxJobs := 12
	_, f1, _ := tr.BeginObservation("u.json", "fp-u", now)
	tr.RecordAccount("u.json", "u", "ms_live_u...", "fp-u", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, f1, now)
	if !tr.TryReserve("u.json", "r1", f1, now.Add(time.Second)) {
		t.Fatal("expected TryReserve to succeed")
	}
	tr.MarkReservationAccepted("u.json", "r1", f1, now.Add(2*time.Second))
	_, fErr, _ := tr.BeginObservation("u.json", "fp-u", now.Add(3*time.Second))
	tr.RecordAPIError("u.json", "fp-u", &juice.APIError{HTTPStatus: 401, Code: "UNAUTHORIZED", WireCode: "UNAUTHORIZED", Message: "revoked"}, fErr, now.Add(3*time.Second))
	tr.ReleaseReservation("u.json", "r1", f1, now.Add(4*time.Second))
	if st, _ := tr.Get("u.json", now.Add(4*time.Second)); st.State != juice.StateUnauthorized {
		t.Fatalf("ReleaseReservation overwrote StateUnauthorized with %s", st.State)
	}

	// Slow create: snapshot taken at t+2s (after create started at t+1s, before acceptedAt at t+3s) must NOT double-count or double-debit.
	_, f2, _ := tr.BeginObservation("slow.json", "fp-s", now)
	tr.RecordAccount("slow.json", "slow", "ms_live_s...", "fp-s", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 1.2, BalanceUSD: 1.2, EstimatedPerDesignUSD: 0.6, DesignsLeft: 2},
	}, f2, now)
	if !tr.TryReserve("slow.json", "r-slow", f2, now.Add(time.Second)) {
		t.Fatal("expected TryReserve slow to succeed")
	}
	// Quota snapshot taken at t+2s already includes the hold (1 design left).
	_, fMid, _ := tr.BeginObservation("slow.json", "fp-s", now.Add(2*time.Second))
	tr.RecordAccount("slow.json", "slow", "ms_live_s...", "fp-s", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 1, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 1.2, HeldUSD: 0.6, InFlightDesigns: 1, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fMid, now.Add(2*time.Second))
	// Create response arrives late at t+3s; while in-flight we conservatively
	// keep the slot reserved (since get_account doesn't return job IDs), and on
	// release we must NOT double-debit DesignsLeft.
	tr.MarkReservationAccepted("slow.json", "r-slow", f2, now.Add(3*time.Second))
	tr.ReleaseReservation("slow.json", "r-slow", f2, now.Add(4*time.Second))
	if st, _ := tr.Get("slow.json", now.Add(4*time.Second)); st.DesignsLeft != 1 {
		t.Fatalf("slow create double-debited job on release: DesignsLeft=%d", st.DesignsLeft)
	}
}

func TestRound15AliasStripPendingSlotMidDeleteHoldPreserveAndNestedName(t *testing.T) {
	// 1. auth.parse must reject duplicate api_key/api-key/apikey aliases with 400,
	// and never leak api_key into AuthData.Metadata on valid files.
	a := newApplication(func(method string, payload any, dst any) error { return nil })
	defer a.stop()
	dupEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "alias.json",
		Provider: "juice",
		RawJSON:  []byte(`{"type":"juice","api_key":"ms_live_real_key_A_123456","api-key":"ms_live_wrong_key_B_9999","apikey":"ms_live_wrong_key_C_9999","request_retry":2}`),
	})
	if dupEnv.OK || dupEnv.Error == nil || dupEnv.Error.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting duplicate api_key aliases, got ok=%v err=%+v", dupEnv.OK, dupEnv.Error)
	}
	pEnv := callApp(t, a, pluginabi.MethodAuthParse, pluginapi.AuthParseRequest{
		FileName: "alias.json",
		Provider: "juice",
		RawJSON:  []byte(`{"type":"juice","api_key":"ms_live_real_key_A_123456","request_retry":2}`),
	})
	var pResp pluginapi.AuthParseResponse
	if !pEnv.OK || json.Unmarshal(pEnv.Result, &pResp) != nil {
		t.Fatalf("auth.parse failed: %+v", pEnv.Error)
	}
	for _, forbidden := range []string{"api_key", "api-key", "apikey"} {
		if _, found := pResp.Auth.Metadata[forbidden]; found {
			t.Fatalf("credential alias %q leaked into AuthData.Metadata: %+v", forbidden, pResp.Auth.Metadata)
		}
	}
	if pResp.Auth.Metadata["request_retry"] != float64(2) {
		t.Fatalf("expected request_retry=2 preserved, got %+v", pResp.Auth.Metadata)
	}

	// 2. Mid-create quota refresh (before acceptance, 0 in-flight) must NOT reopen a reserved slot or skip debit on release.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	maxJobs := 12
	_, f1, _ := tr.BeginObservation("slot.json", "fp-1", now)
	tr.RecordAccount("slot.json", "slot", "ms_live_1...", "fp-1", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, f1, now)
	if !tr.TryReserve("slot.json", "rA", f1, now.Add(time.Second)) {
		t.Fatal("expected TryReserve rA to succeed")
	}
	// Quota refresh arrives before Juice accepts rA (ActiveJobs=0, InFlightDesigns=0, DesignsLeft=1).
	_, fQ, _ := tr.BeginObservation("slot.json", "fp-1", now.Add(2*time.Second))
	tr.RecordAccount("slot.json", "slot", "ms_live_1...", "fp-1", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fQ, now.Add(2*time.Second))
	// rB must NOT be able to reserve the same slot!
	if tr.TryReserve("slot.json", "rB", f1, now.Add(3*time.Second)) {
		t.Fatal("mid-create quota refresh reopened reserved slot for rB")
	}
	tr.MarkReservationAccepted("slot.json", "rA", f1, now.Add(4*time.Second))
	tr.ReleaseReservation("slot.json", "rA", f1, now.Add(5*time.Second))

	// 3. ReleaseReservation must NOT overwrite StateHeld with StateExhausted.
	_, fH, _ := tr.BeginObservation("held.json", "fp-h", now)
	tr.RecordAccount("held.json", "held", "ms_live_h...", "fp-h", juice.AccountSnapshot{
		Enabled: true, Limits: juice.AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: juice.AccountCredits{AvailableUSD: 1.2, BalanceUSD: 1.2, EstimatedPerDesignUSD: 0.6, DesignsLeft: 2},
	}, fH, now)
	if !tr.TryReserve("held.json", "rH", fH, now.Add(time.Second)) {
		t.Fatal("expected TryReserve rH to succeed")
	}
	tr.MarkReservationAccepted("held.json", "rH", fH, now.Add(2*time.Second))
	bal, inf, est := 1.2, 2, 0.6
	_, f402, _ := tr.BeginObservation("held.json", "fp-h", now.Add(3*time.Second))
	tr.RecordAPIError("held.json", "fp-h", &juice.APIError{
		HTTPStatus: 402, Code: "INSUFFICIENT_FUNDS", WireCode: "INSUFFICIENT_FUNDS",
		Details: &juice.ErrorDetails{BalanceUSD: &bal, InFlightDesigns: &inf, EstimatedPerDesignUSD: &est},
	}, f402, now.Add(3*time.Second))
	tr.ReleaseReservation("held.json", "rH", fH, now.Add(4*time.Second))
	if st, _ := tr.Get("held.json", now.Add(4*time.Second)); st.State != juice.StateHeld {
		t.Fatalf("ReleaseReservation overwrote StateHeld with %s", st.State)
	}

	// 4. Deleting an untracked file DURING auth.refresh GetAccount must return 409 and leave pool empty.
	inGet := make(chan struct{})
	releaseGet := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-inGet:
		default:
			close(inGet)
			<-releaseGet
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_mid","name":"mid","prefix":"ms_live_mid"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	midPath := filepath.Join(dir, "mid.json")
	midJSON := []byte(`{"type":"juice","api_key":"ms_live_mid_del_key_12345"}`)
	if err := os.WriteFile(midPath, midJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	aMid := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"mid.json","name":"mid.json","provider":"juice","type":"juice","path":`+mustJSONString(midPath)+`,"disabled":false}]}`), dst)
		}
		return nil
	})
	defer aMid.stop()
	_ = callApp(t, aMid, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	refCh := make(chan pluginabi.Envelope, 1)
	go func() {
		refCh <- callApp(t, aMid, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
			AuthID:       "mid.json",
			AuthProvider: "juice",
			StorageJSON:  midJSON,
			Attributes:   map[string]string{"path": midPath},
		})
	}()
	<-inGet
	_ = os.Remove(midPath)
	close(releaseGet)
	midEnv := <-refCh
	if midEnv.OK || midEnv.Error == nil || midEnv.Error.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 when file deleted mid-refresh, got ok=%v err=%+v", midEnv.OK, midEnv.Error)
	}
	if sum := aMid.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("deleted mid-refresh account leaked into pool: %+v", sum)
	}

	// 5. Nested auth file with same basename (team/juice-k_mid.json) must NOT conflict with root juice-k_mid.json.
	teamDir := filepath.Join(dir, "team")
	if err := os.MkdirAll(teamDir, 0o700); err != nil {
		t.Fatal(err)
	}
	nestedPath := filepath.Join(teamDir, "juice-k_mid.json")
	if err := os.WriteFile(nestedPath, []byte(`{"type":"openai","api_key":"sk-other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aNest := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"team/juice-k_mid.json","name":"juice-k_mid.json","provider":"openai","path":"`+nestedPath+`"}]}`), dst)
		}
		return nil
	})
	defer aNest.stop()
	_ = callApp(t, aNest, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srv.URL + "\n"),
	})
	_ = callApp(t, aNest, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: dir},
	})
	addEnv := callApp(t, aNest, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_root_ok_key_12345"}`),
	})
	var mr pluginapi.ManagementResponse
	_ = json.Unmarshal(addEnv.Result, &mr)
	if mr.StatusCode != http.StatusCreated {
		t.Fatalf("nested same-basename file caused false 409 for root target: %d %s", mr.StatusCode, string(mr.Body))
	}
}

func TestRound16SlotMathCompletedNoDoubleDebitDupKeyAndReconcilePrune(t *testing.T) {
	// 1. With max_active_jobs=2, A active + B pending, quota refresh seeing ActiveJobs=1, then B accepted -> C MUST be rejected!
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	max2 := 2
	_, f, _ := tr.BeginObservation("two.json", "fp-2", now)
	tr.RecordAccount("two.json", "two", "ms_live_2...", "fp-2", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f, now)
	if !tr.TryReserve("two.json", "rA", f, now.Add(time.Second)) {
		t.Fatal("rA reserve failed")
	}
	tr.MarkReservationAccepted("two.json", "rA", f, now.Add(2*time.Second))
	if !tr.TryReserve("two.json", "rB", f, now.Add(3*time.Second)) {
		t.Fatal("rB reserve failed")
	}
	// Quota refresh sees only A active (ActiveJobs=1, InFlightDesigns=1).
	_, fQ, _ := tr.BeginObservation("two.json", "fp-2", now.Add(4*time.Second))
	tr.RecordAccount("two.json", "two", "ms_live_2...", "fp-2", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 1, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 2.4, BalanceUSD: 3.0, HeldUSD: 0.6, InFlightDesigns: 1, EstimatedPerDesignUSD: 0.6, DesignsLeft: 4},
	}, fQ, now.Add(4*time.Second))
	// B is now accepted; both A and B are active -> C MUST NOT be admitted!
	tr.MarkReservationAccepted("two.json", "rB", f, now.Add(5*time.Second))
	if tr.TryReserve("two.json", "rC", f, now.Add(6*time.Second)) {
		t.Fatal("quota refresh with ActiveJobs=1 reopened slot for rC when 2 local reservations are active")
	}

	// 2. Completed job already reflected in quota refresh (ActiveJobs=0, reduced DesignsLeft=1) must NOT be double-debited on release.
	_, fDone, _ := tr.BeginObservation("done.json", "fp-d", now)
	tr.RecordAccount("done.json", "done", "ms_live_d...", "fp-d", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 1.2, BalanceUSD: 1.2, EstimatedPerDesignUSD: 0.6, DesignsLeft: 2},
	}, fDone, now)
	if !tr.TryReserve("done.json", "r1", fDone, now.Add(time.Second)) {
		t.Fatal("r1 reserve failed")
	}
	tr.MarkReservationAccepted("done.json", "r1", fDone, now.Add(2*time.Second))
	// Juice finishes r1 and charges it; refresh sees ActiveJobs=0 and DesignsLeft=1.
	_, fAfter, _ := tr.BeginObservation("done.json", "fp-d", now.Add(3*time.Second))
	tr.RecordAccount("done.json", "done", "ms_live_d...", "fp-d", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fAfter, now.Add(3*time.Second))
	tr.ReleaseReservation("done.json", "r1", fDone, now.Add(4*time.Second))
	if st, _ := tr.Get("done.json", now.Add(4*time.Second)); st.DesignsLeft != 1 || st.State != juice.StateAvailable {
		t.Fatalf("completed job was double-debited on release: %+v", st)
	}

	// 3. Duplicate case-variant api_key / API_KEY in auth JSON must be rejected with 400.
	if _, matched, err := juice.ParseStoredAuth([]byte(`{"type":"juice","api_key":"ms_live_key_A_12345678","API_KEY":"ms_live_key_B_12345678"}`)); !matched || err == nil {
		t.Fatalf("expected duplicate api_key/API_KEY to be rejected, got matched=%v err=%v", matched, err)
	}

	// 4. Discovering untracked B during reconciliation must NOT prevent that same pass from pruning deleted A.
	_, fOldA, _ := tr.BeginObservation("oldA.json", "fp-oldA", now)
	_ = fOldA
	inv, seq, _ := tr.BeginInventorySnapshot()
	preB, ok := tr.BeginRefreshObservation("newB.json", seq, now.Add(time.Second))
	if !ok {
		t.Fatal("expected BeginRefreshObservation for newB to succeed")
	}
	if _, _, adopted := tr.AdoptKeyWithFence("newB.json", "fp-newB", preB, now.Add(time.Second)); !adopted {
		t.Fatal("expected AdoptKeyWithFence for newB to succeed")
	}
	tr.Prune(map[string]struct{}{"newB.json": {}, "two.json": {}, "done.json": {}}, inv, seq, now.Add(time.Second))
	if _, exists := tr.Get("oldA.json", now.Add(2*time.Second)); exists {
		t.Fatal("discovering newB in reconciliation prevented Prune from removing deleted oldA")
	}
}

func TestRound17PlaygroundSlotMidPostDebitDupNullLegacyProxyAndRollbackResume(t *testing.T) {
	// 1. External Playground job (ActiveJobs=1) must NOT hide a local job accepted AFTER the snapshot.
	tr := juice.NewTracker(juice.DefaultConfig())
	now := time.Now()
	max2 := 2
	_, f, _ := tr.BeginObservation("pg.json", "fp-pg", now)
	tr.RecordAccount("pg.json", "pg", "ms_live_pg...", "fp-pg", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f, now)
	if !tr.TryReserve("pg.json", "rLocal", f, now.Add(time.Second)) {
		t.Fatal("rLocal reserve failed")
	}
	// Snapshot at t+2s sees external Playground job (ActiveJobs=1) before rLocal is accepted at t+3s.
	_, fQ, _ := tr.BeginObservation("pg.json", "fp-pg", now.Add(2*time.Second))
	tr.RecordAccount("pg.json", "pg", "ms_live_pg...", "fp-pg", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 1, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 2.4, BalanceUSD: 3.0, HeldUSD: 0.6, InFlightDesigns: 1, EstimatedPerDesignUSD: 0.6, DesignsLeft: 4},
	}, fQ, now.Add(2*time.Second))
	tr.MarkReservationAccepted("pg.json", "rLocal", f, now.Add(3*time.Second))
	if tr.TryReserve("pg.json", "rThird", f, now.Add(4*time.Second)) {
		t.Fatal("external Playground job hid local reservation and admitted 3rd job")
	}

	// 2. Overlapping mid-POST refresh (startedAt <= LastCheckedAt < acceptedAt) must mark StateHeld
	// on release (blocking premature admission until async refresh finishes) without double-debiting.
	_, f1, _ := tr.BeginObservation("one.json", "fp-1", now)
	tr.RecordAccount("one.json", "one", "ms_live_1...", "fp-1", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, f1, now)
	if !tr.TryReserve("one.json", "r1", f1, now.Add(time.Second)) {
		t.Fatal("r1 reserve failed")
	}
	_, fMid, _ := tr.BeginObservation("one.json", "fp-1", now.Add(2*time.Second))
	tr.RecordAccount("one.json", "one", "ms_live_1...", "fp-1", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fMid, now.Add(2*time.Second))
	tr.MarkReservationAccepted("one.json", "r1", f1, now.Add(3*time.Second))
	tr.ReleaseReservation("one.json", "r1", f1, now.Add(4*time.Second))
	if st, _ := tr.Get("one.json", now.Add(4*time.Second)); st.State != juice.StateHeld || st.DesignsLeft != 1 {
		t.Fatalf("expected overlapping mid-POST release to mark StateHeld without double-debit, got %+v", st)
	}
	if tr.TryReserve("one.json", "r2", f1, now.Add(4*time.Second)) {
		t.Fatal("overlap recovery admitted r2 before async reconciliation")
	}

	// 3. Exact duplicate api_key with null second value must be rejected, exact proxy_url beats PROXY_URL & proxy-url.
	if _, matched, err := juice.ParseStoredAuth([]byte(`{"type":"juice","api_key":"ms_live_real_key_1234567","api_key":null}`)); !matched || err == nil {
		t.Fatalf("expected duplicate api_key+null to be rejected, got matched=%v err=%v", matched, err)
	}
	parsed, matched, err := juice.ParseStoredAuth([]byte(`{"type":"juice","api_key":"ms_live_real_key_1234567","proxy-url":"direct"}`))
	if !matched || err != nil || parsed.ProxyURL != "direct" {
		t.Fatalf("expected legacy proxy-url=direct to be honored when proxy_url absent, got matched=%v err=%v proxy=%q", matched, err, parsed.ProxyURL)
	}
	parsedCanon, matched, err := juice.ParseStoredAuth([]byte(`{"type":"juice","api_key":"ms_live_real_key_1234567","proxy_url":"direct","PROXY_URL":"http://127.0.0.1:8080"}`))
	if !matched || err != nil || parsedCanon.ProxyURL != "direct" {
		t.Fatalf("expected exact proxy_url=direct to win over PROXY_URL, got matched=%v err=%v proxy=%q", matched, err, parsedCanon.ProxyURL)
	}

	// 4. Concurrent quota snapshot must NOT erase a 429 Retry-After cooldown, and Prune must NOT delete an account refreshed after listStartedAt.
	_, f429, _ := tr.BeginObservation("rl.json", "fp-rl", now)
	tr.RecordAccount("rl.json", "rl", "ms_live_rl...", "fp-rl", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f429, now)
	_, fCreate, _ := tr.BeginObservation("rl.json", "fp-rl", now.Add(time.Second))
	_, fMidSnap, _ := tr.BeginObservation("rl.json", "fp-rl", now.Add(2*time.Second))
	tr.RecordAccount("rl.json", "rl", "ms_live_rl...", "fp-rl", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fMidSnap, now.Add(2*time.Second))
	// 429 arrives for create started at t+1s (before mid snapshot at t+2s).
	tr.RecordAPIError("rl.json", "fp-rl", &juice.APIError{HTTPStatus: 429, Code: "TOO_MANY_REQUESTS", WireCode: "TOO_MANY_REQUESTS", RetryAfterSeconds: 30}, fCreate, now.Add(3*time.Second))
	if st, _ := tr.Get("rl.json", now.Add(3*time.Second)); st.State != juice.StateConcurrencyLimited {
		t.Fatalf("mid-POST quota snapshot erased 429 cooldown: %+v", st)
	}
	invR, seqR, _ := tr.BeginInventorySnapshot()
	// Account watermark is at t+2s; listing started at t+1s -> Prune must NOT delete rl.json!
	tr.Prune(map[string]struct{}{}, invR, seqR, now.Add(time.Second))
	if _, exists := tr.Get("rl.json", now.Add(3*time.Second)); !exists {
		t.Fatal("Prune deleted account that received newer observation after listStartedAt")
	}

	// 4. Quiesce followed by reconfigure rollback with invalid YAML must clear stopping and keep plugin operational.
	a := newApplication(func(method string, payload any, dst any) error { return nil })
	defer a.stop()
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\n"),
	})
	_ = callApp(t, a, pluginabi.MethodPluginQuiesce, struct{}{})
	_ = callApp(t, a, pluginabi.MethodPluginReconfigure, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("bogus_invalid: 1\n"),
	})
	if ctx, ok := a.beginWork(); !ok || ctx == nil {
		t.Fatal("rollback reconfigure with invalid YAML left plugin stopped")
	} else {
		a.endWork()
	}

	// 5. Round 20 regressions:
	// - Non-string ignored PROXY_URL / proxy-url must not reject valid canonical proxy_url.
	if p, ok, err := juice.ParseStoredAuth([]byte(`{"type":"juice","api_key":"ms_live_real_key_1234567","proxy_url":"direct","PROXY_URL":42,"proxy-url":99}`)); !ok || err != nil || p.ProxyURL != "direct" {
		t.Fatalf("ignored non-string proxy aliases broke ParseStoredAuth: ok=%v err=%v proxy=%q", ok, err, p.ProxyURL)
	}
	// - MarkUnknown must preserve live serverCooldownUntil and block admission/pick during cooldown.
	_, fCD, _ := tr.BeginObservation("cd.json", "fp-cd", now)
	tr.RecordAPIError("cd.json", "fp-cd", &juice.APIError{HTTPStatus: 429, Code: "TOO_MANY_REQUESTS", WireCode: "TOO_MANY_REQUESTS", RetryAfterSeconds: 60}, fCD, now)
	tr.MarkUnknown("cd.json", fCD)
	if tr.TryReserve("cd.json", "rCD", fCD, now.Add(5*time.Second)) {
		t.Fatal("MarkUnknown cleared live 429 serverCooldownUntil")
	}
	// - Overlap recovery (needsReconcile) must block admission even after HeldCooldown expires until fresh RecordAccount.
	if tr.TryReserve("one.json", "rLate", f1, now.Add(5*time.Minute)) {
		t.Fatal("overlap needsReconcile allowed admission after HeldCooldown expired before fresh RecordAccount")
	}
	// - Intervening 429 (StateConcurrencyLimited) must NOT suppress local debit on completed job release.
	_, f429d, _ := tr.BeginObservation("d429.json", "fp-429d", now)
	tr.RecordAccount("d429.json", "d429", "ms_live_4...", "fp-429d", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 1.2, BalanceUSD: 1.2, EstimatedPerDesignUSD: 0.6, DesignsLeft: 2},
	}, f429d, now)
	if !tr.TryReserve("d429.json", "rOk", f429d, now.Add(time.Second)) {
		t.Fatal("rOk reserve failed")
	}
	tr.MarkReservationAccepted("d429.json", "rOk", f429d, now.Add(2*time.Second))
	tr.RecordAPIError("d429.json", "fp-429d", &juice.APIError{HTTPStatus: 429, Code: "TOO_MANY_REQUESTS", WireCode: "TOO_MANY_REQUESTS", RetryAfterSeconds: 30}, f429d, now.Add(3*time.Second))
	tr.ReleaseReservation("d429.json", "rOk", f429d, now.Add(4*time.Second))
	if st, _ := tr.Get("d429.json", now.Add(4*time.Second)); st.DesignsLeft != 1 || st.State != juice.StateConcurrencyLimited {
		t.Fatalf("expected debit to DesignsLeft=1 while preserving StateConcurrencyLimited, got %+v", st)
	}
	// - Provisional reconciliation adoption (no verified RecordAccount) must NOT prevent same-pass Prune on deletion.
	invProv, seqProv, _ := tr.BeginInventorySnapshot()
	preProv, _ := tr.BeginRefreshObservation("prov.json", seqProv, now.Add(time.Second))
	_, _, _ = tr.AdoptKeyWithFence("prov.json", "fp-prov", preProv, now.Add(2*time.Second))
	tr.Prune(map[string]struct{}{}, invProv, seqProv, now.Add(time.Second))
	if _, exists := tr.Get("prov.json", now.Add(3*time.Second)); exists {
		t.Fatal("provisional adoption prevented same-pass Prune after file deletion")
	}

	// 6. Round 21 regressions:
	// - 402 losing watermark race against mid-POST snapshot synchronously blocks admission via needsReconcile.
	_, f402w, _ := tr.BeginObservation("w402.json", "fp-w402", now)
	tr.RecordAccount("w402.json", "w402", "ms_live_w...", "fp-w402", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f402w, now)
	_, fCreate402, _ := tr.BeginObservation("w402.json", "fp-w402", now.Add(time.Second))
	_, fMid402, _ := tr.BeginObservation("w402.json", "fp-w402", now.Add(2*time.Second))
	tr.RecordAccount("w402.json", "w402", "ms_live_w...", "fp-w402", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fMid402, now.Add(2*time.Second))
	tr.RecordAPIError("w402.json", "fp-w402", &juice.APIError{HTTPStatus: 402, Code: "INSUFFICIENT_FUNDS", WireCode: "INSUFFICIENT_FUNDS"}, fCreate402, now.Add(3*time.Second))
	if tr.TryReserve("w402.json", "rAfter402", f402w, now.Add(3*time.Second)) {
		t.Fatal("402 losing watermark race did not synchronously block admission")
	}
	// Effective state & dashboard Summary must report StateHeld (NOT StateAvailable) while needsReconcile is set.
	if st402, _ := tr.Get("w402.json", now.Add(3*time.Second)); st402.State != juice.StateHeld {
		t.Fatalf("expected StateHeld while needsReconcile is set, got %s", st402.State)
	}
	// Earlier in-flight quota read (started at t+2.5s < t+3s observation of 402) must NOT clear needsReconcile!
	_, fStaleQ, _ := tr.BeginObservation("w402.json", "fp-w402", now.Add(2500*time.Millisecond))
	if _, accepted := tr.RecordAccount("w402.json", "w402", "ms_live_w...", "fp-w402", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fStaleQ, now.Add(3500*time.Millisecond)); accepted {
		t.Fatal("stale quota read started before 402 observation cleared needsReconcile")
	}
	// - 401 UNAUTHORIZED clears needsReconcile so revoked key returns 503 auth_unavailable, NOT 429 busy!
	_, fRev, _ := tr.BeginObservation("w402.json", "fp-w402", now.Add(4*time.Second))
	tr.RecordAPIError("w402.json", "fp-w402", &juice.APIError{HTTPStatus: 401, Code: "UNAUTHORIZED", WireCode: "UNAUTHORIZED"}, fRev, now.Add(4*time.Second))
	pickRev := tr.PickCandidate([]juice.Candidate{{AuthID: "w402.json", Priority: 1}}, false, now.Add(5*time.Second))
	if !pickRev.Reject || pickRev.HTTPStatus != http.StatusServiceUnavailable || pickRev.RejectCode != "auth_unavailable" {
		t.Fatalf("revoked key after needsReconcile reported wrong status/code: %+v", pickRev)
	}

	// 7. Round 23 regressions:
	// - Delayed quota read started BEFORE 402 observation must NOT overwrite confirmed 402.
	_, fD402, _ := tr.BeginObservation("d402.json", "fp-d402", now)
	tr.RecordAccount("d402.json", "d402", "ms_live_d...", "fp-d402", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fD402, now)
	_, fCr, _ := tr.BeginObservation("d402.json", "fp-d402", now.Add(time.Second))
	_, fStalledQ, _ := tr.BeginObservation("d402.json", "fp-d402", now.Add(2*time.Second))
	tr.RecordAPIError("d402.json", "fp-d402", &juice.APIError{HTTPStatus: 402, Code: "INSUFFICIENT_FUNDS", WireCode: "INSUFFICIENT_FUNDS"}, fCr, now.Add(3*time.Second))
	if _, accepted := tr.RecordAccount("d402.json", "d402", "ms_live_d...", "fp-d402", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fStalledQ, now.Add(4*time.Second)); accepted {
		t.Fatal("delayed quota read started before 402 observation overwrote confirmed 402")
	}
	// - MarkNeedsReconcile blocks admission after ambiguous create until fresh snapshot.
	_, fAmb, _ := tr.BeginObservation("amb.json", "fp-amb", now)
	tr.RecordAccount("amb.json", "amb", "ms_live_a...", "fp-amb", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fAmb, now)
	tr.MarkNeedsReconcile("amb.json", fAmb, now.Add(time.Second))
	if tr.TryReserve("amb.json", "rAmb2", fAmb, now.Add(2*time.Second)) {
		t.Fatal("MarkNeedsReconcile did not block admission after ambiguous create")
	}

	// 8. Round 24 regressions:
	// - Repeated 401 in stale-fence branch still advances watermark so delayed enabled snapshot cannot reopen revoked key.
	_, fR1, _ := tr.BeginObservation("rep401.json", "fp-r401", now)
	_, fR2, _ := tr.BeginObservation("rep401.json", "fp-r401", now.Add(time.Second))
	tr.RecordAPIError("rep401.json", "fp-r401", &juice.APIError{HTTPStatus: 401, Code: "UNAUTHORIZED", WireCode: "UNAUTHORIZED"}, fR2, now.Add(2*time.Second))
	_, fDelayedOK, _ := tr.BeginObservation("rep401.json", "fp-r401", now.Add(3*time.Second))
	// Older create fR1 returns 401 at t+4s (stale fence < t+2s, state already unauthorized) -> watermark must advance to t+4s!
	tr.RecordAPIError("rep401.json", "fp-r401", &juice.APIError{HTTPStatus: 401, Code: "UNAUTHORIZED", WireCode: "UNAUTHORIZED"}, fR1, now.Add(4*time.Second))
	if _, accepted := tr.RecordAccount("rep401.json", "rep401", "ms_live_r...", "fp-r401", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDelayedOK, now.Add(5*time.Second)); accepted {
		t.Fatal("delayed enabled snapshot reopened revoked key after repeated 401")
	}
	// - Pre-prune credVersion=1 fence must NOT block a recreated credVersion=1 auth via MarkNeedsReconcile.
	_, fOldV1, _ := tr.BeginObservation("reborn.json", "fp-v1", now)
	invRB, seqRB, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{}, invRB, seqRB, now.Add(time.Second))
	_, fNewV1 := tr.RecordAuthoritativeKey("reborn.json", "fp-v1-new", now.Add(2*time.Second))
	tr.RecordAccount("reborn.json", "reborn", "ms_live_rb...", "fp-v1-new", juice.AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: juice.AccountLimits{MaxActiveJobs: &max2},
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fNewV1, now.Add(2*time.Second))
	tr.MarkNeedsReconcile("reborn.json", fOldV1, now.Add(3*time.Second))
	if !tr.TryReserve("reborn.json", "rNew", fNewV1, now.Add(3*time.Second)) {
		t.Fatal("pre-prune MarkNeedsReconcile blocked recreated auth")
	}

	// 9. Round 25 regression: explicit empty req.Host.ProxyURL must NOT fall back to stale cachedHostProxy.
	aProxy := newApplication(func(method string, payload any, dst any) error { return nil })
	defer aProxy.stop()
	aProxy.recordHostSummary(pluginapi.HostConfigSummary{ProxyURL: "http://127.0.0.1:8888"})
	if got := aProxy.resolveProxyURL(juice.DefaultConfig(), "", "", true); got != "" {
		t.Fatalf("explicit empty req.Host.ProxyURL fell back to stale cachedHostProxy: %q", got)
	}
	if got := aProxy.resolveProxyURL(juice.DefaultConfig(), "", "", false); got != "http://127.0.0.1:8888" {
		t.Fatalf("call without req.Host should still use cachedHostProxy, got %q", got)
	}

	// 10. Round 26 regressions:
	// - Large integer precision (>2^53) preserved in canonicalJSONHash and jsonBytesEqual.
	big1 := []byte(`{"type":"juice","api_key":"ms_live_big_int_1234567","external_id":9007199254740992}`)
	big2 := []byte(`{"type":"juice","api_key":"ms_live_big_int_1234567","external_id":9007199254740993}`)
	if canonicalJSONHash(big1) == canonicalJSONHash(big2) || jsonBytesEqual(big1, big2) {
		t.Fatal("large integer difference lost in canonicalJSONHash / jsonBytesEqual")
	}
	// - Adding a duplicate key for a disabled CPA credential must NOT add it to pool totals.
	srvDis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_dis","name":"dis","prefix":"ms_live_dis"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srvDis.Close()
	aDis := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"dis.json","name":"dis.json","provider":"juice","type":"juice","disabled":true,"auth_index":"idx-d"}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_disabled_key_12345"}}`), dst)
		}
		return nil
	})
	defer aDis.stop()
	_ = callApp(t, aDis, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDis.URL + "\n"),
	})
	aDis.recordHostSummary(pluginapi.HostConfigSummary{})
	disEnv := callApp(t, aDis, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_disabled_key_12345"}`),
	})
	var mrDis pluginapi.ManagementResponse
	_ = json.Unmarshal(disEnv.Result, &mrDis)
	if mrDis.StatusCode != http.StatusOK || !strings.Contains(string(mrDis.Body), `"already_exists":true`) {
		t.Fatalf("expected idempotent 200 for disabled duplicate, got %d: %s", mrDis.StatusCode, string(mrDis.Body))
	}
	if sum := aDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("duplicate add put disabled CPA credential back in pool totals: %+v", sum)
	}
	// Disabled credential must also be rejected by verifyCommittedKey so quota.fetch/reset cannot re-add it to pool totals.
	if aDis.verifyCommittedKey("dis.json", juice.KeyFingerprint("ms_live_disabled_key_12345")) {
		t.Fatal("verifyCommittedKey accepted disabled CPA credential")
	}
	// Round 28 regression: quota.fetch and quota.reset on a never-tracked disabled
	// CPA credential must NOT insert it into tracker/pool totals.
	qDisEnv := callApp(t, aDis, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "dis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	if !qDisEnv.OK {
		t.Fatalf("quota.fetch on disabled credential should still return live quota: %+v", qDisEnv.Error)
	}
	if sum := aDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("quota.fetch added disabled CPA credential to pool totals: %+v", sum)
	}
	qrDisEnv := callApp(t, aDis, pluginabi.MethodQuotaReset, pluginapi.QuotaResetRequest{
		AuthID:      "dis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	var qrDisResp pluginapi.QuotaResetResponse
	_ = json.Unmarshal(qrDisEnv.Result, &qrDisResp)
	if qrDisResp.Success {
		t.Fatalf("quota.reset should not report Success=true for disabled CPA credential: %+v", qrDisResp)
	}
	if sum := aDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("quota.reset added disabled CPA credential to pool totals: %+v", sum)
	}

	// Round 29 regressions:
	// - Tracked credential disabled before reconciliation: quota.fetch must NOT update pool state and quota.reset must report Success=false.
	_, fDisPre, _ := aDis.tracker.BeginObservation("dis.json", juice.KeyFingerprint("ms_live_disabled_key_12345"), time.Now())
	aDis.tracker.RecordAccount("dis.json", "old", "ms_live_dis", juice.KeyFingerprint("ms_live_disabled_key_12345"), juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 0, BalanceUSD: 0, DesignsLeft: 0, EstimatedPerDesignUSD: 0.60},
	}, fDisPre, time.Now())
	qPreEnv := callApp(t, aDis, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "dis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	if !qPreEnv.OK {
		t.Fatalf("quota.fetch on tracked-but-disabled credential failed: %+v", qPreEnv.Error)
	}
	if st, ok := aDis.tracker.Get("dis.json", time.Now()); !ok || st.DesignsLeft != 0 {
		t.Fatalf("quota.fetch updated pool state for disabled credential before reconciliation: ok=%v st=%+v", ok, st)
	}
	qrPreEnv := callApp(t, aDis, pluginabi.MethodQuotaReset, pluginapi.QuotaResetRequest{
		AuthID:      "dis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	var qrPreResp pluginapi.QuotaResetResponse
	_ = json.Unmarshal(qrPreEnv.Result, &qrPreResp)
	if qrPreResp.Success {
		t.Fatalf("quota.reset reported Success=true for disabled tracked credential: %+v", qrPreResp)
	}
	// - Pruned/tombstoned disabled credential: quota.fetch must STILL return live quota (not 409) without re-adding to pool.
	pruneNow := time.Now().Add(time.Second)
	pruneEpoch, listSeq, _ := aDis.tracker.BeginInventorySnapshot()
	aDis.tracker.Prune(map[string]struct{}{}, pruneEpoch, listSeq, pruneNow)
	qPrunedEnv := callApp(t, aDis, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "dis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	if !qPrunedEnv.OK {
		t.Fatalf("quota.fetch on pruned disabled credential discarded live response: %+v", qPrunedEnv.Error)
	}
	if sum := aDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("quota.fetch on pruned disabled credential re-added it to pool: %+v", sum)
	}
	// - isHostCallbackAlive must treat callback instance mismatch errors as not alive.
	aMismatch := newApplication(func(method string, payload any, dst any) error {
		return errors.New("callback instance mismatch")
	})
	defer aMismatch.stop()
	if aMismatch.isHostCallbackAlive("cb-stale") {
		t.Fatal("isHostCallbackAlive treated callback instance mismatch as alive")
	}

	// Round 30 regressions:
	// - Deleted untracked credential on quota.fetch / quota.reset must NOT create a pool record.
	aGone := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[]}`), dst)
		}
		return nil
	})
	defer aGone.stop()
	_ = callApp(t, aGone, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDis.URL + "\n"),
	})
	qGone := callApp(t, aGone, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "deleted-untracked.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_deleted_untracked_1"}`),
	})
	if qGone.OK {
		t.Fatal("expected quota.fetch on deleted untracked credential to fail with 409")
	}
	if sum := aGone.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("quota.fetch added deleted untracked credential to pool: %+v", sum)
	}
	// - Disabling a credential mid-GetAccount must NOT update pool totals or return Success=true on quota.reset.
	var midDisabled atomic.Bool
	srvMidDis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		midDisabled.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_mid","name":"mid","prefix":"ms_live_mid"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srvMidDis.Close()
	aMidDis := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			if midDisabled.Load() {
				return json.Unmarshal([]byte(`{"files":[{"id":"mid.json","name":"mid.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
			}
			return json.Unmarshal([]byte(`{"files":[{"id":"mid.json","name":"mid.json","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_mid_disable_123456"}}`), dst)
		}
		return nil
	})
	defer aMidDis.stop()
	_ = callApp(t, aMidDis, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvMidDis.URL + "\n"),
	})
	aMidDis.recordHostSummary(pluginapi.HostConfigSummary{})
	qrMid := callApp(t, aMidDis, pluginabi.MethodQuotaReset, pluginapi.QuotaResetRequest{
		AuthID:      "mid.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_mid_disable_123456"}`),
	})
	var qrMidResp pluginapi.QuotaResetResponse
	_ = json.Unmarshal(qrMid.Result, &qrMidResp)
	if qrMidResp.Success {
		t.Fatalf("quota.reset returned Success=true after credential was disabled during GetAccount: %+v", qrMidResp)
	}
	// Reconciliation disabling mid-GetAccount must drop it from pool via Prune.
	midDisabled.Store(false)
	refreshed, _ := aMidDis.refreshAllAccounts(context.Background())
	if refreshed != 0 {
		t.Fatalf("expected 0 refreshed after mid-GetAccount disable, got %d", refreshed)
	}
	if sum := aMidDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("reconciliation kept mid-disabled credential in pool: %+v", sum)
	}
	// - Hot reconfigure must signal reconcilerWake to rearm the refresh timer.
	aTimer := newApplication(func(method string, payload any, dst any) error { return nil })
	defer aTimer.stop()
	// Drain any initial signal.
	select {
	case <-aTimer.reconcilerWake:
	default:
	}
	_ = callApp(t, aTimer, pluginabi.MethodPluginReconfigure, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: false\nquota_cache_seconds: 5\n"),
	})
	select {
	case <-aTimer.reconcilerWake:
	case <-time.After(time.Second):
		t.Fatal("configure did not signal reconcilerWake to rearm refresh timer")
	}

	// Round 31 regressions:
	// 1. Unrelated reconfigure with same quota_cache_seconds must NOT reset the refresh timer.
	_ = callApp(t, aTimer, pluginabi.MethodPluginReconfigure, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: false\nquota_cache_seconds: 5\n"),
	})
	select {
	case <-aTimer.reconcilerWake:
		t.Fatal("unrelated reconfigure with unchanged quota_cache_seconds signaled reconcilerWake")
	default:
	}

	// 2. Mid-fetch disable of an untracked active credential must NOT leave a provisional record in TotalAccounts.
	midDisabled.Store(false)
	aProv := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			if midDisabled.Load() {
				return json.Unmarshal([]byte(`{"files":[{"id":"prov.json","name":"prov.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
			}
			return json.Unmarshal([]byte(`{"files":[{"id":"prov.json","name":"prov.json","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_provisional_12345"}}`), dst)
		}
		return nil
	})
	defer aProv.stop()
	_ = callApp(t, aProv, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvMidDis.URL + "\n"),
	})
	qProv := callApp(t, aProv, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "prov.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_provisional_12345"}`),
	})
	if !qProv.OK {
		t.Fatalf("quota.fetch on mid-disabled credential should return live quota: %+v", qProv.Error)
	}
	if sum := aProv.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("mid-fetch disable left provisional account in pool totals: %+v", sum)
	}

	// 3. Pruned credential with an active reservation must be excluded from Summary immediately and tombstoned on release.
	trPrune := juice.NewTracker(juice.DefaultConfig())
	nowP := time.Now()
	_, fP, _ := trPrune.BeginObservation("res-dis.json", "fp-p", nowP)
	trPrune.RecordAccount("res-dis.json", "p", "ms_live_p", "fp-p", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fP, nowP)
	if !trPrune.TryReserve("res-dis.json", "r1", fP, nowP.Add(time.Second)) {
		t.Fatal("expected TryReserve to succeed")
	}
	epP, lsP, _ := trPrune.BeginInventorySnapshot()
	trPrune.Prune(map[string]struct{}{}, epP, lsP, nowP.Add(2*time.Second))
	if sum := trPrune.Summary(nowP.Add(2 * time.Second)); sum.TotalAccounts != 0 || sum.TotalBalanceUSD != 0 {
		t.Fatalf("Prune retained disabled/deleted balance in Summary while reservation active: %+v", sum)
	}
	// Round 32 regression 1: prunedPending credential must reject new TryReserve!
	if trPrune.TryReserve("res-dis.json", "r2", fP, nowP.Add(2500*time.Millisecond)) {
		t.Fatal("TryReserve admitted a new job on a prunedPending credential")
	}
	trPrune.ReleaseReservation("res-dis.json", "r1", fP, nowP.Add(3*time.Second))
	if _, ok := trPrune.Get("res-dis.json", nowP.Add(3*time.Second)); ok {
		t.Fatal("expected prunedPending record to be deleted once last reservation released")
	}

	// Round 32 regression 2 & 3:
	// - Deferred adoption with obsStartedAt must NOT discard the first quota snapshot.
	// - Re-enabled credential with a verified RecordAccount clears prunedPending so finishing an old job does not delete it.
	trR32 := juice.NewTracker(juice.DefaultConfig())
	t0 := time.Now()
	_, fNew0, _, _ := trR32.PeekObservationWithExists("new-r32.json", "fp-new", t0)
	_, fAd, okAd := trR32.AdoptVerifiedKey("new-r32.json", "fp-new", fNew0, fNew0.StartedAt)
	if !okAd {
		t.Fatal("expected AdoptVerifiedKey to succeed for new key")
	}
	stAd, accAd := trR32.RecordAccount("new-r32.json", "n", "ms_live_n", "fp-new", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fAd, t0.Add(time.Second))
	if !accAd || stAd.DesignsLeft != 5 {
		t.Fatalf("deferred adoption discarded first quota snapshot: acc=%v st=%+v", accAd, stAd)
	}
	// Disable -> prune while reservation active -> re-enable & RecordAccount -> release old reservation must NOT delete!
	if !trR32.TryReserve("new-r32.json", "old-job", fAd, t0.Add(2*time.Second)) {
		t.Fatal("expected TryReserve to succeed")
	}
	ep32, ls32, _ := trR32.BeginInventorySnapshot()
	trR32.Prune(map[string]struct{}{}, ep32, ls32, t0.Add(3*time.Second))
	_, fReEnable, _ := trR32.PeekObservation("new-r32.json", "fp-new", t0.Add(4*time.Second))
	if _, okRe := trR32.RecordAccount("new-r32.json", "n", "ms_live_n", "fp-new", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fReEnable, t0.Add(4*time.Second)); !okRe {
		t.Fatal("expected re-enabled RecordAccount to succeed")
	}
	trR32.ReleaseReservation("new-r32.json", "old-job", fAd, t0.Add(5*time.Second))
	if sum := trR32.Summary(t0.Add(5 * time.Second)); sum.TotalAccounts != 1 {
		t.Fatalf("finishing old job deleted re-enabled account: %+v", sum)
	}

	// Round 32 regression 4: quota.fetch must return 409 (not A's balance) when A is replaced by disabled key B mid-GetAccount.
	var replacedWithDisabledB atomic.Bool
	srvR32 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replacedWithDisabledB.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_a","name":"a","prefix":"ms_live_a"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":9,"balance_usd":9,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":15,"billing_exempt":false}}}}`))
	}))
	defer srvR32.Close()
	aR32 := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			if replacedWithDisabledB.Load() {
				return json.Unmarshal([]byte(`{"files":[{"id":"rotdis.json","name":"rotdis.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
			}
			return json.Unmarshal([]byte(`{"files":[{"id":"rotdis.json","name":"rotdis.json","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			if replacedWithDisabledB.Load() {
				return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_key_B_disabled_123"}}`), dst)
			}
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_key_A_active_12345"}}`), dst)
		}
		return nil
	})
	defer aR32.stop()
	_ = callApp(t, aR32, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvR32.URL + "\n"),
	})
	qR32 := callApp(t, aR32, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "rotdis.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_key_A_active_12345"}`),
	})
	if qR32.OK {
		t.Fatal("quota.fetch returned key A's balance after credential was replaced by disabled key B")
	}

	// Round 33 regressions:
	// 1. Pre-prune RecordAccount must NOT clear prunedPending, and stalled old Prune must NOT re-mark a freshly re-enabled wallet.
	trR33 := juice.NewTracker(juice.DefaultConfig())
	t33 := time.Now()
	_, f33Init, _ := trR33.BeginObservation("r33.json", "fp-33", t33)
	trR33.RecordAccount("r33.json", "r33", "ms_live_33", "fp-33", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f33Init, t33)
	if !trR33.TryReserve("r33.json", "job-1", f33Init, t33.Add(time.Second)) {
		t.Fatal("expected TryReserve to succeed")
	}
	// Capture pre-prune fence, then prune (marks prunedPending + bumps pruneSeq).
	_, fPrePrune, _ := trR33.PeekObservation("r33.json", "fp-33", t33.Add(2*time.Second))
	ep33a, ls33a, _ := trR33.BeginInventorySnapshot()
	trR33.Prune(map[string]struct{}{}, ep33a, ls33a, t33.Add(3*time.Second))
	if _, ok := trR33.RecordAccount("r33.json", "r33", "ms_live_33", "fp-33", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fPrePrune, t33.Add(4*time.Second)); ok {
		t.Fatal("pre-prune RecordAccount cleared prunedPending")
	}
	if sum := trR33.Summary(t33.Add(4 * time.Second)); sum.TotalAccounts != 0 {
		t.Fatalf("pre-prune write restored disabled wallet to Summary: %+v", sum)
	}
	// Reverse direction: start old inventory snapshot at t+5s, then re-enable & RecordAccount at t+6s,
	// then run old Prune(t+5s): freshness check must protect it from prunedPending!
	ep33b, ls33b, _ := trR33.BeginInventorySnapshot()
	_, fPostRe, _ := trR33.PeekObservation("r33.json", "fp-33", t33.Add(6*time.Second))
	if _, ok := trR33.RecordAccount("r33.json", "r33", "ms_live_33", "fp-33", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fPostRe, t33.Add(6*time.Second)); !ok {
		t.Fatal("expected post-prune re-enabled RecordAccount to succeed")
	}
	trR33.Prune(map[string]struct{}{}, ep33b, ls33b, t33.Add(5*time.Second))
	trR33.ReleaseReservation("r33.json", "job-1", f33Init, t33.Add(7*time.Second))
	if sum := trR33.Summary(t33.Add(7 * time.Second)); sum.TotalAccounts != 1 {
		t.Fatalf("stalled old Prune marked re-enabled wallet prunedPending and deleted it on release: %+v", sum)
	}

	// 2. quota.fetch starting on disabled key A must still return 409 if A is replaced by key B during GetAccount.
	var swappedFromDisabledA atomic.Bool
	srvDisSwap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		swappedFromDisabledA.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_da","name":"da","prefix":"ms_live_da"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":6,"balance_usd":6,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":10,"billing_exempt":false}}}}`))
	}))
	defer srvDisSwap.Close()
	aDisSwap := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"dis-swap.json","name":"dis-swap.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			if swappedFromDisabledA.Load() {
				return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_key_B_swapped_123"}}`), dst)
			}
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_key_A_disabled_12"}}`), dst)
		}
		return nil
	})
	defer aDisSwap.stop()
	_ = callApp(t, aDisSwap, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDisSwap.URL + "\n"),
	})
	qDisSwap := callApp(t, aDisSwap, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "dis-swap.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_key_A_disabled_12"}`),
	})
	if qDisSwap.OK {
		t.Fatal("quota.fetch on initially disabled key A returned A's balance after key was swapped to B")
	}

	// Round 34 regressions:
	// 1. Forced auth.refresh on a disabled credential must NOT add its balance to pool totals.
	refDis := callApp(t, aDis, pluginabi.MethodAuthRefresh, pluginapi.AuthRefreshRequest{
		AuthID:       "dis.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_disabled_key_12345"}`),
	})
	if !refDis.OK {
		t.Fatalf("expected auth.refresh on disabled credential to return ephemeral metadata: %+v", refDis.Error)
	}
	if sum := aDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("forced auth.refresh added disabled wallet to pool totals: %+v", sum)
	}

	// 2. Pre-prune delayed 429 must remain fenced even after the prunedPending wallet is re-enabled.
	trR34 := juice.NewTracker(juice.DefaultConfig())
	t34 := time.Now()
	_, f34Pre, _ := trR34.BeginObservation("r34.json", "fp-34", t34)
	trR34.RecordAccount("r34.json", "r34", "ms_live_34", "fp-34", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f34Pre, t34)
	if !trR34.TryReserve("r34.json", "j34", f34Pre, t34.Add(time.Second)) {
		t.Fatal("expected TryReserve to succeed")
	}
	ep34, ls34, _ := trR34.BeginInventorySnapshot()
	trR34.Prune(map[string]struct{}{}, ep34, ls34, t34.Add(2*time.Second))
	_, f34Re, _ := trR34.PeekObservation("r34.json", "fp-34", t34.Add(3*time.Second))
	if _, ok := trR34.RecordAccount("r34.json", "r34", "ms_live_34", "fp-34", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f34Re, t34.Add(3*time.Second)); !ok {
		t.Fatal("expected re-enabled RecordAccount to succeed")
	}
	// Delayed pre-prune 429 arrives after re-enable: must be fenced by bornAtPruneSeq!
	trR34.RecordAPIError("r34.json", "fp-34", &juice.APIError{HTTPStatus: 429, WireCode: "TOO_MANY_REQUESTS", RetryAfterSeconds: 60}, f34Pre, t34.Add(4*time.Second))
	if st, ok := trR34.Get("r34.json", t34.Add(4*time.Second)); !ok || st.State != juice.StateAvailable {
		t.Fatalf("delayed pre-prune 429 put re-enabled wallet on cooldown: ok=%v st=%+v", ok, st)
	}

	// 3. Registered key within 15s pendingRegistration grace deleted mid-GetAccount must return 409 on quota.fetch.
	var deletedAfterPre atomic.Bool
	srvDelGrace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deletedAfterPre.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k_dg","name":"dg","prefix":"ms_live_dg"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	defer srvDelGrace.Close()
	aDelGrace := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			if deletedAfterPre.Load() {
				return json.Unmarshal([]byte(`{"files":[]}`), dst)
			}
			return json.Unmarshal([]byte(`{"files":[{"id":"dg.json","name":"dg.json","provider":"juice","type":"juice","disabled":false}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_del_grace_123456"}}`), dst)
		}
		return nil
	})
	defer aDelGrace.stop()
	_ = callApp(t, aDelGrace, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDelGrace.URL + "\n"),
	})
	_, fDG, _ := aDelGrace.tracker.BeginObservation("dg.json", juice.KeyFingerprint("ms_live_del_grace_123456"), time.Now())
	aDelGrace.tracker.RecordAccount("dg.json", "dg", "ms_live_dg", juice.KeyFingerprint("ms_live_del_grace_123456"), juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDG, time.Now())
	aDelGrace.tracker.MarkPendingRegistration("dg.json", time.Now().Add(15*time.Second))
	qDG := callApp(t, aDelGrace, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID:      "dg.json",
		Provider:    "juice",
		StorageJSON: []byte(`{"type":"juice","api_key":"ms_live_del_grace_123456"}`),
	})
	if qDG.OK {
		t.Fatal("quota.fetch returned deleted credential's balance during stale registration grace")
	}

	// Round 35 regressions:
	// 1. PickCandidate must skip prunedPending wallets so scheduler never picks what TryReserve rejects.
	trPick35 := juice.NewTracker(juice.DefaultConfig())
	t35 := time.Now()
	_, fLow35, _ := trPick35.BeginObservation("low35.json", "fp-low35", t35)
	trPick35.RecordAccount("low35.json", "low", "ms_live_l", "fp-low35", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 1.2, BalanceUSD: 1.2, EstimatedPerDesignUSD: 0.6, DesignsLeft: 2},
	}, fLow35, t35)
	_, fHigh35, _ := trPick35.BeginObservation("high35.json", "fp-high35", t35)
	trPick35.RecordAccount("high35.json", "high", "ms_live_h", "fp-high35", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fHigh35, t35)
	if !trPick35.TryReserve("low35.json", "job-low", fLow35, t35.Add(time.Second)) {
		t.Fatal("expected TryReserve on low35")
	}
	ep35, ls35, _ := trPick35.BeginInventorySnapshot()
	trPick35.Prune(map[string]struct{}{"high35.json": {}}, ep35, ls35, t35.Add(2*time.Second))
	pick35 := trPick35.PickCandidate([]juice.Candidate{{AuthID: "low35.json"}, {AuthID: "high35.json"}}, false, t35.Add(3*time.Second))
	if !pick35.Handled || pick35.AuthID != "high35.json" {
		t.Fatalf("PickCandidate selected prunedPending wallet instead of high35.json: %+v", pick35)
	}

	// 2. Disabled wallet within 15s registration grace must be pruned immediately by refreshAllAccounts.
	aDisGrace := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"dis-grace.json","name":"dis-grace.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_dis_grace_key_1234","disabled":true}}`), dst)
		}
		return nil
	})
	defer aDisGrace.stop()
	_ = callApp(t, aDisGrace, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\n"),
	})
	aDisGrace.recordHostSummary(pluginapi.HostConfigSummary{})
	_, fDG35, _ := aDisGrace.tracker.BeginObservation("dis-grace.json", juice.KeyFingerprint("ms_live_dis_grace_key_1234"), time.Now())
	aDisGrace.tracker.RecordAccount("dis-grace.json", "dg", "ms_live_dg", juice.KeyFingerprint("ms_live_dis_grace_key_1234"), juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDG35, time.Now())
	aDisGrace.tracker.MarkPendingRegistration("dis-grace.json", time.Now().Add(15*time.Second))
	_, _ = aDisGrace.refreshAllAccounts(context.Background())
	if sum := aDisGrace.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("registration grace kept disabled wallet in pool totals: %+v", sum)
	}

	// Round 36 regressions:
	// 1. Disabled credential must be rejected by executor.execute before calling Juice POST /v1/generations.
	var genCalls atomic.Int32
	srvNoBill := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		genCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srvNoBill.Close()
	aNoBill := newApplication(func(method string, payload any, dst any) error {
		switch method {
		case pluginabi.MethodHostAuthList:
			return json.Unmarshal([]byte(`{"files":[{"id":"dis-exec.json","name":"dis-exec.json","provider":"juice","type":"juice","disabled":true}]}`), dst)
		case pluginabi.MethodHostAuthGet:
			return json.Unmarshal([]byte(`{"json":{"type":"juice","api_key":"ms_live_dis_exec_key_12345"}}`), dst)
		}
		return nil
	})
	defer aNoBill.stop()
	_ = callApp(t, aNoBill, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvNoBill.URL + "\n"),
	})
	_, fDE, _ := aNoBill.tracker.BeginObservation("dis-exec.json", juice.KeyFingerprint("ms_live_dis_exec_key_12345"), time.Now())
	aNoBill.tracker.RecordAccount("dis-exec.json", "de", "ms_live_de", juice.KeyFingerprint("ms_live_dis_exec_key_12345"), juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDE, time.Now())
	execDis := callApp(t, aNoBill, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthID":          "dis-exec.json",
		"AuthProvider":    "juice",
		"Model":           "juice-1",
		"OriginalRequest": []byte(`{"model":"juice-1","messages":[{"role":"user","content":"Make a page"}]}`),
		"StorageJSON":     []byte(`{"type":"juice","api_key":"ms_live_dis_exec_key_12345"}`),
	})
	if execDis.OK || genCalls.Load() != 0 {
		t.Fatalf("disabled credential reached POST /v1/generations: ok=%v calls=%d", execDis.OK, genCalls.Load())
	}

	// 2. Stale pre-watcher disabled entry (disk already overwritten with enabled replacement K2) must NOT clear K2's registration grace.
	repDir := t.TempDir()
	repPath := filepath.Join(repDir, "rep.json")
	if err := os.WriteFile(repPath, []byte(`{"type":"juice","api_key":"ms_live_new_replace_k2_123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aRepGrace := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"rep.json","name":"rep.json","path":`+mustJSONString(repPath)+`,"provider":"juice","type":"juice","disabled":true}]}`), dst)
		}
		return nil
	})
	defer aRepGrace.stop()
	_ = callApp(t, aRepGrace, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\n"),
	})
	aRepGrace.recordHostSummary(pluginapi.HostConfigSummary{})
	_, fRep, _ := aRepGrace.tracker.BeginObservation("rep.json", juice.KeyFingerprint("ms_live_new_replace_k2_123"), time.Now())
	aRepGrace.tracker.RecordAccount("rep.json", "rep", "ms_live_k2", juice.KeyFingerprint("ms_live_new_replace_k2_123"), juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fRep, time.Now())
	aRepGrace.tracker.MarkPendingRegistration("rep.json", time.Now().Add(15*time.Second))
	_, _ = aRepGrace.refreshAllAccounts(context.Background())
	if sum := aRepGrace.tracker.Summary(time.Now()); sum.TotalAccounts != 1 {
		t.Fatalf("stale disabled entry cleared replacement key's registration grace: %+v", sum)
	}

	// 3. plugin.reconfigure must block POST /accounts until model.static refreshes HostConfigSummary, even if host.auth.list still has old paths.
	oldDir := t.TempDir()
	oldFile := filepath.Join(oldDir, "existing.json")
	if err := os.WriteFile(oldFile, []byte(`{"type":"juice","api_key":"ms_live_existing_old_dir_1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aAuthDir := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"existing.json","name":"existing.json","path":`+mustJSONString(oldFile)+`,"provider":"juice","type":"juice","disabled":false}]}`), dst)
		}
		return nil
	})
	defer aAuthDir.stop()
	_ = callApp(t, aAuthDir, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: oldDir},
	})
	_ = callApp(t, aAuthDir, pluginabi.MethodPluginReconfigure, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDis.URL + "\n"),
	})
	if _, cachedDir := aAuthDir.getCachedHostInfo(); cachedDir != "" || !aAuthDir.isAwaitingHostSummary() {
		t.Fatalf("plugin.reconfigure did not mark awaitingHostSummary: cachedDir=%q awaiting=%v", cachedDir, aAuthDir.isAwaitingHostSummary())
	}
	addBlocked := callApp(t, aAuthDir, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_new_after_reload_1"}`),
	})
	var mrBlocked pluginapi.ManagementResponse
	_ = json.Unmarshal(addBlocked.Result, &mrBlocked)
	if mrBlocked.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while awaiting HostConfigSummary after reconfigure, got %d: %s", mrBlocked.StatusCode, string(mrBlocked.Body))
	}

	// 4. Round 37 regression: on-disk disabled:true (before CPA watcher updates f.Disabled) must block executor.execute.
	diskDisDir := t.TempDir()
	diskDisPath := filepath.Join(diskDisDir, "disk-dis.json")
	if err := os.WriteFile(diskDisPath, []byte(`{"type":"juice","api_key":"ms_live_disk_dis_key_12345","disabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aDiskDis := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[{"id":"disk-dis.json","name":"disk-dis.json","path":`+mustJSONString(diskDisPath)+`,"provider":"juice","type":"juice","disabled":false}]}`), dst)
		}
		return nil
	})
	defer aDiskDis.stop()
	_ = callApp(t, aDiskDis, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvNoBill.URL + "\n"),
	})
	execDiskDis := callApp(t, aDiskDis, pluginabi.MethodExecutorExecute, map[string]any{
		"AuthID":          "disk-dis.json",
		"AuthProvider":    "juice",
		"Model":           "juice-1",
		"OriginalRequest": []byte(`{"model":"juice-1","messages":[{"role":"user","content":"Make a page"}]}`),
		"StorageJSON":     []byte(`{"type":"juice","api_key":"ms_live_disk_dis_key_12345"}`),
	})
	if execDiskDis.OK || genCalls.Load() != 0 {
		t.Fatalf("disk-disabled credential reached POST /v1/generations: ok=%v calls=%d", execDiskDis.OK, genCalls.Load())
	}

	// Round 38 regressions:
	// 1. Invalid plugin.reconfigure must still invalidate cachedAuthDir & set awaitingHostSummary.
	_ = callApp(t, aAuthDir, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: oldDir},
	})
	_ = callApp(t, aAuthDir, pluginabi.MethodPluginReconfigure, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("base_url: http://evil.example.com\n"),
	})
	if _, cachedDir := aAuthDir.getCachedHostInfo(); cachedDir != "" || !aAuthDir.isAwaitingHostSummary() {
		t.Fatalf("invalid plugin.reconfigure failed to invalidate cachedAuthDir/awaitingHostSummary: dir=%q awaiting=%v", cachedDir, aAuthDir.isAwaitingHostSummary())
	}

	// 2. Duplicate POST /accounts on a disk-disabled file (stale f.Disabled=false) must NOT add to pool and must return disabled:true.
	dupDisEnv := callApp(t, aDiskDis, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_disk_dis_key_12345"}`),
	})
	// Re-point aDiskDis at srvDis so GetAccount succeeds for the duplicate check.
	_ = callApp(t, aDiskDis, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDis.URL + "\n"),
	})
	aDiskDis.recordHostSummary(pluginapi.HostConfigSummary{})
	dupDisEnv = callApp(t, aDiskDis, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_disk_dis_key_12345"}`),
	})
	var mrDupDis pluginapi.ManagementResponse
	_ = json.Unmarshal(dupDisEnv.Result, &mrDupDis)
	if mrDupDis.StatusCode != http.StatusOK || !strings.Contains(string(mrDupDis.Body), `"disabled":true`) {
		t.Fatalf("expected duplicate add on disk-disabled file to return disabled:true, got %d: %s", mrDupDis.StatusCode, string(mrDupDis.Body))
	}
	if sum := aDiskDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("duplicate add on disk-disabled file added it to pool totals: %+v", sum)
	}

	// 3. CreateGenerationWithCheck must stop before retry POST when credential becomes disabled after 503,
	//    and return AmbiguousCreateError because attempt 0 already reached Juice.
	var retryPosts atomic.Int32
	var disabledOnRetry atomic.Bool
	srvRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		retryPosts.Add(1)
		disabledOnRetry.Store(true)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"UNAVAILABLE","message":"temporary"}}`))
	}))
	defer srvRetry.Close()
	clRetry := juice.NewClient(srvRetry.URL, nil)
	_, retryErr := clRetry.CreateGenerationWithCheck(context.Background(), "ms_live_retry_dis_123456", juice.CreateGenerationRequest{Prompt: "hi"}, "idem-r38", func() error {
		if disabledOnRetry.Load() {
			return &juice.APIError{HTTPStatus: http.StatusTooManyRequests, Code: "CREDENTIAL_INACTIVE", Message: "disabled"}
		}
		return nil
	})
	var ambRetry *juice.AmbiguousCreateError
	if retryPosts.Load() != 1 || !errors.As(retryErr, &ambRetry) {
		t.Fatalf("expected 1 POST + AmbiguousCreateError when disabled during retry backoff, got posts=%d err=%v", retryPosts.Load(), retryErr)
	}

	// Round 39 regressions:
	// 1. Pre-POST CREDENTIAL_INACTIVE maps to retryable transient_rate_limit (allowing failover to another key).
	peInact := juice.MapErrorToPluginError(&juice.APIError{HTTPStatus: http.StatusTooManyRequests, Code: "CREDENTIAL_INACTIVE", Message: "disabled"}, juice.DefaultConfig(), false)
	if peInact.Code != pluginabi.ErrorCodeTransientRateLimit || !peInact.Retryable {
		t.Fatalf("CREDENTIAL_INACTIVE did not map to retryable transient_rate_limit: %+v", peInact)
	}
	// 2. Rejected executor call on untracked disk-disabled credential must NOT add a phantom record to pool totals.
	if sum := aDiskDis.tracker.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("rejected executor call left phantom account in pool totals: %+v", sum)
	}
	// 3. Disk-only duplicate (before CPA indexes file) with disabled:true must return disabled:true and empty account.
	diskOnlyDir := t.TempDir()
	diskOnlyFile := filepath.Join(diskOnlyDir, juice.AuthFileName("k_dis", "ms_live_disk_only_dis_1234"))
	if err := os.WriteFile(diskOnlyFile, []byte(`{"type":"juice","api_key":"ms_live_disk_only_dis_1234","disabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	aDiskOnly := newApplication(func(method string, payload any, dst any) error {
		if method == pluginabi.MethodHostAuthList {
			return json.Unmarshal([]byte(`{"files":[]}`), dst)
		}
		return nil
	})
	defer aDiskOnly.stop()
	_ = callApp(t, aDiskOnly, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvDis.URL + "\n"),
	})
	_ = callApp(t, aDiskOnly, pluginabi.MethodModelStatic, pluginapi.StaticModelRequest{
		Host: pluginapi.HostConfigSummary{AuthDir: diskOnlyDir},
	})
	dupDiskOnly := callApp(t, aDiskOnly, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost,
		Path:   "/v0/management/cpa-juice/accounts",
		Body:   []byte(`{"api_key":"ms_live_disk_only_dis_1234"}`),
	})
	var mrDiskOnly pluginapi.ManagementResponse
	_ = json.Unmarshal(dupDiskOnly.Result, &mrDiskOnly)
	if mrDiskOnly.StatusCode != http.StatusOK || !strings.Contains(string(mrDiskOnly.Body), `"disabled":true`) {
		t.Fatalf("disk-only disabled duplicate did not report disabled:true: %d %s", mrDiskOnly.StatusCode, string(mrDiskOnly.Body))
	}

	// Round 40 regressions:
	// 1. RemoveIfUnknown removes provisional unverified record after pre-POST rejection.
	trRem := juice.NewTracker(juice.DefaultConfig())
	_, fRem, _ := trRem.BeginObservation("phantom.json", "fp-ph", time.Now())
	trRem.RemoveIfUnknown("phantom.json", fRem)
	if sum := trRem.Summary(time.Now()); sum.TotalAccounts != 0 {
		t.Fatalf("RemoveIfUnknown left phantom account: %+v", sum)
	}
	// 2. Background probes (refreshAllAccounts & model.for_auth) must NOT call Juice for disk-disabled keys.
	var probeHits atomic.Int32
	srvNoProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvNoProbe.Close()
	_ = callApp(t, aDiskDis, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("enabled: true\nbase_url: " + srvNoProbe.URL + "\n"),
	})
	aDiskDis.recordHostSummary(pluginapi.HostConfigSummary{})
	_, _ = aDiskDis.refreshAllAccounts(context.Background())
	_ = callApp(t, aDiskDis, pluginabi.MethodModelForAuth, pluginapi.AuthModelRequest{
		AuthID:       "disk-dis.json",
		AuthProvider: "juice",
		StorageJSON:  []byte(`{"type":"juice","api_key":"ms_live_disk_dis_key_12345"}`),
	})
	if probeHits.Load() != 0 {
		t.Fatalf("background probes called Juice %d times for disk-disabled key", probeHits.Load())
	}

	// Round 41 regression: GetForKey atomically checks fingerprint + epoch and rejects mismatched key.
	trGK := juice.NewTracker(juice.DefaultConfig())
	nowGK := time.Now()
	_, fGK, _ := trGK.BeginObservation("gk.json", "fp-a", nowGK)
	trGK.RecordAccount("gk.json", "a", "ms_live_a", "fp-a", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 6, BalanceUSD: 6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 10},
	}, fGK, nowGK)
	if st, ok := trGK.GetForKey("gk.json", "fp-a", trGK.Epoch(), nowGK); !ok || st.DesignsLeft != 10 {
		t.Fatalf("GetForKey failed for matching key: ok=%v st=%+v", ok, st)
	}
	if _, ok := trGK.GetForKey("gk.json", "fp-b", trGK.Epoch(), nowGK); ok {
		t.Fatal("GetForKey returned state for mismatched fingerprint")
	}

	// Round 44 regressions:
	// 1. GetVerifiedForFence rejects unverified StateUnknown and mismatched CredVersion after A->B->A rotation.
	trABA := juice.NewTracker(juice.DefaultConfig())
	nowABA := time.Now()
	_, fA1, _ := trABA.BeginObservation("aba.json", "fp-a", nowABA)
	trABA.RecordAccount("aba.json", "a", "ms_live_a", "fp-a", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fA1, nowABA)
	// Rotate A -> B -> A without verifying the new A record yet (StateUnknown, credVersion=3).
	trABA.RecordAuthoritativeKey("aba.json", "fp-b", nowABA.Add(time.Second))
	trABA.RecordAuthoritativeKey("aba.json", "fp-a", nowABA.Add(2*time.Second))
	if _, ok := trABA.GetVerifiedForFence("aba.json", "fp-a", fA1, nowABA.Add(3*time.Second)); ok {
		t.Fatal("GetVerifiedForFence accepted unverified StateUnknown / mismatched CredVersion after A->B->A")
	}
	// 2. CLIENT_DISCONNECTED maps to 499 connection_lifecycle.
	peDisc := juice.MapErrorToPluginError(&juice.APIError{HTTPStatus: 499, Code: "CLIENT_DISCONNECTED", Message: "request canceled"}, juice.DefaultConfig(), false)
	if peDisc.Code != pluginabi.ErrorCodeConnectionLifecycle || peDisc.HTTPStatus != 499 {
		t.Fatalf("CLIENT_DISCONNECTED mapped unexpectedly: %+v", peDisc)
	}

	// Round 45 regressions:
	// 1. GetVerifiedForFence rejects 429-only records (no get_account snapshot yet) and prunedPending records.
	tr45 := juice.NewTracker(juice.DefaultConfig())
	now45 := time.Now()
	_, f45, _ := tr45.BeginObservation("rl-only.json", "fp-45", now45)
	tr45.RecordAPIError("rl-only.json", "fp-45", &juice.APIError{HTTPStatus: 429, WireCode: "TOO_MANY_REQUESTS", RetryAfterSeconds: 10}, f45, now45.Add(time.Second))
	if _, ok := tr45.GetVerifiedForFence("rl-only.json", "fp-45", f45, now45.Add(2*time.Second)); ok {
		t.Fatal("GetVerifiedForFence accepted 429-only record with zero-value credits")
	}
	// Prune-fenced fallback must also be rejected.
	_, f45p, _ := tr45.BeginObservation("pruned-fb.json", "fp-45p", now45)
	tr45.RecordAccount("pruned-fb.json", "p", "ms_live_p", "fp-45p", juice.AccountSnapshot{
		Enabled: true,
		Credits: juice.AccountCredits{AvailableUSD: 3, BalanceUSD: 3, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, f45p, now45)
	if !tr45.TryReserve("pruned-fb.json", "j45", f45p, now45.Add(time.Second)) {
		t.Fatal("expected TryReserve")
	}
	ep45, ls45, _ := tr45.BeginInventorySnapshot()
	tr45.Prune(map[string]struct{}{}, ep45, ls45, now45.Add(2*time.Second))
	if _, ok := tr45.GetVerifiedForFence("pruned-fb.json", "fp-45p", f45p, now45.Add(3*time.Second)); ok {
		t.Fatal("GetVerifiedForFence bypassed prune fence for prunedPending credential")
	}
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
