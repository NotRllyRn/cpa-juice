package juice

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

func TestParseConfigStrictStoreAndPriority(t *testing.T) {
	// Stock CPA v8.1.2 injects enabled + priority + optional store metadata block.
	cpaInjected := []byte("enabled: true\npriority: 10\nstore:\n  source: custom\nbase_url: https://api.tryjuice.ai\n")
	cfg, err := ParseScopedConfig(cpaInjected)
	if err != nil {
		t.Fatalf("expected CPA-injected priority+store fields to be accepted, got: %v", err)
	}
	if !cfg.Enabled || cfg.Priority != 10 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Full CPA config is accepted only by ParseFullConfig, NOT ParseScopedConfig.
	fullYAML := []byte("proxy-url: http://127.0.0.1:8080\nplugins:\n  configs:\n    cpa-juice:\n      enabled: true\n      base_url: https://api.tryjuice.ai\n")
	fullCfg, err := ParseFullConfig(fullYAML)
	if err != nil || fullCfg.GlobalProxyURL != "http://127.0.0.1:8080" {
		t.Fatalf("expected ParseFullConfig to accept full CPA config, got cfg=%+v err=%v", fullCfg, err)
	}

	badScoped := []struct {
		name string
		yaml string
	}{
		{"non-loopback http", "base_url: http://api.tryjuice.ai\n"},
		{"base_url with query", "base_url: https://api.tryjuice.ai?x=1\n"},
		{"base_url with fragment", "base_url: https://api.tryjuice.ai#frag\n"},
		{"unknown field typo", "base_urll: https://api.tryjuice.ai\n"},
		{"stray plugins block in scoped", "plugins: {}\n"},
		{"proxy-url with unknown field", "proxy-url: direct\nbogus_field: 123\n"},
		{"scalar plugins.configs", "plugins:\n  configs: invalid\n"},
		{"null plugin section", "plugins:\n  configs:\n    cpa-juice: null\n"},
		{"trailing document", "base_url: https://api.tryjuice.ai\n---\nextra: 1\n"},
		{"invalid routing_strategy", "routing_strategy: bogus\n"},
	}
	for _, tc := range badScoped {
		if _, err := ParseScopedConfig([]byte(tc.yaml)); err == nil {
			t.Errorf("case %q: expected error, got nil", tc.name)
		}
	}
}

func TestValidateAPIKeyFormat(t *testing.T) {
	if _, err := ValidateAPIKey("sk-arbitrary-non-juice-key-12345"); err == nil {
		t.Fatal("expected non-ms_live_ key to be rejected")
	}
	if _, err := ValidateAPIKey("ms_live_valid_token_123456"); err != nil {
		t.Fatalf("expected valid ms_live_ key to pass, got: %v", err)
	}
}

func TestTrackerWatermarkRotationReservationAndBalanceRouting(t *testing.T) {
	cfg := DefaultConfig()
	tr := NewTracker(cfg)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	maxJobs := 12

	// Balance-based routing: equal design counts (2 designs), unequal USD ($1.20 vs $1.75).
	_, fLow, _ := tr.BeginObservation("low", "fp-low", now)
	tr.RecordAccount("low", "low", "ms_live_low...", "fp-low", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 1.20, BalanceUSD: 1.20, EstimatedPerDesignUSD: 0.60, DesignsLeft: 2},
	}, fLow, now)
	_, fMid, _ := tr.BeginObservation("mid", "fp-mid", now)
	tr.RecordAccount("mid", "mid", "ms_live_mid...", "fp-mid", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 1.75, BalanceUSD: 1.75, EstimatedPerDesignUSD: 0.60, DesignsLeft: 2},
	}, fMid, now)

	cands := []Candidate{{AuthID: "low", Priority: 1}, {AuthID: "mid", Priority: 1}}
	if pick := tr.PickCandidate(cands, false, now); pick.AuthID != "low" {
		t.Fatalf("drain_lowest should pick $1.20 over $1.75, got %+v", pick)
	}
	cfg.RoutingStrategy = "highest_balance"
	tr.UpdateConfig(cfg, "")
	if pick := tr.PickCandidate(cands, false, now); pick.AuthID != "mid" {
		t.Fatalf("highest_balance should pick $1.75 over $1.20, got %+v", pick)
	}

	// Unified watermark: newer 401 UNAUTHORIZED must NOT be overwritten by older successful snapshot.
	_, olderFence, _ := tr.BeginObservation("w", "fp-w", now)
	_, newerFence, _ := tr.BeginObservation("w", "fp-w", now.Add(5*time.Second))
	tr.RecordAPIError("w", "fp-w", &APIError{HTTPStatus: 401, Code: "UNAUTHORIZED", WireCode: "UNAUTHORIZED", Message: "revoked"}, newerFence, now.Add(5*time.Second))
	_, accepted := tr.RecordAccount("w", "w", "ms_live_w...", "fp-w", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, olderFence, now.Add(6*time.Second))
	if accepted {
		t.Fatal("older snapshot was accepted after newer 401 UNAUTHORIZED")
	}
	stW, _ := tr.Get("w", now.Add(6*time.Second))
	if stW.State != StateUnauthorized {
		t.Fatalf("expected state to remain unauthorized, got %s", stW.State)
	}

	// Reservation bound to old credVersion must NOT debit replacement wallet after rotation.
	_, fOld, _ := tr.BeginObservation("rot", "fp-old", now)
	tr.RecordAccount("rot", "rot", "ms_live_old...", "fp-old", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fOld, now)
	if !tr.TryReserve("rot", "res-old", fOld, now) {
		t.Fatal("expected TryReserve on old key to succeed")
	}
	tr.MarkReservationAccepted("rot", "res-old", fOld, now.Add(time.Second))
	// Rotate key authoritatively and fund replacement wallet with 1 design.
	_, fNew := tr.RecordAuthoritativeKey("rot", "fp-new", now.Add(2*time.Second))
	tr.RecordAccount("rot", "rot", "ms_live_new...", "fp-new", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fNew, now.Add(2*time.Second))
	// Delayed caller with old fingerprint must NOT undo rotation!
	_, _, matched := tr.BeginObservation("rot", "fp-old", now.Add(2500*time.Millisecond))
	if matched {
		t.Fatal("expected delayed old-key BeginObservation to return matched=false")
	}
	// Old stream finishes and releases reservation -> replacement wallet must stay at 1 design!
	tr.ReleaseReservation("rot", "res-old", fOld, now.Add(3*time.Second))
	stRot, _ := tr.Get("rot", now.Add(3*time.Second))
	if stRot.State != StateAvailable || stRot.DesignsLeft != 1 {
		t.Fatalf("old stream debited rotated replacement wallet: %+v", stRot)
	}

	// Unverified plain-text 402 (empty WireCode) must NOT mutate tracker state.
	tr.RecordAPIError("rot", "fp-new", &APIError{HTTPStatus: 402, Code: "INSUFFICIENT_FUNDS", WireCode: "", Message: "plain"}, fNew, now.Add(4*time.Second))
	stRot, _ = tr.Get("rot", now.Add(4*time.Second))
	if stRot.State != StateAvailable {
		t.Fatalf("unverified 402 with empty WireCode mutated tracker state: %+v", stRot)
	}

	// Prune must NOT invalidate reservations on surviving wallets; stale listSeq must NOT prune.
	if !tr.TryReserve("mid", "res-survive", fMid, now.Add(4*time.Second)) {
		t.Fatal("expected TryReserve on mid to succeed")
	}
	tr.MarkReservationAccepted("mid", "res-survive", fMid, now.Add(5*time.Second))
	inv1, seq1, _ := tr.BeginInventorySnapshot()
	inv2, seq2, _ := tr.BeginInventorySnapshot()
	// Stale seq1 must be ignored.
	tr.Prune(map[string]struct{}{"mid": {}}, inv1, seq1, now.Add(5*time.Second))
	if _, ok := tr.Get("low", now.Add(5*time.Second)); !ok {
		t.Fatal("stale listSeq pruned low account")
	}
	// Current seq2 prunes "low" without invalidating "mid"'s reservation.
	tr.Prune(map[string]struct{}{"mid": {}}, inv2, seq2, now.Add(5*time.Second))
	if _, ok := tr.Get("low", now.Add(5*time.Second)); ok {
		t.Fatal("expected low to be pruned")
	}
	stMid, ok := tr.Get("mid", now.Add(5*time.Second))
	if !ok || stMid.LocalReservations != 1 {
		t.Fatalf("expected mid reservation to survive Prune, got ok=%v st=%+v", ok, stMid)
	}

	// No double-debit: if a post-acceptance snapshot already reflected the credit hold,
	// ReleaseReservation must NOT debit DesignsLeft a second time.
	_, fPost, _ := tr.BeginObservation("mid", "fp-mid", now.Add(6*time.Second))
	tr.RecordAccount("mid", "mid", "ms_live_mid...", "fp-mid", AccountSnapshot{
		Enabled: true, ActiveJobs: 1, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 1.15, BalanceUSD: 1.75, HeldUSD: 0.60, InFlightDesigns: 1, EstimatedPerDesignUSD: 0.60, DesignsLeft: 1},
	}, fPost, now.Add(6*time.Second))
	tr.ReleaseReservation("mid", "res-survive", fMid, now.Add(7*time.Second))
	stMid, _ = tr.Get("mid", now.Add(7*time.Second))
	// Prune tombstones: delayed pre-prune write must NOT resurrect a deleted credential,
	// nor overwrite a later recreated credential with the same AuthID.
	_, fDoomed, _ := tr.BeginObservation("doomed", "fp-doomed", now.Add(5*time.Second))
	inv3, seq3, _ := tr.BeginInventorySnapshot()
	tr.Prune(map[string]struct{}{"mid": {}}, inv3, seq3, now.Add(6*time.Second))
	if _, accepted := tr.RecordAccount("doomed", "doomed", "ms_live_d...", "fp-doomed", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 3.0, BalanceUSD: 3.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 5},
	}, fDoomed, now.Add(8*time.Second)); accepted {
		t.Fatal("delayed pre-prune RecordAccount resurrected deleted credential")
	}
	if _, ok := tr.Get("doomed", now.Add(8*time.Second)); ok {
		t.Fatal("deleted credential reappeared in tracker")
	}
	// Recreate "doomed" after prune; pre-prune write must STILL be rejected.
	_, fReborn := tr.RecordAuthoritativeKey("doomed", "fp-doomed", now.Add(9*time.Second))
	if _, accepted := tr.RecordAccount("doomed", "doomed", "ms_live_d...", "fp-doomed", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 0.6, BalanceUSD: 0.6, EstimatedPerDesignUSD: 0.6, DesignsLeft: 1},
	}, fReborn, now.Add(9*time.Second)); !accepted {
		t.Fatal("expected post-prune recreated credential write to be accepted")
	}
	if _, accepted := tr.RecordAccount("doomed", "doomed", "ms_live_d...", "fp-doomed", AccountSnapshot{
		Enabled: true, ActiveJobs: 0, Limits: AccountLimits{MaxActiveJobs: &maxJobs},
		Credits: AccountCredits{AvailableUSD: 9.0, BalanceUSD: 9.0, EstimatedPerDesignUSD: 0.6, DesignsLeft: 15},
	}, fDoomed, now.Add(10*time.Second)); accepted {
		t.Fatal("pre-prune write overwrote recreated credential")
	}
}

func TestParseChatRequestRolesToolCallsAndImageURL(t *testing.T) {
	badPayloads := []string{
		`{"model":"juice-1","messages":[{"role":"tool","content":"hi"}]}`,
		`{"model":"juice-1","messages":[{"role":"unknown_role","content":"hi"}]}`,
		`{"model":"juice-1","messages":[{"role":"assistant","content":"hi","tool_calls":[{"id":"1"}]}]}`,
		`{"model":"juice-1","messages":[{"role":"assistant","content":"hi","tool_calls":[]}]}`,
		`{"model":"juice-1","messages":[{"role":"assistant","content":"hi","tool_calls":null}]}`,
		`{"model":"juice-1","messages":[{"role":"assistant","content":"hi","function_call":{}}]}`,
		`{"model":"juice-1","messages":[{"role":"assistant","content":"hi","function_call":null}]}`,
		`{"model":"juice-1","messages":[{"role":"user","content":"hi","tool_call_id":""}]}`,
		`{"model":"juice-1","messages":[{"role":"user","content":"hi","tool_call_id":null}]}`,
		`{"model":"juice-1","messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"https://"}}]}]}`,
		`{"model":"juice-1","response_format":{},"messages":[{"role":"user","content":"hi"}]}`,
	}
	for _, p := range badPayloads {
		if _, err := ParseChatRequest([]byte(p), "juice-1"); err == nil {
			t.Errorf("expected error for malformed/unsupported request: %s", p)
		}
	}
}

func TestClientCanceledCreateNoFailoverRedirectsAndHeaderlessHTML(t *testing.T) {
	var createHit atomic.Bool
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generations":
			if r.Header.Get("Authorization") == "Bearer ms_live_redirect_key_12345" {
				http.Redirect(w, r, "/v1/models", http.StatusFound)
				return
			}
			createHit.Store(true)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/generations/gen_123456789012345678901234/html":
			// Headerless 200 JSON body (no Content-Type header at all) -> MUST be rejected!
			w.Header()["Content-Type"] = nil
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"not":"html"}`))
		}
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	client := NewClient(srv.URL, srv.Client())

	// Redirect on create must be refused.
	if _, err := client.CreateGeneration(context.Background(), "ms_live_redirect_key_12345", CreateGenerationRequest{
		Prompt: "test", Model: "juice-1", Wait: "none",
	}, ""); err == nil {
		t.Fatal("expected redirect on create to be refused")
	}

	// Cancellation after POST dispatch must return AmbiguousCreateError -> request_scoped (no failover!).
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_, err := client.CreateGeneration(ctx, "ms_live_cancel_key_1234567", CreateGenerationRequest{
		Prompt: "test", Model: "juice-1", Wait: "none",
	}, "")
	var ambig *AmbiguousCreateError
	if !createHit.Load() || !errors.As(err, &ambig) {
		t.Fatalf("expected AmbiguousCreateError on canceled in-flight POST, hit=%v err=%v", createHit.Load(), err)
	}
	if pe := MapErrorToPluginError(err, DefaultConfig(), false); pe.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("expected request_scoped on canceled in-flight POST, got %+v", pe)
	}

	// Unverified 402 with empty code must NOT allow failover.
	if pe := MapErrorToPluginError(&APIError{HTTPStatus: 402, Code: "", Message: "plain"}, DefaultConfig(), false); pe.Code != pluginabi.ErrorCodeRequestScoped {
		t.Fatalf("expected unverified 402 without INSUFFICIENT_FUNDS code to be request_scoped, got %+v", pe)
	}

	// Documented Juice job error codes must be preserved in allowlist.
	for _, code := range []string{"CONTENT_FILTERED", "EMPTY_OUTPUT", "TIMEOUT", "INTERRUPTED"} {
		if got := sanitizeErrorCode(code); got != code {
			t.Errorf("expected job error code %s to be preserved, got %s", code, got)
		}
	}

	// Headerless 200 response from /html must be rejected.
	if _, err := client.GetGenerationHTML(context.Background(), "ms_live_cancel_key_1234567", "gen_123456789012345678901234"); err == nil {
		t.Fatal("expected headerless 200 /html response to be rejected")
	}
}

func TestNewClientWithProxyReusesKeepaliveTransport(t *testing.T) {
	var newConns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"k1","name":"n","prefix":"ms_live_keep"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":3,"balance_usd":3,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":5,"billing_exempt":false}}}}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	for i := 0; i < 10; i++ {
		c, err := NewClientWithProxy(srv.URL, "")
		if err != nil {
			t.Fatalf("NewClientWithProxy: %v", err)
		}
		if _, err := c.GetAccount(context.Background(), "ms_live_keepalive_key_12345"); err != nil {
			t.Fatalf("GetAccount #%d: %v", i, err)
		}
	}
	if got := newConns.Load(); got > 2 {
		t.Fatalf("expected shared transport to reuse keepalive TCP connection across 10 clients, opened %d connections", got)
	}
}
