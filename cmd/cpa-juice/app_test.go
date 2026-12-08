package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestInvalidStartupConfigGatesAllUpstreamTraffic(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newApplication(func(string, any, any) error { return nil })
	defer a.stop()

	// Invalid initial register fails closed and must never send credentials upstream.
	_ = callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte("base_url: http://evil.example.com\n"),
	})

	fundedStorage := []byte(`{"type":"juice","api_key":"ms_live_funded_key_1234567","label":"funded"}`)
	env := callApp(t, a, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID: "j1", Provider: "juice", StorageJSON: fundedStorage,
	})
	if env.OK {
		t.Fatal("expected quota.fetch to fail when startup config is invalid")
	}
	_ = callApp(t, a, pluginabi.MethodModelForAuth, pluginapi.AuthModelRequest{
		AuthID: "j1", AuthProvider: "juice", StorageJSON: fundedStorage,
	})
	env = callApp(t, a, pluginabi.MethodManagementHandle, pluginapi.ManagementRequest{
		Method: http.MethodPost, Path: "/v0/management/cpa-juice/accounts",
		Body: []byte(`{"api_key":"ms_live_funded_key_1234567"}`),
	})
	var mr pluginapi.ManagementResponse
	_ = json.Unmarshal(env.Result, &mr)
	if mr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on add account with invalid startup config, got %d", mr.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 upstream calls with invalid startup config, got %d", hits.Load())
	}
}

func TestEndToEndRegressions(t *testing.T) {
	var (
		polls            atomic.Int32
		failHTMLOnce     atomic.Bool
		upstreamHit      atomic.Int32
		fundedAvailable  atomic.Int32
		callbackClosed   atomic.Bool
		canceledOnServer atomic.Bool
		blockPoll        atomic.Bool
	)
	fundedAvailable.Store(5)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit.Add(1)
		auth := r.Header.Get("Authorization")
		if auth == "Bearer ms_live_empty_key_12345678" {
			if r.URL.Path == "/mcp" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"auth":{"type":"api_key","id":"key_empty","name":"empty","prefix":"ms_live_empt"},"enabled":true,"active_jobs":0,"limits":{"max_active_jobs":12},"credits":{"available_usd":0,"balance_usd":0,"held_usd":0,"in_flight_designs":0,"estimated_per_design_usd":0.6,"designs_left":0,"billing_exempt":false}}}}`))
				return
			}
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
			designs := fundedAvailable.Load()
			bal := float64(designs) * 0.6
			w.Header().Set("Content-Type", "application/json")
			b, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]any{
					"structuredContent": map[string]any{
						"auth":        map[string]any{"type": "api_key", "id": "key_1", "name": "funded", "prefix": "ms_live_UPSTREAM_SHOULD_NOT_WIN"},
						"enabled":     true,
						"active_jobs": 0,
						"limits":      map[string]any{"max_active_jobs": 12},
						"credits": map[string]any{
							"available_usd":            bal,
							"balance_usd":              bal,
							"held_usd":                 0,
							"in_flight_designs":        0,
							"estimated_per_design_usd": 0.6,
							"designs_left":             designs,
							"billing_exempt":           false,
						},
					},
				},
			})
			_, _ = w.Write(b)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/generations":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"gen_123456789012345678901234","object":"generation","status":"pending","model":"juice-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/generations/gen_123456789012345678901234":
			if blockPoll.Load() {
				// Simulate a slow/blocked poll interrupted by caller disconnect watcher.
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
			if failHTMLOnce.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"INVALID_REQUEST","message":"bad html state"}}`))
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Hello Juice</h1></body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var (
		mu             sync.Mutex
		streamChunks   []string
		streamClosed   = make(chan struct{})
		resetAuthIndex []string
		savedFiles     = map[string][]byte{}
	)

	host := func(method string, payload any, dst any) error {
		switch method {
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
		case pluginabi.MethodHostRoutingResetCooldown:
			b, _ := json.Marshal(payload)
			var req pluginapi.HostRoutingResetCooldownRequest
			_ = json.Unmarshal(b, &req)
			if req.AuthIndex == "" {
				t.Errorf("host.routing.reset_cooldown called without auth_index: %s", string(b))
			}
			mu.Lock()
			resetAuthIndex = append(resetAuthIndex, req.AuthIndex)
			mu.Unlock()
			return nil
		case pluginabi.MethodHostAuthList:
			mu.Lock()
			files := make([]pluginapi.HostAuthFileEntry, 0, len(savedFiles))
			for name := range savedFiles {
				files = append(files, pluginapi.HostAuthFileEntry{
					ID:        name,
					Name:      name,
					Path:      "/tmp/" + name,
					AuthIndex: "idx-" + name,
					Provider:  "juice",
					Type:      "juice",
				})
			}
			mu.Unlock()
			b, _ := json.Marshal(map[string]any{"files": files})
			return json.Unmarshal(b, dst)
		case pluginabi.MethodHostAuthGet:
			b, _ := json.Marshal(payload)
			var req pluginapi.HostAuthGetRequest
			_ = json.Unmarshal(b, &req)
			name := strings.TrimPrefix(req.AuthIndex, "idx-")
			mu.Lock()
			raw := savedFiles[name]
			mu.Unlock()
			respBytes, _ := json.Marshal(pluginapi.HostAuthGetResponse{
				AuthIndex: req.AuthIndex,
				Name:      name,
				Path:      "/tmp/" + name,
				JSON:      raw,
			})
			return json.Unmarshal(respBytes, dst)
		case pluginabi.MethodHostAuthSave:
			b, _ := json.Marshal(payload)
			var req pluginapi.HostAuthSaveRequest
			_ = json.Unmarshal(b, &req)
			mu.Lock()
			savedFiles[req.Name] = append([]byte(nil), req.JSON...)
			mu.Unlock()
			if dst != nil {
				raw, _ := json.Marshal(pluginapi.HostAuthSaveResponse{Path: "/tmp/" + req.Name})
				_ = json.Unmarshal(raw, dst)
			}
			return nil
		}
		return nil
	}

	a := newApplication(host)
	defer a.stop()

	// CPA-injected priority + enabled + base_url must register cleanly.
	cfgYAML := "enabled: true\npriority: 5\nbase_url: " + srv.URL + "\npoll_interval_seconds: 1\n"
	env := callApp(t, a, pluginabi.MethodPluginRegister, map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"config_yaml":    []byte(cfgYAML),
	})
	if !env.OK {
		t.Fatalf("register failed: %+v", env.Error)
	}

	// Exhausted pool scheduler rejection must return valid JSON preserving juice_pool_exhausted.
	emptyStorage := []byte(`{"type":"juice","api_key":"ms_live_empty_key_12345678","label":"empty"}`)
	_ = callApp(t, a, pluginabi.MethodQuotaFetch, pluginapi.QuotaFetchRequest{
		AuthID: "juice-empty.json", AuthIndex: "idx-empty", Provider: "juice", StorageJSON: emptyStorage,
	})
	env = callApp(t, a, pluginabi.MethodSchedulerPick, pluginapi.SchedulerPickRequest{
		Provider: "juice",
		Candidates: []pluginapi.SchedulerAuthCandidate{
			{ID: "juice-empty.json", Provider: "juice"},
		},
	})
	if env.OK || env.Error == nil || env.Error.HTTPStatus != http.StatusServiceUnavailable || !strings.Contains(env.Error.Message, `"code":"juice_pool_exhausted"`) {
		t.Fatalf("expected 503 with JSON juice_pool_exhausted code, got ok=%v err=%+v", env.OK, env.Error)
	}

	// Disconnect during blocked poll must interrupt HTTP I/O and invoke /cancel quickly!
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

	// Streaming execute emits consistent model juice-1 on every frame + usage:null + total_tokens=30.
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
