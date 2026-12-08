package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const (
	pluginName    = "cpa-juice"
	pluginVersion = "0.1.0"
	pluginRepo    = "https://github.com/NotRllyRn/cpa-juice"
)

type hostFunc func(method string, payload any, dst any) error

type application struct {
	mu               sync.RWMutex
	addMu            sync.Mutex // serializes POST /v0/management/cpa-juice/accounts
	cfg              juice.Config
	configErr        string
	hasValidConfig      bool
	cachedHostProxy     string
	cachedAuthDir       string
	awaitingHostSummary bool
	hostSummaryGen      uint64
	stopping            bool
	reconcilerActive bool
	reconcilerWake   chan struct{}
	tracker          *juice.Tracker
	host             hostFunc
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	now              func() time.Time
}

func newApplication(host hostFunc) *application {
	cfg := juice.DefaultConfig()
	ctx, cancel := context.WithCancel(context.Background())
	return &application{
		cfg:            cfg,
		reconcilerWake: make(chan struct{}, 1),
		tracker:        juice.NewTracker(cfg),
		host:           host,
		ctx:            ctx,
		cancel:         cancel,
		now:            time.Now,
	}
}

func (a *application) getConfig() (juice.Config, string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg, a.configErr, a.hasValidConfig
}

func (a *application) isOperational() (juice.Config, string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.hasValidConfig {
		if a.configErr != "" {
			return a.cfg, "cpa-juice configuration invalid: " + a.configErr, false
		}
		return a.cfg, "cpa-juice plugin is not configured", false
	}
	if !a.cfg.Enabled {
		return a.cfg, "cpa-juice plugin is disabled", false
	}
	return a.cfg, "", true
}

func (a *application) operationalWithEpoch() (juice.Config, uint64, string, bool) {
	cfg, epoch, _, _, reason, ok := a.operationalHostSnapshot()
	return cfg, epoch, reason, ok
}

type hostSnapshot struct {
	cfg         juice.Config
	epoch       uint64
	cachedProxy string
	awaiting    bool
	hostGen     uint64
	reason      string
	operational bool
}

// operationalHostSnapshotFull atomically captures config, tracker epoch, cached
// CPA host proxy, awaitingHostSummary, and hostSummaryGen under a single lock.
func (a *application) operationalHostSnapshotFull() hostSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.hasValidConfig {
		reason := "cpa-juice plugin is not configured"
		if a.configErr != "" {
			reason = "cpa-juice configuration invalid: " + a.configErr
		}
		return hostSnapshot{
			cfg:         a.cfg,
			cachedProxy: a.cachedHostProxy,
			awaiting:    a.awaitingHostSummary,
			hostGen:     a.hostSummaryGen,
			reason:      reason,
			operational: false,
		}
	}
	if !a.cfg.Enabled {
		return hostSnapshot{
			cfg:         a.cfg,
			cachedProxy: a.cachedHostProxy,
			awaiting:    a.awaitingHostSummary,
			hostGen:     a.hostSummaryGen,
			reason:      "cpa-juice plugin is disabled",
			operational: false,
		}
	}
	return hostSnapshot{
		cfg:         a.cfg,
		epoch:       a.tracker.Epoch(),
		cachedProxy: a.cachedHostProxy,
		awaiting:    a.awaitingHostSummary,
		hostGen:     a.hostSummaryGen,
		operational: true,
	}
}

// operationalHostSnapshot atomically captures config, tracker epoch, cached
// CPA host proxy, and awaitingHostSummary under a single lock.
func (a *application) operationalHostSnapshot() (juice.Config, uint64, string, bool, string, bool) {
	s := a.operationalHostSnapshotFull()
	return s.cfg, s.epoch, s.cachedProxy, s.awaiting, s.reason, s.operational
}

// recordHostSummary updates cached host proxy (including clears to "") and auth-dir.
func (a *application) recordHostSummary(host pluginapi.HostConfigSummary) {
	a.mu.Lock()
	a.cachedHostProxy = strings.TrimSpace(host.ProxyURL)
	if authDir := strings.TrimSpace(host.AuthDir); authDir != "" {
		a.cachedAuthDir = authDir
	}
	a.awaitingHostSummary = false
	a.hostSummaryGen++
	a.mu.Unlock()
}

func (a *application) hostSummaryGeneration() uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.hostSummaryGen
}

func (a *application) isAwaitingHostSummary() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.awaitingHostSummary
}

func (a *application) getCachedHostInfo() (proxyURL, authDir string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cachedHostProxy, a.cachedAuthDir
}

func (a *application) beginWork() (context.Context, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.stopping || a.ctx == nil || a.ctx.Err() != nil {
		return nil, false
	}
	a.wg.Add(1)
	return a.ctx, true
}

func (a *application) endWork() {
	a.wg.Done()
}

func (a *application) configure(raw []byte, reconfigure bool) {
	var req struct {
		ConfigYAML    []byte `json:"config_yaml"`
		SchemaVersion uint32 `json:"schema_version"`
	}
	var parseErr error
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			parseErr = fmt.Errorf("invalid plugin lifecycle request JSON: %w", err)
		}
	}
	var cfg juice.Config
	if parseErr == nil {
		cfg, parseErr = juice.ParseScopedConfig(req.ConfigYAML)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// Invalidate cached auth-dir and host proxy across both initial register
	// and every hot reload until model.static delivers the current HostConfigSummary.
	a.cachedAuthDir = ""
	a.cachedHostProxy = ""
	a.awaitingHostSummary = true
	a.hostSummaryGen++

	if parseErr != nil {
		a.configErr = parseErr.Error()
		if !reconfigure || !a.hasValidConfig {
			badCfg := juice.DefaultConfig()
			badCfg.Enabled = false
			a.cfg = badCfg
			a.hasValidConfig = false
			a.tracker.UpdateConfig(badCfg, a.configErr)
		} else {
			// Keep the last valid config and ensure rollback after quiesce resumes
			// the plugin instead of leaving stopping=true.
			a.stopping = false
			a.tracker.SetConfigError(a.configErr)
			if a.ctx == nil || a.ctx.Err() != nil {
				a.ctx, a.cancel = context.WithCancel(context.Background())
				a.reconcilerActive = false
			}
			if a.cfg.Enabled && !a.reconcilerActive {
				a.reconcilerActive = true
				ctx := a.ctx
				a.wg.Add(1)
				go a.runReconciler(ctx)
			}
		}
		return
	}

	prevTTL := a.cfg.QuotaCacheTTL()
	prevValid := a.hasValidConfig
	prevEnabled := a.cfg.Enabled

	a.cfg = cfg
	a.configErr = ""
	a.hasValidConfig = true
	a.stopping = false
	a.tracker.UpdateConfig(cfg, "")
	if !prevValid || (cfg.Enabled && !prevEnabled) || cfg.QuotaCacheTTL() != prevTTL {
		select {
		case a.reconcilerWake <- struct{}{}:
		default:
		}
	}
	if a.ctx == nil || a.ctx.Err() != nil {
		a.ctx, a.cancel = context.WithCancel(context.Background())
		a.reconcilerActive = false
	}
	if cfg.Enabled && !a.reconcilerActive {
		a.reconcilerActive = true
		ctx := a.ctx
		a.wg.Add(1)
		go a.runReconciler(ctx)
	}
}

func (a *application) stop() {
	a.mu.Lock()
	a.stopping = true
	a.reconcilerActive = false
	cancel := a.cancel
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.wg.Wait()
	juice.CloseIdleTransports()
}

func (a *application) runReconciler(ctx context.Context) {
	defer a.wg.Done()
	defer func() {
		_ = recover()
		a.mu.Lock()
		a.reconcilerActive = false
		a.mu.Unlock()
	}()
	for {
		cfg, _, ok := a.isOperational()
		interval := cfg.QuotaCacheTTL()
		if interval < 5*time.Second {
			interval = 5 * time.Second
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-a.reconcilerWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			continue
		case <-timer.C:
		}
		if ctx.Err() != nil || !ok {
			continue
		}
		if _, _, stillOK := a.isOperational(); !stillOK {
			continue
		}
		_, _ = a.refreshAllAccounts(ctx)
	}
}

// resolveProxyURL applies one consistent proxy precedence for all Juice egress:
//
//	auth proxy_url > request host proxy_url (when supplied) > cached CPA host proxy_url (when no request host summary) > plugin config proxy_url > global CPA proxy-url > direct
func (a *application) resolveProxyURL(cfg juice.Config, authProxy, reqHostProxy string, hasReqHost bool) string {
	if p := strings.TrimSpace(authProxy); p != "" {
		return p
	}
	if hasReqHost {
		if p := strings.TrimSpace(reqHostProxy); p != "" {
			return p
		}
	} else {
		cachedProxy, _ := a.getCachedHostInfo()
		if p := strings.TrimSpace(cachedProxy); p != "" {
			return p
		}
	}
	if p := strings.TrimSpace(cfg.ProxyURL); p != "" {
		return p
	}
	return strings.TrimSpace(cfg.GlobalProxyURL)
}

func (a *application) effectivePostProxy(postCfg juice.Config, postProxy, reqHostProxy, postCachedProxy string, preHostGen, postHostGen uint64) string {
	hostProxy := reqHostProxy
	if postHostGen != preHostGen {
		hostProxy = postCachedProxy
	}
	return a.resolveProxyURL(postCfg, postProxy, hostProxy, true)
}

func (a *application) newClient(cfg juice.Config, authProxy, reqHostProxy string, hasReqHost bool) (*juice.Client, error) {
	effectiveProxy := a.resolveProxyURL(cfg, authProxy, reqHostProxy, hasReqHost)
	return juice.NewClientWithProxy(cfg.BaseURL, effectiveProxy)
}

func (a *application) isHostCallbackAlive(hostCallbackID string) bool {
	if strings.TrimSpace(hostCallbackID) == "" || a.host == nil {
		return true
	}
	var openResp struct {
		OperationID string `json:"operation_id"`
	}
	err := a.host(pluginabi.MethodHostHTTPOperationOpen, map[string]any{
		"host_callback_id": hostCallbackID,
	}, &openResp)
	if err != nil {
		// host.http.operation_open is an in-process CPA bridge check; any error
		// (closed, canceled, not found, callback instance mismatch, etc.) means
		// the caller's callback is no longer usable.
		return false
	}
	if openResp.OperationID != "" {
		_ = a.host(pluginabi.MethodHostHTTPCancel, map[string]any{
			"host_callback_id": hostCallbackID,
			"operation_id":     openResp.OperationID,
		}, nil)
	}
	return true
}

// startDisconnectWatcher polls CPA's callback liveness while ctx is active and
// returns a stopAndWait function that joins the watcher goroutine on teardown.
func (a *application) startDisconnectWatcher(ctx context.Context, cancel context.CancelFunc, hostCallbackID string) func() {
	if strings.TrimSpace(hostCallbackID) == "" || a.host == nil {
		return func() {}
	}
	stopCh := make(chan struct{})
	watcherDone := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		defer close(watcherDone)
		defer func() {
			_ = recover()
		}()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				if !a.isHostCallbackAlive(hostCallbackID) {
					cancel()
					return
				}
			}
		}
	}()
	return func() {
		stopOnce.Do(func() { close(stopCh) })
		<-watcherDone
	}
}

func (a *application) handle(method string, raw []byte) []byte {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		a.configure(raw, method == pluginabi.MethodPluginReconfigure)
		return okEnvelope(pluginRegistration())
	case pluginabi.MethodPluginQuiesce, pluginabi.MethodPluginShutdown:
		a.stop()
		return okEnvelope(struct{}{})

	// AuthProvider
	case pluginabi.MethodAuthIdentifier:
		return okEnvelope(map[string]any{
			"identifier": juice.ProviderID,
			"entries": []map[string]any{
				{"identifier": juice.ProviderID, "name": "Juice (API Key)"},
			},
		})
	case pluginabi.MethodAuthParse:
		return a.handleAuthParse(raw)
	case pluginabi.MethodAuthLoginStart:
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "Juice uses API keys (ms_live_...). Add an auth JSON file with {\"type\":\"juice\",\"api_key\":\"ms_live_...\"} or POST /v0/management/cpa-juice/accounts.",
			HTTPStatus: http.StatusNotImplemented,
		})
	case pluginabi.MethodAuthLoginPoll:
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "Juice does not use interactive OAuth login for REST pooling; use API keys.",
			HTTPStatus: http.StatusNotImplemented,
		})
	case pluginabi.MethodAuthRefresh:
		return a.handleAuthRefresh(raw)

	// ModelRegistrar / ModelProvider
	case pluginabi.MethodModelRegister:
		return okEnvelope(pluginapi.ModelRegistrationResponse{
			Provider: juice.ProviderID,
			Models:   staticJuiceModels(),
		})
	case pluginabi.MethodModelStatic:
		var req pluginapi.StaticModelRequest
		if len(raw) > 0 && json.Unmarshal(raw, &req) == nil {
			a.recordHostSummary(req.Host)
		}
		return okEnvelope(pluginapi.ModelResponse{
			Provider: juice.ProviderID,
			Models:   staticJuiceModels(),
		})
	case pluginabi.MethodModelForAuth:
		return a.handleModelsForAuth(raw)

	// Scheduler
	case pluginabi.MethodSchedulerPick:
		return a.handleSchedulerPick(raw)

	// ProviderExecutor
	case pluginabi.MethodExecutorIdentifier:
		return okEnvelope(map[string]string{"identifier": juice.ProviderID})
	case pluginabi.MethodExecutorExecute:
		return a.handleExecutorExecute(raw)
	case pluginabi.MethodExecutorExecuteStream:
		return a.handleExecutorExecuteStream(raw)
	case pluginabi.MethodExecutorCountTokens:
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeNotImplemented,
			Message:    "juice does not support count_tokens",
			HTTPStatus: http.StatusNotImplemented,
		})

	// QuotaProvider
	case pluginabi.MethodQuotaIdentifier:
		return okEnvelope(map[string]string{"identifier": juice.ProviderID})
	case pluginabi.MethodQuotaDescribe:
		return okEnvelope(pluginapi.QuotaDescribeResponse{
			SupportedProviders: []string{juice.ProviderID},
			DisplayName:        "Juice Credits",
			SupportsReset:      true,
		})
	case pluginabi.MethodQuotaFetch:
		return a.handleQuotaFetch(raw)
	case pluginabi.MethodQuotaReset:
		return a.handleQuotaReset(raw)

	// ManagementAPI
	case pluginabi.MethodManagementRegister:
		return okEnvelope(struct {
			Routes    []pluginapi.ManagementRoute `json:"routes"`
			Resources []pluginapi.ResourceRoute   `json:"resources"`
		}{
			Routes: []pluginapi.ManagementRoute{
				{Method: http.MethodGet, Path: "/cpa-juice/status"},
				{Method: http.MethodPost, Path: "/cpa-juice/refresh"},
				{Method: http.MethodPost, Path: "/cpa-juice/accounts"},
			},
			Resources: []pluginapi.ResourceRoute{
				{
					Path:        "/status",
					Menu:        "CPA Juice",
					Description: "Juice credit pool balance, designs left, and per-account status.",
				},
			},
		})
	case pluginabi.MethodManagementHandle:
		return a.handleManagement(raw)

	default:
		return errorEnvelope(&pluginabi.Error{
			Code:       "unsupported_method",
			Message:    "unsupported plugin method: " + method,
			HTTPStatus: http.StatusNotImplemented,
		})
	}
}

func validateJuiceProvider(provider string) error {
	p := strings.TrimSpace(provider)
	if p != "" && !strings.EqualFold(p, juice.ProviderID) {
		return fmt.Errorf("credential provider %q is not handled by cpa-juice", p)
	}
	return nil
}

func (a *application) handleAuthParse(raw []byte) []byte {
	var req pluginapi.AuthParseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid auth.parse request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.Provider); err != nil {
		return okEnvelope(pluginapi.AuthParseResponse{Handled: false})
	}
	stored, matched, err := juice.ParseStoredAuth(req.RawJSON)
	if !matched {
		return okEnvelope(pluginapi.AuthParseResponse{Handled: false})
	}
	if len(req.RawJSON) > 1<<20 {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "Juice auth file exceeds 1 MiB limit",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	var rawObj any
	if err := json.Unmarshal(req.RawJSON, &rawObj); err == nil {
		if escaped, mErr := json.Marshal(rawObj); mErr == nil && len(escaped) > (1<<20)-(8<<10) {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "Juice auth file exceeds maximum persisted size after escaping",
				HTTPStatus: http.StatusBadRequest,
			})
		}
	}
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	label := stored.Label
	if label == "" {
		label = strings.TrimSuffix(req.FileName, ".json")
	}
	if label == "" {
		label = juice.SanitizeKeyPrefix(stored.APIKey)
	}
	// Preserve raw auth JSON verbatim so CPA-managed fields (prefix, excluded_models, etc.)
	// survive auth.refresh persistence, and expose the non-secret key fingerprint in
	// Attributes["api_key"] (with auth_kind=oauth) so CPA bumps CredentialVersion on key rotation.
	storageBytes := append([]byte(nil), req.RawJSON...)
	fp := juice.KeyFingerprint(stored.APIKey)
	rawHash := canonicalJSONHash(req.RawJSON)

	// Populate AuthData.Metadata with all non-secret fields from the auth JSON
	// so CPA runtime overrides (request_retry, prefix, excluded_models, etc.)
	// take effect without exposing or allowing CPA metadata normalization to
	// overlay api_key / api-key credential aliases onto StorageJSON.
	meta := make(map[string]any)
	_ = json.Unmarshal(req.RawJSON, &meta)
	for k := range meta {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "api_key" || lk == "api-key" || lk == "apikey" {
			delete(meta, k)
		}
	}
	meta["key_prefix"] = juice.SanitizeKeyPrefix(stored.APIKey)

	return okEnvelope(pluginapi.AuthParseResponse{
		Handled: true,
		Auth: pluginapi.AuthData{
			Provider:    juice.ProviderID,
			FileName:    req.FileName,
			Label:       label,
			ProxyURL:    stored.ProxyURL,
			Disabled:    stored.Disabled,
			StorageJSON: storageBytes,
			Metadata:    meta,
			Attributes: map[string]string{
				"key_prefix":      juice.SanitizeKeyPrefix(stored.APIKey),
				"api_key":         fp,
				"auth_kind":       "oauth",
				"raw_json_sha256": rawHash,
			},
		},
	})
}

// readRegularFileLimited safely reads up to maxBytes from a regular file (including
// symlinks targeting a regular file, matching CPA's filestore) using O_NONBLOCK +
// fstat + post-read os.SameFile verification so FIFOs never hang and atomic
// replacements during read are detected.
func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxBytes)
	}
	afterInfo, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(fi, afterInfo) || fi.Size() != afterInfo.Size() || !fi.ModTime().Equal(afterInfo.ModTime()) {
		return nil, fmt.Errorf("file changed while reading: %s", path)
	}
	return data, nil
}

func decodeJSONPreserveNumbers(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func canonicalJSONHash(raw []byte) string {
	v, err := decodeJSONPreserveNumbers(raw)
	if err != nil {
		return ""
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

func normalizeDirPath(dir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		return ""
	}
	if abs, err := filepath.Abs(d); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(d)
}

func isPathWithinDir(filePath, rootDir string) bool {
	absFile := normalizeDirPath(filePath)
	absRoot := normalizeDirPath(rootDir)
	if absFile == "" || absRoot == "" {
		return false
	}
	rel, err := filepath.Rel(absRoot, absFile)
	if err != nil || rel == "" || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func jsonBytesEqual(a, b []byte) bool {
	va, err := decodeJSONPreserveNumbers(a)
	if err != nil {
		return false
	}
	vb, err := decodeJSONPreserveNumbers(b)
	if err != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// verifyRefreshDiskUnchanged ensures the on-disk auth file still matches either
// the physical JSON hash captured at auth.parse time (fresh file before first
// refresh persistence) or req.StorageJSON (after CPA persisted merged metadata).
func (a *application) verifyRefreshDiskUnchanged(authID string, attrs map[string]string, storageJSON []byte) (string, error) {
	authPath := a.resolveAuthFilePath(authID, attrs)
	if authPath == "" {
		return "", nil
	}
	diskRaw, err := readRegularFileLimited(authPath, 1<<20)
	if err != nil {
		return "", fmt.Errorf("auth file on disk is unavailable or changed during refresh")
	}
	if _, matched, parseErr := juice.ParseStoredAuth(diskRaw); !matched || parseErr != nil {
		return "", fmt.Errorf("auth file on disk is invalid during refresh")
	}
	diskHash := canonicalJSONHash(diskRaw)
	parsedHash := ""
	if attrs != nil {
		parsedHash = strings.TrimSpace(attrs["raw_json_sha256"])
	}
	if (parsedHash != "" && diskHash != "" && diskHash == parsedHash) || jsonBytesEqual(diskRaw, storageJSON) {
		return diskHash, nil
	}
	return "", fmt.Errorf("auth file on disk changed during refresh")
}

// readAuthJSON safely reads a listed auth entry's JSON without blocking on FIFOs
// when the entry has a local filesystem path, falling back to host.auth.get for
// non-file stores (or mocks without Path).
func (a *application) readAuthJSON(f pluginapi.HostAuthFileEntry) ([]byte, error) {
	if p := strings.TrimSpace(f.Path); p != "" {
		return readRegularFileLimited(p, 1<<20)
	}
	var getResp pluginapi.HostAuthGetResponse
	if err := a.host(pluginabi.MethodHostAuthGet, pluginapi.HostAuthGetRequest{AuthIndex: f.AuthIndex}, &getResp); err != nil {
		return nil, err
	}
	return getResp.JSON, nil
}

// resolveAuthFilePath returns the on-disk path for an auth record if known.
func (a *application) resolveAuthFilePath(authID string, attrs map[string]string) string {
	if attrs != nil {
		if p := strings.TrimSpace(attrs["path"]); p != "" {
			return p
		}
	}
	_, authDir := a.getCachedHostInfo()
	if authDir != "" && authID != "" && !strings.ContainsAny(authID, `/\`) && authID != "." && authID != ".." {
		return filepath.Join(authDir, authID)
	}
	return ""
}

func (a *application) handleAuthRefresh(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{Code: "plugin_stopping", Message: "cpa-juice is stopping", HTTPStatus: http.StatusServiceUnavailable})
	}
	defer a.endWork()

	cfgGate, reason, operational := a.isOperational()
	if !operational {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	var req pluginapi.AuthRefreshRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid auth.refresh request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	// Pre-validate on-disk file BEFORE touching tracker state so a refresh for
	// an untracked, already-deleted or edited credential never inserts it into the pool.
	if _, diskErr := a.verifyRefreshDiskUnchanged(req.AuthID, req.Attributes, req.StorageJSON); diskErr != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    diskErr.Error(),
			HTTPStatus: http.StatusConflict,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	// Use read-only PeekObservation before GetAccount so a later 409 disk check
	// never leaves an untracked deleted account inserted in the pool.
	preSnap := a.operationalHostSnapshotFull()
	cfg, fence, matched := a.tracker.PeekObservation(req.AuthID, fp, a.now())
	needsAdopt := false
	wasPending := false
	if a.host != nil {
		preStatus, liveProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
		if !matched {
			if preStatus == committedAuthActive {
				needsAdopt = true
			} else if preStatus != committedAuthDisabled {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "auth refresh superseded by newer or deleted credential",
					HTTPStatus: http.StatusConflict,
				})
			}
			if strings.TrimSpace(liveProxy) != strings.TrimSpace(proxyURL) {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "auth refresh superseded by proxy or configuration change; retry",
					HTTPStatus: http.StatusConflict,
				})
			}
		} else if preStatus == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
			diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
			if !okDisk || strings.TrimSpace(diskProxy) != strings.TrimSpace(proxyURL) {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "auth refresh superseded by newer or deleted credential",
					HTTPStatus: http.StatusConflict,
				})
			}
			wasPending = true
		} else if preStatus != committedAuthActive && preStatus != committedAuthDisabled {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "auth refresh superseded by newer or deleted credential",
				HTTPStatus: http.StatusConflict,
			})
		} else if strings.TrimSpace(liveProxy) != strings.TrimSpace(proxyURL) {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "auth refresh superseded by proxy or configuration change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
	}
	_ = cfgGate

	midSnap := a.operationalHostSnapshotFull()
	if !midSnap.operational || (midSnap.awaiting && (!preSnap.awaiting || midSnap.epoch != preSnap.epoch)) || midSnap.cfg.BaseURL != cfg.BaseURL {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "auth refresh superseded by proxy or configuration change; retry",
			HTTPStatus: http.StatusConflict,
		})
	}
	baseHostProxy := req.Host.ProxyURL
	if midSnap.hostGen != preSnap.hostGen {
		baseHostProxy = midSnap.cachedProxy
	}
	cfg = midSnap.cfg
	usedProxy := a.resolveProxyURL(cfg, proxyURL, baseHostProxy, true)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, usedProxy)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadGateway,
		})
	}
	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()

	snap, err := client.GetAccount(ctx, apiKey)
	trackInPool := true
	if a.host != nil {
		postStatus, postProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
		if postStatus == committedAuthDisabled {
			trackInPool = false
		} else if postStatus != committedAuthActive {
			if wasPending && postStatus == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
				diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
				if !okDisk {
					return errorEnvelope(&pluginabi.Error{
						Code:       pluginabi.ErrorCodeRequestScoped,
						Message:    "auth refresh superseded by newer or deleted credential",
						HTTPStatus: http.StatusConflict,
					})
				}
				postProxy = diskProxy
			} else {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "auth refresh superseded by newer or deleted credential",
					HTTPStatus: http.StatusConflict,
				})
			}
		}
		postSnap := a.operationalHostSnapshotFull()
		if !postSnap.operational || postSnap.cfg.BaseURL != cfg.BaseURL ||
			(postSnap.awaiting && (!midSnap.awaiting || postSnap.epoch != midSnap.epoch)) ||
			a.effectivePostProxy(postSnap.cfg, postProxy, baseHostProxy, postSnap.cachedProxy, midSnap.hostGen, postSnap.hostGen) != usedProxy {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "auth refresh superseded by proxy or configuration change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
	}
	// Validate on-disk file AFTER inspectCommittedKeyWithProxy and BEFORE committing
	// to the tracker or returning StorageJSON so a concurrent disk edit/disable/delete
	// can never be undone by CPA persisting the old StorageJSON.
	diskHash, diskErr := a.verifyRefreshDiskUnchanged(req.AuthID, req.Attributes, req.StorageJSON)
	if diskErr != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    diskErr.Error(),
			HTTPStatus: http.StatusConflict,
		})
	}
	if trackInPool && needsAdopt {
		obsStartedAt := fence.StartedAt
		adoptedCfg, adoptedFence, adopted := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, a.now())
		if !adopted {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "auth refresh superseded by newer or deleted credential",
				HTTPStatus: http.StatusConflict,
			})
		}
		adoptedFence.CheckedAt = obsStartedAt
		cfg = adoptedCfg
		fence = adoptedFence
	}
	if err != nil {
		var apiErr *juice.APIError
		if trackInPool && errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
	}
	var st juice.AccountState
	if !trackInPool {
		st = juice.BuildAccountState(req.AuthID, "", prefix, &snap, cfg, a.now())
	} else {
		var accepted bool
		st, accepted = a.tracker.RecordAccount(req.AuthID, "", prefix, fp, snap, fence, a.now())
		if !accepted {
			curSt, ok := a.tracker.GetVerifiedForFence(req.AuthID, fp, fence, a.now())
			if !ok {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "auth refresh superseded by newer or deleted credential",
					HTTPStatus: http.StatusConflict,
				})
			}
			st = curSt
		}
	}
	// Clone req.Metadata first so CPA runtime fields (e.g. request_retry, prefix,
	// excluded_models) are preserved across CPA's three-way metadata merge.
	meta := make(map[string]any, len(req.Metadata)+6)
	for k, v := range req.Metadata {
		meta[k] = v
	}
	meta["key_prefix"] = st.KeyPrefix
	meta["balance_usd"] = st.BalanceUSD
	meta["available_usd"] = st.AvailableUSD
	meta["designs_left"] = st.DesignsLeft
	meta["active_jobs"] = st.ActiveJobs
	meta["enabled"] = st.Enabled
	projected := make(map[string]any)
	if err := json.Unmarshal(req.StorageJSON, &projected); err == nil {
		for k, v := range meta {
			projected[k] = v
		}
		if encoded, mErr := json.Marshal(projected); mErr == nil && len(encoded) > (1<<20)-(8<<10) {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "refreshed Juice auth file would exceed maximum persisted size",
				HTTPStatus: http.StatusBadRequest,
			})
		}
	}
	attrs := make(map[string]string, len(req.Attributes)+4)
	for k, v := range req.Attributes {
		attrs[k] = v
	}
	attrs["key_prefix"] = st.KeyPrefix
	attrs["api_key"] = fp
	attrs["auth_kind"] = "oauth"
	if diskHash != "" {
		attrs["raw_json_sha256"] = diskHash
	}
	return okEnvelope(pluginapi.AuthRefreshResponse{
		Auth: pluginapi.AuthData{
			Provider:         juice.ProviderID,
			ID:               req.AuthID,
			StorageJSON:      req.StorageJSON,
			Metadata:         meta,
			Attributes:       attrs,
			NextRefreshAfter: a.now().Add(cfg.QuotaCacheTTL()),
		},
		NextRefreshAfter: a.now().Add(cfg.QuotaCacheTTL()),
	})
}

func (a *application) handleModelsForAuth(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return okEnvelope(pluginapi.ModelResponse{Provider: juice.ProviderID, Models: staticJuiceModels()})
	}
	defer a.endWork()

	var req pluginapi.AuthModelRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return okEnvelope(pluginapi.ModelResponse{Provider: juice.ProviderID, Models: staticJuiceModels()})
	}
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return okEnvelope(pluginapi.ModelResponse{Provider: req.AuthProvider})
	}
	if _, _, operational := a.isOperational(); !operational {
		return okEnvelope(pluginapi.ModelResponse{
			Provider: juice.ProviderID,
			Models:   staticJuiceModels(),
		})
	}
	if apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON); err == nil {
		fp := juice.KeyFingerprint(apiKey)
		prefix := juice.SanitizeKeyPrefix(apiKey)
		preSnap := a.operationalHostSnapshotFull()
		if !preSnap.operational {
			return okEnvelope(pluginapi.ModelResponse{
				Provider: juice.ProviderID,
				Models:   staticJuiceModels(),
			})
		}
		cfg, fence, matched, exists := a.tracker.PeekObservationWithExists(req.AuthID, fp, a.now())
		status, liveProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
		wasPending := false
		if a.host != nil {
			if status == committedAuthActive {
				proxyURL = liveProxy
			} else if status == committedAuthNotFound && exists && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
				diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
				if !okDisk {
					return okEnvelope(pluginapi.ModelResponse{Provider: juice.ProviderID, Models: staticJuiceModels()})
				}
				proxyURL = diskProxy
				wasPending = true
			} else {
				return okEnvelope(pluginapi.ModelResponse{
					Provider: juice.ProviderID,
					Models:   staticJuiceModels(),
				})
			}
		}
		canTrack := true
		needsAdopt := !matched || !exists
		midSnap := a.operationalHostSnapshotFull()
		if !midSnap.operational || (midSnap.awaiting && (!preSnap.awaiting || midSnap.epoch != preSnap.epoch)) {
			return okEnvelope(pluginapi.ModelResponse{
				Provider: juice.ProviderID,
				Models:   staticJuiceModels(),
			})
		}
		baseHostProxy := req.Host.ProxyURL
		if midSnap.hostGen != preSnap.hostGen {
			baseHostProxy = midSnap.cachedProxy
		}
		cfg = midSnap.cfg
		usedProxy := a.resolveProxyURL(cfg, proxyURL, baseHostProxy, true)
		if client, err := juice.NewClientWithProxy(cfg.BaseURL, usedProxy); err == nil {
			ctx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
			defer cancel()
			if canTrack && (needsAdopt || a.tracker.ShouldRefresh(req.AuthID, a.now())) {
				snap, accErr := client.GetAccount(ctx, apiKey)
				postStatus, postProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
				stillTrack := true
				if a.host != nil && postStatus != committedAuthActive {
					if wasPending && postStatus == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
						diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
						if !okDisk {
							return okEnvelope(pluginapi.ModelResponse{Provider: juice.ProviderID, Models: staticJuiceModels()})
						}
						postProxy = diskProxy
					} else {
						return okEnvelope(pluginapi.ModelResponse{
							Provider: juice.ProviderID,
							Models:   staticJuiceModels(),
						})
					}
				}
				postSnap := a.operationalHostSnapshotFull()
				if !postSnap.operational {
					return okEnvelope(pluginapi.ModelResponse{
						Provider: juice.ProviderID,
						Models:   staticJuiceModels(),
					})
				}
				if postSnap.awaiting && (!midSnap.awaiting || postSnap.epoch != midSnap.epoch) {
					return okEnvelope(pluginapi.ModelResponse{
						Provider: juice.ProviderID,
						Models:   staticJuiceModels(),
					})
				}
				postEffectiveProxy := a.effectivePostProxy(postSnap.cfg, postProxy, baseHostProxy, postSnap.cachedProxy, midSnap.hostGen, postSnap.hostGen)
				if postSnap.cfg.BaseURL != cfg.BaseURL || (a.host != nil && postEffectiveProxy != usedProxy) {
					// Endpoint, proxy, or host summary changed during GetAccount: do not commit
					// result from the superseded route, and switch for GetModels.
					stillTrack = false
					updatedClient, cErr := juice.NewClientWithProxy(postSnap.cfg.BaseURL, postEffectiveProxy)
					if cErr != nil {
						return okEnvelope(pluginapi.ModelResponse{
							Provider: juice.ProviderID,
							Models:   staticJuiceModels(),
						})
					}
					client = updatedClient
				}
				if stillTrack {
					if needsAdopt {
						obsStartedAt := fence.StartedAt
						if obsStartedAt.IsZero() {
							obsStartedAt = a.now()
						}
						if _, adoptedFence, adopted := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, obsStartedAt); adopted {
							fence = adoptedFence
						} else {
							stillTrack = false
						}
					}
					if stillTrack {
						if accErr == nil {
							_, _ = a.tracker.RecordAccount(req.AuthID, "", prefix, fp, snap, fence, a.now())
						} else {
							var apiErr *juice.APIError
							if errors.As(accErr, &apiErr) {
								a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
							}
						}
					}
				}
			}
			if list, err := client.GetModels(ctx, apiKey); err == nil && len(list) > 0 {
				return okEnvelope(pluginapi.ModelResponse{
					Provider: juice.ProviderID,
					Models:   modelsFromAPI(list),
				})
			}
		}
	}
	return okEnvelope(pluginapi.ModelResponse{
		Provider: juice.ProviderID,
		Models:   staticJuiceModels(),
	})
}

func (a *application) handleSchedulerPick(raw []byte) []byte {
	var req pluginapi.SchedulerPickRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return okEnvelope(pluginapi.SchedulerPickResponse{Handled: false})
	}

	var juiceCandidates []juice.Candidate
	hasOtherProviders := false
	for _, c := range req.Candidates {
		if strings.EqualFold(strings.TrimSpace(c.Provider), juice.ProviderID) {
			juiceCandidates = append(juiceCandidates, juice.Candidate{
				AuthID:   c.ID,
				Priority: c.Priority,
				Status:   c.Status,
			})
		} else {
			hasOtherProviders = true
		}
	}
	if len(juiceCandidates) == 0 {
		return okEnvelope(pluginapi.SchedulerPickResponse{Handled: false})
	}

	if _, reason, operational := a.isOperational(); !operational {
		if hasOtherProviders {
			exclude := make([]string, 0, len(juiceCandidates))
			for _, c := range juiceCandidates {
				exclude = append(exclude, c.AuthID)
			}
			return okEnvelope(pluginapi.SchedulerPickResponse{
				Handled:           false,
				ExcludeCandidates: exclude,
			})
		}
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	pick := a.tracker.PickCandidate(juiceCandidates, hasOtherProviders, a.now())
	if pick.Reject {
		status := pick.HTTPStatus
		if status == 0 {
			status = http.StatusServiceUnavailable
		}
		errType := "server_error"
		if status == http.StatusTooManyRequests {
			errType = "rate_limit_error"
		}
		jsonBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"message": pick.RejectReason,
				"type":    errType,
				"code":    pick.RejectCode,
			},
		})
		return errorEnvelope(&pluginabi.Error{
			Code:              pick.RejectCode,
			Message:           string(jsonBody),
			HTTPStatus:        status,
			RetryAfterSeconds: pick.RetryAfterSeconds,
		})
	}
	return okEnvelope(pluginapi.SchedulerPickResponse{
		AuthID:            pick.AuthID,
		Handled:           pick.Handled,
		ExcludeCandidates: pick.ExcludeCandidates,
	})
}

func (a *application) handleExecutorExecute(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	defer a.endWork()

	var req struct {
		pluginapi.ExecutorRequest
		HostCallbackID string `json:"host_callback_id,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid executor.execute request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	_, reason, operational := a.isOperational()
	if !operational {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	body := req.Payload
	if len(body) == 0 {
		body = req.OriginalRequest
	}
	params, err := juice.ParseChatRequest(body, req.Model)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:             pluginabi.ErrorCodeCredentialQuota,
			Message:          err.Error(),
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	// Verify credential is active in CPA/disk BEFORE BeginObservation so a
	// disabled or deleted untracked key never inserts a phantom pool record.
	if a.host != nil && a.inspectCommittedKey(req.AuthID, fp) != committedAuthActive {
		return errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "Juice credential is disabled, deleted, or rotated; retry with current credential",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 1,
		})
	}
	cfg, fence, matched := a.tracker.BeginObservation(req.AuthID, fp, a.now())
	if !cfg.Enabled {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is disabled",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	if !matched {
		adopted := false
		if a.verifyCommittedKey(req.AuthID, fp) {
			if adoptedCfg, adoptedFence, ok := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, a.now()); ok {
				cfg = adoptedCfg
				fence = adoptedFence
				adopted = true
			}
		}
		if !adopted {
			return errorEnvelope(&pluginabi.Error{
				Code:              pluginabi.ErrorCodeTransientRateLimit,
				Message:           "Juice credential was rotated; retry with current credential",
				HTTPStatus:        http.StatusTooManyRequests,
				RetryAfterSeconds: 1,
			})
		}
	}

	effectiveProxy := a.resolveProxyURL(cfg, proxyURL, "", false)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, effectiveProxy)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadGateway,
		})
	}

	resID := juice.NewIdempotencyKey()
	if !a.tracker.TryReserve(req.AuthID, resID, fence, a.now()) {
		return errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "selected Juice account has no remaining unreserved capacity",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 2,
		})
	}
	shouldRefresh := false
	removeIfUnknown := false
	defer func() {
		a.tracker.ReleaseReservation(req.AuthID, resID, fence, a.now())
		if removeIfUnknown {
			a.tracker.RemoveIfUnknown(req.AuthID, fence)
		}
		if shouldRefresh {
			a.refreshAccountAsync(cfg, fence, req.AuthID, apiKey, effectiveProxy, prefix, fp)
		}
	}()

	deadline := a.now().Add(cfg.MaxWait())
	ctx, cancel := context.WithDeadline(baseCtx, deadline)
	defer cancel()

	if !a.isHostCallbackAlive(req.HostCallbackID) {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "request canceled",
			HTTPStatus: 499,
		})
	}
	stopWatcher := a.startDisconnectWatcher(ctx, cancel, req.HostCallbackID)
	defer stopWatcher()

	createReq := juice.CreateGenerationRequest{
		Prompt: params.Prompt,
		Model:  params.Model,
		Seed:   params.Seed,
		Images: params.Images,
		Wait:   "none",
	}

	createCheck := func() error {
		liveAuthProxy := proxyURL
		if a.host != nil {
			st, committedProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
			if st != committedAuthActive {
				return &juice.APIError{
					HTTPStatus:        http.StatusTooManyRequests,
					Code:              "CREDENTIAL_INACTIVE",
					Message:           "Juice credential is disabled, deleted, or rotated; retry with current credential",
					RetryAfterSeconds: 1,
				}
			}
			liveAuthProxy = committedProxy
		}
		if !a.isHostCallbackAlive(req.HostCallbackID) {
			return &juice.APIError{
				HTTPStatus: 499,
				Code:       "CLIENT_DISCONNECTED",
				Message:    "request canceled",
			}
		}
		curCfg, curEpoch, curHostProxy, awaiting, reason, operational := a.operationalHostSnapshot()
		if !operational || awaiting || (fence.Epoch != 0 && fence.Epoch != curEpoch) || curCfg.BaseURL != cfg.BaseURL {
			if reason == "" {
				reason = "cpa-juice configuration changed; retry"
			}
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    reason,
			}
		}
		if a.resolveProxyURL(curCfg, liveAuthProxy, curHostProxy, true) != effectiveProxy {
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    "cpa-juice proxy configuration changed; retry",
			}
		}
		return nil
	}
	gen, err := client.CreateGenerationWithCheck(ctx, apiKey, createReq, resID, createCheck)
	if err != nil {
		var amb *juice.AmbiguousCreateError
		var guardAPIErr *juice.APIError
		if !errors.As(err, &amb) && errors.As(err, &guardAPIErr) && (guardAPIErr.Code == "CREDENTIAL_INACTIVE" || guardAPIErr.Code == "PLUGIN_DISABLED" || guardAPIErr.Code == "CLIENT_DISCONNECTED") {
			removeIfUnknown = true
			return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
		}
		var ambig *juice.AmbiguousCreateError
		if errors.As(err, &ambig) {
			var wrappedAPI *juice.APIError
			if errors.As(ambig, &wrappedAPI) {
				a.tracker.RecordAPIError(req.AuthID, fp, wrappedAPI, fence, a.now())
			}
			a.tracker.MarkReservationAccepted(req.AuthID, resID, fence, a.now())
			a.tracker.MarkNeedsReconcile(req.AuthID, fence, a.now())
			shouldRefresh = true
			return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
		}
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
			if (apiErr.HTTPStatus == http.StatusPaymentRequired && apiErr.WireCode == "INSUFFICIENT_FUNDS") ||
				(apiErr.HTTPStatus == http.StatusUnauthorized && apiErr.WireCode == "UNAUTHORIZED") ||
				(apiErr.HTTPStatus == http.StatusForbidden && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED") {
				shouldRefresh = true
			}
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
	}

	a.tracker.MarkReservationAccepted(req.AuthID, resID, fence, a.now())
	shouldRefresh = true

	gen, err = client.WaitForGeneration(ctx, apiKey, gen, cfg.PollInterval(), cfg.MaxWait(), nil)
	if err != nil {
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
		}
		var uncertain *juice.UncertainJobStateError
		if errors.As(err, &uncertain) {
			a.tracker.MarkNeedsReconcile(req.AuthID, fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, true))
	}

	html, err := client.GetGenerationHTML(ctx, apiKey, gen.ID)
	if err != nil {
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, true))
	}

	payload, err := juice.BuildChatCompletionResponse(gen, html, params.Model)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusInternalServerError,
		})
	}

	return okEnvelope(pluginapi.ExecutorResponse{
		Payload: payload,
		Headers: http.Header{
			"Content-Type": {"application/json"},
			"X-Juice-Gen":  {gen.ID},
		},
	})
}

func (a *application) handleExecutorExecuteStream(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	defer a.endWork()

	var req struct {
		pluginapi.ExecutorRequest
		StreamID       string `json:"stream_id,omitempty"`
		HostCallbackID string `json:"host_callback_id,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid executor.execute_stream request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if strings.TrimSpace(req.StreamID) == "" {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "host did not supply stream_id",
			HTTPStatus: http.StatusInternalServerError,
		})
	}

	_, reason, operational := a.isOperational()
	if !operational {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	body := req.Payload
	if len(body) == 0 {
		body = req.OriginalRequest
	}
	params, err := juice.ParseChatRequest(body, req.Model)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:             pluginabi.ErrorCodeCredentialQuota,
			Message:          err.Error(),
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	if a.host != nil && a.inspectCommittedKey(req.AuthID, fp) != committedAuthActive {
		return errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "Juice credential is disabled, deleted, or rotated; retry with current credential",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 1,
		})
	}
	cfg, fence, matched := a.tracker.BeginObservation(req.AuthID, fp, a.now())
	if !cfg.Enabled {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is disabled",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	if !matched {
		adopted := false
		if a.verifyCommittedKey(req.AuthID, fp) {
			if adoptedCfg, adoptedFence, ok := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, a.now()); ok {
				cfg = adoptedCfg
				fence = adoptedFence
				adopted = true
			}
		}
		if !adopted {
			return errorEnvelope(&pluginabi.Error{
				Code:              pluginabi.ErrorCodeTransientRateLimit,
				Message:           "Juice credential was rotated; retry with current credential",
				HTTPStatus:        http.StatusTooManyRequests,
				RetryAfterSeconds: 1,
			})
		}
	}

	effectiveProxy := a.resolveProxyURL(cfg, proxyURL, "", false)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, effectiveProxy)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadGateway,
		})
	}

	if !a.isHostCallbackAlive(req.HostCallbackID) {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "request canceled",
			HTTPStatus: 499,
		})
	}

	resID := juice.NewIdempotencyKey()
	if !a.tracker.TryReserve(req.AuthID, resID, fence, a.now()) {
		return errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "selected Juice account has no remaining unreserved capacity",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 2,
		})
	}
	transferredReservation := false
	shouldRefreshOnExit := false
	defer func() {
		if !transferredReservation {
			a.tracker.ReleaseReservation(req.AuthID, resID, fence, a.now())
			if shouldRefreshOnExit {
				a.refreshAccountAsync(cfg, fence, req.AuthID, apiKey, effectiveProxy, prefix, fp)
			}
		}
	}()

	// Share ONE generation deadline across create + poll + HTML.
	sharedDeadline := a.now().Add(cfg.MaxWait())
	createDeadline := a.now().Add(30 * time.Second)
	if sharedDeadline.Before(createDeadline) {
		createDeadline = sharedDeadline
	}
	createCtx, createCancel := context.WithDeadline(baseCtx, createDeadline)
	defer createCancel()
	stopCreateWatcher := a.startDisconnectWatcher(createCtx, createCancel, req.HostCallbackID)
	defer stopCreateWatcher()

	createReq := juice.CreateGenerationRequest{
		Prompt: params.Prompt,
		Model:  params.Model,
		Seed:   params.Seed,
		Images: params.Images,
		Wait:   "none",
	}
	createCheck := func() error {
		liveAuthProxy := proxyURL
		if a.host != nil {
			st, committedProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
			if st != committedAuthActive {
				return &juice.APIError{
					HTTPStatus:        http.StatusTooManyRequests,
					Code:              "CREDENTIAL_INACTIVE",
					Message:           "Juice credential is disabled, deleted, or rotated; retry with current credential",
					RetryAfterSeconds: 1,
				}
			}
			liveAuthProxy = committedProxy
		}
		if !a.isHostCallbackAlive(req.HostCallbackID) {
			return &juice.APIError{
				HTTPStatus: 499,
				Code:       "CLIENT_DISCONNECTED",
				Message:    "request canceled",
			}
		}
		curCfg, curEpoch, curHostProxy, awaiting, reason, operational := a.operationalHostSnapshot()
		if !operational || awaiting || (fence.Epoch != 0 && fence.Epoch != curEpoch) || curCfg.BaseURL != cfg.BaseURL {
			if reason == "" {
				reason = "cpa-juice configuration changed; retry"
			}
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    reason,
			}
		}
		if a.resolveProxyURL(curCfg, liveAuthProxy, curHostProxy, true) != effectiveProxy {
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    "cpa-juice proxy configuration changed; retry",
			}
		}
		return nil
	}
	gen, err := client.CreateGenerationWithCheck(createCtx, apiKey, createReq, resID, createCheck)
	if err != nil {
		var amb *juice.AmbiguousCreateError
		var guardAPIErr *juice.APIError
		if !errors.As(err, &amb) && errors.As(err, &guardAPIErr) && (guardAPIErr.Code == "CREDENTIAL_INACTIVE" || guardAPIErr.Code == "PLUGIN_DISABLED" || guardAPIErr.Code == "CLIENT_DISCONNECTED") {
			a.tracker.ReleaseReservation(req.AuthID, resID, fence, a.now())
			a.tracker.RemoveIfUnknown(req.AuthID, fence)
			return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
		}
		var ambig *juice.AmbiguousCreateError
		if errors.As(err, &ambig) {
			var wrappedAPI *juice.APIError
			if errors.As(ambig, &wrappedAPI) {
				a.tracker.RecordAPIError(req.AuthID, fp, wrappedAPI, fence, a.now())
			}
			a.tracker.MarkReservationAccepted(req.AuthID, resID, fence, a.now())
			a.tracker.MarkNeedsReconcile(req.AuthID, fence, a.now())
			shouldRefreshOnExit = true
			return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
		}
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
			if (apiErr.HTTPStatus == http.StatusPaymentRequired && apiErr.WireCode == "INSUFFICIENT_FUNDS") ||
				(apiErr.HTTPStatus == http.StatusUnauthorized && apiErr.WireCode == "UNAUTHORIZED") ||
				(apiErr.HTTPStatus == http.StatusForbidden && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED") {
				shouldRefreshOnExit = true
			}
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
	}
	a.tracker.MarkReservationAccepted(req.AuthID, resID, fence, a.now())

	workerCtx, workerOK := a.beginWork()
	if !workerOK {
		if !client.CancelBestEffort(apiKey, gen.ID) {
			a.tracker.MarkNeedsReconcile(req.AuthID, fence, a.now())
		}
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	transferredReservation = true

	streamID := req.StreamID
	hostCallbackID := req.HostCallbackID
	authID := req.AuthID
	streamModel := juice.EffectiveModel(gen, params.Model)
	includeUsage := params.IncludeUsage
	created := a.now().Unix()

	go func() {
		defer a.endWork()
		defer func() {
			if recover() != nil {
				if !client.CancelBestEffort(apiKey, gen.ID) {
					a.tracker.MarkNeedsReconcile(authID, fence, a.now())
				}
				a.closeStream(streamID, &pluginabi.Error{
					Code:       pluginabi.ErrorCodeStreamTruncated,
					Message:    "cpa-juice stream worker recovered from panic",
					HTTPStatus: http.StatusInternalServerError,
				})
			}
			a.tracker.ReleaseReservation(authID, resID, fence, a.now())
			a.refreshAccountAsync(cfg, fence, authID, apiKey, effectiveProxy, prefix, fp)
		}()

		streamCtx, cancel := context.WithDeadline(workerCtx, sharedDeadline)
		defer cancel()
		stopStreamWatcher := a.startDisconnectWatcher(streamCtx, cancel, hostCallbackID)
		defer stopStreamWatcher()

		truncatedErr := func(msg string) *pluginabi.Error {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeStreamTruncated,
				Message:    msg,
				HTTPStatus: http.StatusBadGateway,
			}
		}

		if err := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamRoleChunk(gen.ID, streamModel, created, includeUsage)); err != nil {
			cancel()
			if !client.CancelBestEffort(apiKey, gen.ID) {
				a.tracker.MarkNeedsReconcile(authID, fence, a.now())
			}
			a.closeStream(streamID, truncatedErr("stream closed before role frame"))
			return
		}

		pollCount := 0
		finalGen, err := client.WaitForGeneration(streamCtx, apiKey, gen, cfg.PollInterval(), cfg.MaxWait(), func() {
			pollCount++
			if pollCount%3 == 0 {
				if emitErr := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamHeartbeatChunk(gen.ID, streamModel, created, includeUsage)); emitErr != nil {
					cancel()
				}
			}
		})
		if err != nil {
			var apiErr *juice.APIError
			if errors.As(err, &apiErr) {
				a.tracker.RecordAPIError(authID, fp, apiErr, fence, a.now())
			}
			var uncertain *juice.UncertainJobStateError
			if errors.As(err, &uncertain) {
				a.tracker.MarkNeedsReconcile(authID, fence, a.now())
			}
			detail := juice.MapErrorToPluginError(err, cfg, true)
			if detail != nil {
				detail.Code = pluginabi.ErrorCodeStreamTruncated
			}
			a.closeStream(streamID, detail)
			return
		}

		html, err := client.GetGenerationHTML(streamCtx, apiKey, finalGen.ID)
		if err != nil {
			var apiErr *juice.APIError
			if errors.As(err, &apiErr) {
				a.tracker.RecordAPIError(authID, fp, apiErr, fence, a.now())
			}
			var uncertain *juice.UncertainJobStateError
			if errors.As(err, &uncertain) {
				a.tracker.MarkNeedsReconcile(authID, fence, a.now())
			}
			detail := juice.MapErrorToPluginError(err, cfg, true)
			if detail != nil {
				detail.Code = pluginabi.ErrorCodeStreamTruncated
			}
			a.closeStream(streamID, detail)
			return
		}

		if err := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamContentChunk(finalGen.ID, streamModel, created, html, includeUsage)); err != nil {
			a.closeStream(streamID, truncatedErr("failed to emit content frame"))
			return
		}
		if err := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamFinishChunk(finalGen.ID, streamModel, created, finalGen, includeUsage)); err != nil {
			a.closeStream(streamID, truncatedErr("failed to emit finish frame"))
			return
		}
		if includeUsage {
			if usageChunk := juice.BuildStreamUsageChunk(finalGen.ID, streamModel, created, finalGen.Usage); len(usageChunk) > 0 {
				if err := a.emitStreamBounded(streamCtx, streamID, usageChunk); err != nil {
					a.closeStream(streamID, truncatedErr("failed to emit usage frame"))
					return
				}
			}
		}
		if err := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamDone()); err != nil {
			a.closeStream(streamID, truncatedErr("failed to emit stream done frame"))
			return
		}
		a.closeStream(streamID, nil)
	}()

	return okEnvelope(map[string]any{
		"headers": http.Header{
			"Content-Type":  {"text/event-stream"},
			"Cache-Control": {"no-cache"},
			"X-Juice-Gen":   {gen.ID},
		},
	})
}

func (a *application) handleQuotaFetch(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{Code: "plugin_stopping", Message: "cpa-juice is stopping", HTTPStatus: http.StatusServiceUnavailable})
	}
	defer a.endWork()

	if _, reason, operational := a.isOperational(); !operational {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	var req pluginapi.QuotaFetchRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid quota.fetch request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.Provider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	// Capture the tracker fence BEFORE inspecting CPA's committed store so a
	// concurrent key rotation cannot be undone by a paused verification.
	// Defer AdoptVerifiedKey until after GetAccount + post-check so a mid-fetch
	// disable or delete never leaves a provisional record in pool totals.
	preSnap := a.operationalHostSnapshotFull()
	cfg, fence, matched, exists := a.tracker.PeekObservationWithExists(req.AuthID, fp, a.now())
	status, liveProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
	if status == committedAuthKeyMismatch || status == committedAuthDisabledMismatch {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "quota fetch superseded by configuration or credential change; retry",
			HTTPStatus: http.StatusConflict,
		})
	}
	if status == committedAuthActive || status == committedAuthDisabled {
		proxyURL = liveProxy
	}
	var (
		trackInPool bool
		needsAdopt  bool
		wasPending  bool
	)
	if status == committedAuthDisabled {
		// Disabled CPA credential (whether untracked, tracked pre-reconciliation,
		// or pruned/tombstoned): return live quota without mutating pool totals.
		trackInPool = false
	} else if !matched || !exists {
		if a.host != nil && status != committedAuthActive {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
		trackInPool = true
		needsAdopt = true
	} else {
		if a.host != nil && status != committedAuthActive {
			if status == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
				if diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp); okDisk {
					proxyURL = diskProxy
					wasPending = true
				} else {
					return errorEnvelope(&pluginabi.Error{
						Code:       pluginabi.ErrorCodeRequestScoped,
						Message:    "quota fetch superseded by configuration or credential change; retry",
						HTTPStatus: http.StatusConflict,
					})
				}
			} else {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "quota fetch superseded by configuration or credential change; retry",
					HTTPStatus: http.StatusConflict,
				})
			}
		}
		trackInPool = true
	}

	midSnap := a.operationalHostSnapshotFull()
	if !midSnap.operational || (midSnap.awaiting && (!preSnap.awaiting || midSnap.epoch != preSnap.epoch)) || midSnap.cfg.BaseURL != cfg.BaseURL {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "quota fetch superseded by configuration or credential change; retry",
			HTTPStatus: http.StatusConflict,
		})
	}
	baseHostProxy := req.Host.ProxyURL
	if midSnap.hostGen != preSnap.hostGen {
		baseHostProxy = midSnap.cachedProxy
	}
	cfg = midSnap.cfg
	usedProxy := a.resolveProxyURL(cfg, proxyURL, baseHostProxy, true)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, usedProxy)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadGateway,
		})
	}

	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()

	snap, err := client.GetAccount(ctx, apiKey)
	if a.host != nil {
		// Always re-check committed key identity, proxy, & disabled state after GetAccount
		// (even for initially disabled reads) so a key rotation, proxy edit, or deletion in
		// flight never returns the previous key's balance or mutates pool totals.
		postStatus, postProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
		if postStatus == committedAuthKeyMismatch || postStatus == committedAuthDisabledMismatch {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
		if postStatus == committedAuthDisabled {
			trackInPool = false
		} else if postStatus != committedAuthActive {
			if wasPending && postStatus == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
				diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
				if !okDisk {
					return errorEnvelope(&pluginabi.Error{
						Code:       pluginabi.ErrorCodeRequestScoped,
						Message:    "quota fetch superseded by configuration or credential change; retry",
						HTTPStatus: http.StatusConflict,
					})
				}
				postProxy = diskProxy
			} else {
				return errorEnvelope(&pluginabi.Error{
					Code:       pluginabi.ErrorCodeRequestScoped,
					Message:    "quota fetch superseded by configuration or credential change; retry",
					HTTPStatus: http.StatusConflict,
				})
			}
		}
		postSnap := a.operationalHostSnapshotFull()
		if !postSnap.operational || postSnap.cfg.BaseURL != cfg.BaseURL ||
			(postSnap.awaiting && (!midSnap.awaiting || postSnap.epoch != midSnap.epoch)) ||
			a.effectivePostProxy(postSnap.cfg, postProxy, baseHostProxy, postSnap.cachedProxy, midSnap.hostGen, postSnap.hostGen) != usedProxy {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
	}
	if trackInPool && needsAdopt {
		obsStartedAt := fence.StartedAt
		if obsStartedAt.IsZero() {
			obsStartedAt = a.now()
		}
		adoptedCfg, adoptedFence, adopted := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, obsStartedAt)
		if !adopted {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
		cfg = adoptedCfg
		fence = adoptedFence
	}
	if err != nil {
		var apiErr *juice.APIError
		if trackInPool && errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, cfg, false))
	}

	if !trackInPool {
		if fence.Epoch != 0 && fence.Epoch != a.tracker.Epoch() {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
		return okEnvelope(buildQuotaResponse(juice.BuildAccountState(req.AuthID, "", prefix, &snap, cfg, a.now())))
	}
	st, accepted := a.tracker.RecordAccount(req.AuthID, "", prefix, fp, snap, fence, a.now())
	if !accepted {
		curSt, ok := a.tracker.GetVerifiedForFence(req.AuthID, fp, fence, a.now())
		if !ok {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "quota fetch superseded by configuration or credential change; retry",
				HTTPStatus: http.StatusConflict,
			})
		}
		st = curSt
	}
	return okEnvelope(buildQuotaResponse(st))
}

func (a *application) handleQuotaReset(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: "cpa-juice is stopping"})
	}
	defer a.endWork()

	if _, reason, operational := a.isOperational(); !operational {
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: reason})
	}

	var req pluginapi.QuotaResetRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid quota.reset request",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if err := validateJuiceProvider(req.Provider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	preSnap := a.operationalHostSnapshotFull()
	cfg, fence, matched, exists := a.tracker.PeekObservationWithExists(req.AuthID, fp, a.now())
	status, liveProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
	if status == committedAuthDisabled {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "credential is disabled in CPA",
		})
	}
	if status == committedAuthKeyMismatch || status == committedAuthDisabledMismatch {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "refresh was superseded by newer account state; retry",
		})
	}
	if status == committedAuthActive {
		proxyURL = liveProxy
	}
	needsAdopt := false
	wasPending := false
	if !matched || !exists {
		if a.host != nil && status != committedAuthActive {
			return okEnvelope(pluginapi.QuotaResetResponse{
				Success: false,
				Message: "refresh was superseded by newer account state; retry",
			})
		}
		needsAdopt = true
	} else if a.host != nil && status != committedAuthActive {
		if status == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
			if diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp); okDisk {
				proxyURL = diskProxy
				wasPending = true
			} else {
				return okEnvelope(pluginapi.QuotaResetResponse{
					Success: false,
					Message: "refresh was superseded by newer account state; retry",
				})
			}
		} else {
			return okEnvelope(pluginapi.QuotaResetResponse{
				Success: false,
				Message: "refresh was superseded by newer account state; retry",
			})
		}
	}

	midSnap := a.operationalHostSnapshotFull()
	if !midSnap.operational || (midSnap.awaiting && (!preSnap.awaiting || midSnap.epoch != preSnap.epoch)) || midSnap.cfg.BaseURL != cfg.BaseURL {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "refresh was superseded by newer account state; retry",
		})
	}
	baseHostProxy := req.Host.ProxyURL
	if midSnap.hostGen != preSnap.hostGen {
		baseHostProxy = midSnap.cachedProxy
	}
	cfg = midSnap.cfg
	usedProxy := a.resolveProxyURL(cfg, proxyURL, baseHostProxy, true)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, usedProxy)
	if err != nil {
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: err.Error()})
	}
	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()

	snap, err := client.GetAccount(ctx, apiKey)
	postStatus, postProxy := a.inspectCommittedKeyWithProxy(req.AuthID, fp)
	if postStatus == committedAuthDisabled {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "credential is disabled in CPA",
		})
	}
	if a.host != nil {
		if postStatus != committedAuthActive {
			if wasPending && postStatus == committedAuthNotFound && a.tracker.IsPendingRegistration(req.AuthID, a.now()) {
				diskProxy, okDisk := a.verifyPendingDiskFile(req.AuthID, fp)
				if !okDisk {
					return okEnvelope(pluginapi.QuotaResetResponse{
						Success: false,
						Message: "refresh was superseded by newer account state; retry",
					})
				}
				postProxy = diskProxy
			} else {
				return okEnvelope(pluginapi.QuotaResetResponse{
					Success: false,
					Message: "refresh was superseded by newer account state; retry",
				})
			}
		}
		postSnap := a.operationalHostSnapshotFull()
		if !postSnap.operational || postSnap.cfg.BaseURL != cfg.BaseURL ||
			(postSnap.awaiting && (!midSnap.awaiting || postSnap.epoch != midSnap.epoch)) ||
			a.effectivePostProxy(postSnap.cfg, postProxy, baseHostProxy, postSnap.cachedProxy, midSnap.hostGen, postSnap.hostGen) != usedProxy {
			return okEnvelope(pluginapi.QuotaResetResponse{
				Success: false,
				Message: "refresh was superseded by newer account state; retry",
			})
		}
	}
	if needsAdopt {
		obsStartedAt := fence.StartedAt
		if obsStartedAt.IsZero() {
			obsStartedAt = a.now()
		}
		adoptedCfg, adoptedFence, adopted := a.tracker.AdoptVerifiedKey(req.AuthID, fp, fence, obsStartedAt)
		if !adopted {
			return okEnvelope(pluginapi.QuotaResetResponse{
				Success: false,
				Message: "refresh was superseded by newer account state; retry",
			})
		}
		cfg = adoptedCfg
		fence = adoptedFence
	}
	if err != nil {
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(req.AuthID, fp, apiErr, fence, a.now())
		}
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: juice.SanitizeMessage(err.Error())})
	}
	st, accepted := a.tracker.RecordAccount(req.AuthID, "", prefix, fp, snap, fence, a.now())
	if !accepted {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "refresh was superseded by newer account state; retry",
		})
	}
	if st.State != juice.StateAvailable {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: fmt.Sprintf("account still unavailable: $%.2f available (%d designs left, state=%s)", st.AvailableUSD, st.DesignsLeft, st.State),
		})
	}
	// CPA's management quota-reset handler calls authManager.ResetQuota once we
	// return Success: true, so do not invoke host.routing.reset_cooldown twice.
	return okEnvelope(pluginapi.QuotaResetResponse{
		Success: true,
		Message: fmt.Sprintf("refreshed and ready to clear cooldown: $%.2f available (%d designs left)", st.AvailableUSD, st.DesignsLeft),
	})
}

func (a *application) handleManagement(raw []byte) []byte {
	var req struct {
		pluginapi.ManagementRequest
		HostCallbackID string `json:"host_callback_id,omitempty"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "invalid request"})
	}

	switch {
	case req.Method == http.MethodGet && req.Path == "/v0/resource/plugins/cpa-juice/status":
		return mgmtResponse(http.StatusOK, "text/html; charset=utf-8", dashboardHTML)

	case req.Method == http.MethodGet && req.Path == "/v0/management/cpa-juice/status":
		return mgmtJSON(http.StatusOK, a.tracker.Summary(a.now()))

	case req.Method == http.MethodPost && req.Path == "/v0/management/cpa-juice/refresh":
		if _, reason, operational := a.isOperational(); !operational {
			return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": reason})
		}
		baseCtx, ok := a.beginWork()
		if !ok {
			return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "cpa-juice is stopping"})
		}
		defer a.endWork()
		refreshCtx, cancel := context.WithCancel(baseCtx)
		defer cancel()
		if !a.isHostCallbackAlive(req.HostCallbackID) {
			return mgmtJSON(499, map[string]string{"error": "request canceled"})
		}
		stopWatcher := a.startDisconnectWatcher(refreshCtx, cancel, req.HostCallbackID)
		defer stopWatcher()
		refreshed, errs := a.refreshAllAccounts(refreshCtx)
		return mgmtJSON(http.StatusOK, map[string]any{
			"refreshed": refreshed,
			"errors":    errs,
			"pool":      a.tracker.Summary(a.now()),
		})

	case req.Method == http.MethodPost && req.Path == "/v0/management/cpa-juice/accounts":
		if _, reason, operational := a.isOperational(); !operational {
			return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": reason})
		}
		baseCtx, ok := a.beginWork()
		if !ok {
			return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "cpa-juice is stopping"})
		}
		defer a.endWork()
		return a.handleAddAccount(baseCtx, req.HostCallbackID, req.Body)

	default:
		return mgmtJSON(http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (a *application) handleAddAccount(baseCtx context.Context, hostCallbackID string, body []byte) []byte {
	a.addMu.Lock()
	defer a.addMu.Unlock()

	if !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}

	cfg, origEpoch, cachedProxy, awaiting, reason, operational := a.operationalHostSnapshot()
	if !operational {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": reason})
	}
	if awaiting {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{
			"error": "CPA host configuration refresh in progress after reload; retry",
		})
	}

	var input struct {
		APIKey   string `json:"api_key"`
		Label    string `json:"label,omitempty"`
		ProxyURL string `json:"proxy_url,omitempty"`
		Replace  bool   `json:"replace,omitempty"`
	}
	if err := json.Unmarshal(body, &input); err != nil {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
	}
	apiKey, err := juice.ValidateAPIKey(input.APIKey)
	if err != nil {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	proxyURL, err := juice.ValidateProxyURL(input.ProxyURL)
	if err != nil {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	if len(proxyURL) > 2048 {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "proxy_url must be 2048 bytes or fewer"})
	}
	fp := juice.KeyFingerprint(apiKey)
	verifyProxyURL := proxyURL
	if verifyProxyURL == "" {
		savedProxy, lookupErr := a.findExistingProxyForKey(fp)
		if lookupErr != nil {
			return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": lookupErr.Error()})
		}
		if savedProxy != "" {
			verifyProxyURL = savedProxy
		}
	}

	reqCtx, reqCancel := context.WithCancel(baseCtx)
	defer reqCancel()
	stopWatcher := a.startDisconnectWatcher(reqCtx, reqCancel, hostCallbackID)
	defer stopWatcher()
	if reqCtx.Err() != nil || !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}
	midSnap := a.operationalHostSnapshotFull()
	if !midSnap.operational {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": midSnap.reason})
	}
	if midSnap.awaiting {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{
			"error": "CPA host configuration refresh in progress after reload; retry",
		})
	}
	if midSnap.epoch != origEpoch {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "plugin configuration changed while verifying account; retry"})
	}
	cfg = midSnap.cfg
	cachedProxy = midSnap.cachedProxy
	usedVerifyProxy := a.resolveProxyURL(cfg, verifyProxyURL, cachedProxy, true)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, usedVerifyProxy)
	if err != nil {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}
	ctx, cancel := context.WithTimeout(reqCtx, 20*time.Second)
	defer cancel()

	reqStartedAt := a.now()
	snap, err := client.GetAccount(ctx, apiKey)
	if err != nil {
		if reqCtx.Err() != nil || !a.isHostCallbackAlive(hostCallbackID) {
			return mgmtJSON(499, map[string]string{"error": "request canceled"})
		}
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "failed to verify Juice API key: " + juice.SanitizeMessage(err.Error())})
	}
	if reqCtx.Err() != nil || !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}
	if origEpoch != a.tracker.Epoch() {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "plugin configuration changed while verifying account; retry"})
	}

	label := strings.TrimSpace(input.Label)
	if len(label) > 256 {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "label must be 256 bytes or fewer"})
	}
	if label == "" {
		label = snap.Auth.Name
	}
	fileName := juice.AuthFileName(snap.Auth.ID, apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)

	var listResp struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); err != nil {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "unable to inspect existing auth files: " + err.Error()})
	}

	if a.isAwaitingHostSummary() {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{
			"error": "CPA auth directory refresh in progress after reload; retry",
		})
	}
	_, cachedDir := a.getCachedHostInfo()
	normCachedDir := normalizeDirPath(cachedDir)
	var liveAuthDir string
	for _, f := range listResp.Files {
		if p := strings.TrimSpace(f.Path); p != "" {
			if normCachedDir != "" && !isPathWithinDir(p, normCachedDir) {
				return mgmtJSON(http.StatusConflict, map[string]string{
					"error": "CPA auth directory transition in progress; retry",
				})
			}
			if liveAuthDir == "" {
				liveAuthDir = normalizeDirPath(filepath.Dir(p))
			}
		}
		isJuice := strings.EqualFold(f.Provider, juice.ProviderID) || strings.EqualFold(f.Type, juice.ProviderID)
		if isJuice {
			rawJSON, err := a.readAuthJSON(f)
			if err != nil {
				if strings.Contains(err.Error(), "exceeds") {
					continue
				}
				return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "unable to read existing Juice auth file for duplicate check"})
			}
			if parsed, isJuiceFile, err := juice.ParseStoredAuth(rawJSON); err == nil && isJuiceFile {
				if juice.KeyFingerprint(parsed.APIKey) == fp {
					authID := f.ID
					if authID == "" {
						authID = f.Name
					}
					isDisabled := f.Disabled || parsed.Disabled
					var st juice.AccountState
					curCfg, curEpoch, curCachedProxy, curAwaiting, _, curOperational := a.operationalHostSnapshot()
					if !isDisabled && curOperational && curEpoch == origEpoch && !curAwaiting &&
						a.resolveProxyURL(curCfg, parsed.ProxyURL, curCachedProxy, true) == usedVerifyProxy {
						_, fence, matched := a.tracker.BeginObservation(authID, fp, reqStartedAt)
						if matched {
							fence.Epoch = origEpoch
							if recSt, accepted := a.tracker.RecordAccount(authID, f.Label, prefix, fp, snap, fence, a.now()); accepted {
								st = recSt
							} else if curSt, ok := a.tracker.GetForKey(authID, fp, origEpoch, a.now()); ok {
								st = curSt
							} else {
								st = juice.BuildAccountState(authID, f.Label, prefix, &snap, cfg, a.now())
							}
						} else if curSt, ok := a.tracker.GetForKey(authID, fp, origEpoch, a.now()); ok {
							st = curSt
						} else {
							st = juice.BuildAccountState(authID, f.Label, prefix, &snap, cfg, a.now())
						}
					} else if !isDisabled {
						if curSt, ok := a.tracker.GetForKey(authID, fp, origEpoch, a.now()); ok {
							st = curSt
						} else {
							st = juice.BuildAccountState(authID, f.Label, prefix, &snap, cfg, a.now())
						}
					}
					return mgmtJSON(http.StatusOK, map[string]any{
						"file":           f.Name,
						"path":           f.Path,
						"already_exists": true,
						"disabled":       isDisabled,
						"account":        st,
					})
				}
			}
		}
		if !input.Replace {
			targetDir := normCachedDir
			if targetDir == "" {
				targetDir = liveAuthDir
			}
			sameTarget := false
			if targetDir != "" && strings.TrimSpace(f.Path) != "" {
				sameTarget = normalizeDirPath(f.Path) == normalizeDirPath(filepath.Join(targetDir, fileName))
			} else if strings.TrimSpace(f.Path) == "" {
				sameTarget = strings.EqualFold(f.Name, fileName)
			}
			if sameTarget {
				return mgmtJSON(http.StatusConflict, map[string]string{
					"error": fmt.Sprintf("auth file %s already exists; set replace=true to overwrite", fileName),
				})
			}
		}
	}

	authDir := normCachedDir
	if authDir == "" {
		authDir = liveAuthDir
	}
	if authDir == "" {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{
			"error": "CPA auth directory is not yet known; retry after startup",
		})
	}
	// Also check unregistered .json files already in authDir (recursively, matching
	// CPA's filestore) so a custom-named, nested, or pre-watcher file with the same
	// key returns idempotent 200 instead of creating a duplicate file.
	var foundDiskResp []byte
	_ = walkAuthJSONFiles(authDir, func(fullPath, relName string) error {
		rawDisk, rErr := readRegularFileLimited(fullPath, 1<<20)
		if rErr != nil {
			return nil
		}
		if parsedDisk, isJuiceDisk, pErr := juice.ParseStoredAuth(rawDisk); pErr == nil && isJuiceDisk && juice.KeyFingerprint(parsedDisk.APIKey) == fp {
			var existingState juice.AccountState
			if !parsedDisk.Disabled {
				var ok bool
				existingState, ok = a.tracker.GetForKey(relName, fp, origEpoch, a.now())
				if !ok {
					existingState = juice.BuildAccountState(relName, parsedDisk.Label, prefix, &snap, cfg, a.now())
				}
			}
			foundDiskResp = mgmtJSON(http.StatusOK, map[string]any{
				"file":           relName,
				"path":           fullPath,
				"already_exists": true,
				"disabled":       parsedDisk.Disabled,
				"account":        existingState,
			})
			return errStopWalk
		}
		return nil
	})
	if foundDiskResp != nil {
		return foundDiskResp
	}

	stored := juice.StoredAuth{
		Type:     juice.ProviderID,
		APIKey:   apiKey,
		Label:    label,
		ProxyURL: proxyURL,
	}
	rawAuth, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to encode auth file"})
	}
	if len(rawAuth) > 64<<10 {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "serialized auth file exceeds size limit"})
	}

	// Mark save in-flight BEFORE writing to disk so background reconciler cannot
	// prune or race against the newly published file.
	a.tracker.BeginSave()
	defer a.tracker.EndSave()

	if origEpoch != a.tracker.Epoch() {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "plugin configuration changed while saving account; retry"})
	}

	// Publish atomically directly to CPA's authDir (CPA's watcher picks up the file).
	// Write + fsync to a hidden temp file FIRST so partial/empty .json files are
	// never visible in authDir; then publish via os.Link (atomic no-clobber) for
	// replace=false or os.Rename (atomic replace) for replace=true.
	candidatePath := filepath.Join(authDir, fileName)
	var initialTargetInfo os.FileInfo
	var initialTargetHash [32]byte
	initialTargetExisted := false
	if input.Replace {
		info, err := os.Lstat(candidatePath)
		if err != nil && !os.IsNotExist(err) {
			return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to inspect existing auth file"})
		}
		if err == nil {
			if !info.Mode().IsRegular() {
				return mgmtJSON(http.StatusBadRequest, map[string]string{
					"error": fmt.Sprintf("refusing to replace non-regular target %s", fileName),
				})
			}
			initialRaw, rErr := readRegularFileLimited(candidatePath, 1<<20)
			if rErr != nil {
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "existing target auth file changed while saving account; retry"})
			}
			afterInfo, afterErr := os.Lstat(candidatePath)
			if afterErr != nil || !afterInfo.Mode().IsRegular() || !os.SameFile(info, afterInfo) ||
				afterInfo.Size() != info.Size() || !afterInfo.ModTime().Equal(info.ModTime()) {
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "existing target auth file changed while saving account; retry"})
			}
			initialTargetExisted = true
			initialTargetInfo = afterInfo
			initialTargetHash = sha256.Sum256(initialRaw)
		}
	}
	tmpFile, err := os.CreateTemp(authDir, ".juice-tmp-*")
	if err != nil {
		return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to create temporary auth file"})
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	chmodErr := tmpFile.Chmod(0o600)
	_, writeErr := tmpFile.Write(rawAuth)
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if chmodErr != nil || writeErr != nil || syncErr != nil || closeErr != nil {
		return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to write temporary auth file"})
	}
	// Re-check live CPA inventory directory right before publish so an auth-dir
	// reload that hasn't reached model.static yet cannot strand the new file.
	var prePublishList struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &prePublishList); err != nil {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "unable to re-verify existing auth files before saving: " + err.Error()})
	}
	for _, f := range prePublishList.Files {
		if p := strings.TrimSpace(f.Path); p != "" {
			if !isPathWithinDir(p, authDir) {
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "CPA auth directory changed while saving account; retry"})
			}
		}
		if strings.EqualFold(f.Provider, juice.ProviderID) || strings.EqualFold(f.Type, juice.ProviderID) {
			rawExist, rErr := a.readAuthJSON(f)
			if rErr != nil {
				if strings.Contains(rErr.Error(), "exceeds") || os.IsNotExist(rErr) {
					continue
				}
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "existing Juice auth file changed while saving account; retry"})
			}
			if parsedExist, isJuiceExist, pErr := juice.ParseStoredAuth(rawExist); pErr == nil && isJuiceExist &&
				juice.KeyFingerprint(parsedExist.APIKey) == fp {
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "account was uploaded concurrently; retry"})
			}
		}
	}

	if reqCtx.Err() != nil || !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}

	// Hold a.mu.RLock across the final config/enabled/epoch/authDir/proxy checks,
	// recursive disk duplicate & symlink checks, atomic publish, and tracker adoption
	// so plugin.reconfigure / auth-dir / proxy changes or concurrent uploads cannot
	// interleave with publication.
	a.mu.RLock()
	if a.stopping || !a.hasValidConfig || !a.cfg.Enabled || origEpoch != a.tracker.Epoch() {
		a.mu.RUnlock()
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "plugin configuration changed while saving account; retry"})
	}
	if a.awaitingHostSummary || (a.cachedAuthDir != "" && normalizeDirPath(a.cachedAuthDir) != authDir) {
		a.mu.RUnlock()
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "CPA auth directory changed while saving account; retry"})
	}
	if a.resolveProxyURL(a.cfg, proxyURL, a.cachedHostProxy, true) != usedVerifyProxy {
		a.mu.RUnlock()
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "CPA proxy configuration changed while verifying account; retry"})
	}
	// Re-scan authDir recursively on disk immediately before publish so a
	// concurrently written, not-yet-registered file under another filename or
	// subdirectory cannot duplicate the key.
	var finalScanConflict string
	scanErr := walkAuthJSONFiles(authDir, func(fullPath, _ string) error {
		if input.Replace && normalizeDirPath(fullPath) == normalizeDirPath(candidatePath) {
			return nil
		}
		rawDisk, rErr := readRegularFileLimited(fullPath, 1<<20)
		if rErr != nil {
			if os.IsNotExist(rErr) || strings.Contains(rErr.Error(), "exceeds") {
				return nil
			}
			finalScanConflict = "existing auth file changed while saving account; retry"
			return errStopWalk
		}
		parsedDisk, isJuiceDisk, pErr := juice.ParseStoredAuth(rawDisk)
		if isJuiceDisk && ((pErr == nil && juice.KeyFingerprint(parsedDisk.APIKey) == fp) ||
			(pErr != nil && (parsedDisk.APIKey == "" || juice.KeyFingerprint(parsedDisk.APIKey) == fp))) {
			finalScanConflict = "account was uploaded concurrently; retry"
			return errStopWalk
		}
		return nil
	})
	if finalScanConflict != "" {
		a.mu.RUnlock()
		return mgmtJSON(http.StatusConflict, map[string]string{"error": finalScanConflict})
	}
	if scanErr != nil {
		a.mu.RUnlock()
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "unable to re-scan auth directory before saving; retry"})
	}
	if input.Replace && initialTargetExisted {
		// Re-check target identity against the initially inspected file via Lstat
		// (does not follow symlinks) and reject same-key concurrent uploads so
		// os.Rename cannot clobber a concurrent replacement with a different key
		// or overwrite a concurrent same-key upload's disabled/proxy/metadata.
		preInfo, lErr := os.Lstat(candidatePath)
		if lErr != nil || !preInfo.Mode().IsRegular() || !os.SameFile(initialTargetInfo, preInfo) ||
			preInfo.Size() != initialTargetInfo.Size() || !preInfo.ModTime().Equal(initialTargetInfo.ModTime()) {
			a.mu.RUnlock()
			return mgmtJSON(http.StatusConflict, map[string]string{"error": "target auth file changed while saving account; retry"})
		}
		rawDisk, rErr := readRegularFileLimited(candidatePath, 1<<20)
		if rErr != nil {
			a.mu.RUnlock()
			return mgmtJSON(http.StatusConflict, map[string]string{"error": "target auth file changed while saving account; retry"})
		}
		postInfo, postLErr := os.Lstat(candidatePath)
		if postLErr != nil || !postInfo.Mode().IsRegular() || !os.SameFile(initialTargetInfo, postInfo) ||
			postInfo.Size() != initialTargetInfo.Size() || !postInfo.ModTime().Equal(initialTargetInfo.ModTime()) ||
			sha256.Sum256(rawDisk) != initialTargetHash {
			a.mu.RUnlock()
			return mgmtJSON(http.StatusConflict, map[string]string{"error": "target auth file changed while saving account; retry"})
		}
		parsedDisk, isJuiceDisk, pErr := juice.ParseStoredAuth(rawDisk)
		if isJuiceDisk && ((pErr == nil && juice.KeyFingerprint(parsedDisk.APIKey) == fp) ||
			(pErr != nil && (parsedDisk.APIKey == "" || juice.KeyFingerprint(parsedDisk.APIKey) == fp))) {
			a.mu.RUnlock()
			return mgmtJSON(http.StatusConflict, map[string]string{"error": "account was uploaded concurrently; retry"})
		}
	}
	if reqCtx.Err() != nil {
		a.mu.RUnlock()
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}
	preFence, _ := a.tracker.BeginRefreshObservation(fileName, 0, a.now())
	var publishErr error
	if !input.Replace || !initialTargetExisted {
		publishErr = os.Link(tmpPath, candidatePath)
	} else {
		publishErr = os.Rename(tmpPath, candidatePath)
		if publishErr == nil {
			cleanupTmp = false
		}
	}
	var st juice.AccountState
	if publishErr == nil {
		if _, authFence, adopted := a.tracker.AdoptVerifiedKey(fileName, fp, preFence, a.now()); adopted {
			authFence.Epoch = origEpoch
			authFence.CheckedAt = reqStartedAt
			if recSt, accepted := a.tracker.RecordAccount(fileName, label, prefix, fp, snap, authFence, a.now()); accepted {
				st = recSt
			} else if curSt, ok := a.tracker.GetForKey(fileName, fp, origEpoch, a.now()); ok {
				st = curSt
			} else {
				st = juice.BuildAccountState(fileName, label, prefix, &snap, cfg, a.now())
			}
			a.tracker.MarkPendingRegistration(fileName, a.now().Add(15*time.Second))
		} else if curSt, ok := a.tracker.GetForKey(fileName, fp, origEpoch, a.now()); ok {
			st = curSt
		} else {
			st = juice.BuildAccountState(fileName, label, prefix, &snap, cfg, a.now())
		}
	}
	a.mu.RUnlock()
	if publishErr != nil {
		if !input.Replace && os.IsExist(publishErr) {
			// Immediate retry before CPA's file watcher registers the file:
			// safely read only regular files (never block on FIFOs) and return
			// idempotent 200 OK if the key fingerprint matches.
			if existingRaw, readErr := readRegularFileLimited(candidatePath, 1<<20); readErr == nil {
				if parsed, isJuiceFile, parseErr := juice.ParseStoredAuth(existingRaw); parseErr == nil && isJuiceFile && juice.KeyFingerprint(parsed.APIKey) == fp {
					var existingState juice.AccountState
					if !parsed.Disabled {
						var ok bool
						existingState, ok = a.tracker.GetForKey(fileName, fp, origEpoch, a.now())
						if !ok {
							existingState = juice.BuildAccountState(fileName, label, prefix, &snap, cfg, a.now())
						}
					}
					return mgmtJSON(http.StatusOK, map[string]any{
						"file":           fileName,
						"path":           candidatePath,
						"already_exists": true,
						"disabled":       parsed.Disabled,
						"account":        existingState,
					})
				}
			}
			return mgmtJSON(http.StatusConflict, map[string]string{
				"error": fmt.Sprintf("file %s already exists on disk; set replace=true to overwrite", fileName),
			})
		}
		if input.Replace && !initialTargetExisted && os.IsExist(publishErr) {
			return mgmtJSON(http.StatusConflict, map[string]string{
				"error": "target auth file was created concurrently; retry",
			})
		}
		if !input.Replace {
			return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to publish auth file atomically"})
		}
		return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to replace auth file atomically"})
	}

	return mgmtJSON(http.StatusCreated, map[string]any{
		"file":    fileName,
		"path":    candidatePath,
		"account": st,
	})
}

func (a *application) refreshAllAccounts(baseCtx context.Context) (int, []string) {
	listCfg, listEpoch, _, awaiting, reason, okOp := a.operationalHostSnapshot()
	if !okOp {
		return 0, []string{reason}
	}
	if awaiting {
		return 0, []string{"CPA host configuration refresh in progress; retry"}
	}
	listHostGen := a.hostSummaryGeneration()
	_, listAuthDir := a.getCachedHostInfo()
	normListAuthDir := normalizeDirPath(listAuthDir)
	listStartedAt := a.now()
	invVersion, listSeq, savesActive := a.tracker.BeginInventorySnapshot()
	var listResp struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); err != nil {
		return 0, []string{"host auth list unavailable: " + err.Error()}
	}

	type target struct {
		entry  pluginapi.HostAuthFileEntry
		authID string
	}
	known := make(map[string]struct{})
	var targets []target
	for _, f := range listResp.Files {
		if !strings.EqualFold(f.Provider, juice.ProviderID) && !strings.EqualFold(f.Type, juice.ProviderID) {
			continue
		}
		if p := strings.TrimSpace(f.Path); p != "" && normListAuthDir != "" && !isPathWithinDir(p, normListAuthDir) {
			// Skip credentials belonging to a retired auth-dir before reading or probing.
			continue
		}
		authID := f.ID
		if authID == "" {
			authID = f.Name
		}
		if f.Disabled {
			// Clear post-add registration grace only when the bounded regular-file
			// read confirms the auth file itself is disabled (not a freshly written
			// enabled replacement from POST /accounts replace=true awaiting watcher
			// sync, and never calling CPA's unbounded os.ReadFile on a FIFO path).
			if authID != "" {
				if rawJSON, err := a.readAuthJSON(f); err == nil {
					if parsed, isJuice, pErr := juice.ParseStoredAuth(rawJSON); pErr == nil && isJuice && parsed.Disabled {
						a.tracker.ClearPendingRegistrationIfFingerprint(authID, juice.KeyFingerprint(parsed.APIKey))
					}
				}
			}
			continue
		}
		// CPA has already registered this enabled credential; clear any post-add grace
		// so a mid-refresh disable or delete can be pruned in this pass.
		a.tracker.ClearPendingRegistration(authID)
		known[authID] = struct{}{}
		targets = append(targets, target{entry: f, authID: authID})
	}

	refreshed := 0
	var errs []string
	completedInventory := true

	for _, t := range targets {
		if baseCtx.Err() != nil {
			completedInventory = false
			break
		}
		preFence, ok := a.tracker.BeginRefreshObservation(t.authID, listSeq, a.now())
		if !ok {
			completedInventory = false
			break
		}
		rawJSON, err := a.readAuthJSON(t.entry)
		if err != nil {
			if os.IsNotExist(err) {
				delete(known, t.authID)
			} else {
				// Preserve cached quota/state on transient read/inode-change errors
				// so a concurrent atomic file rewrite cannot wipe an exhausted wallet.
				errs = append(errs, fmt.Sprintf("%s: host auth read failed", t.authID))
			}
			continue
		}
		parsedAuth, isJuiceAuth, err := juice.ParseStoredAuth(rawJSON)
		if err != nil || !isJuiceAuth {
			// Preserve cached quota/state on parse failure (e.g. transient
			// truncation during in-place rewrite) so exhausted wallets aren't probed.
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", t.authID, err))
			}
			continue
		}
		apiKey := parsedAuth.APIKey
		proxyURL := parsedAuth.ProxyURL
		fp := juice.KeyFingerprint(apiKey)
		if parsedAuth.Disabled {
			// File is disabled on disk even before CPA's watcher updates f.Disabled:
			// skip adoption and GetAccount, and drop from known so Prune removes it.
			a.tracker.ClearPendingRegistrationIfFingerprint(t.authID, fp)
			delete(known, t.authID)
			continue
		}
		prefix := juice.SanitizeKeyPrefix(apiKey)
		var (
			curCfg       juice.Config
			curHostProxy string
			fence        juice.WriteFence
			adopted      bool
			staleReload  bool
		)
		a.mu.RLock()
		if a.stopping || !a.hasValidConfig || !a.cfg.Enabled || a.awaitingHostSummary ||
			a.hostSummaryGen != listHostGen || a.tracker.Epoch() != listEpoch || a.cfg.BaseURL != listCfg.BaseURL {
			staleReload = true
		} else {
			curCfg = a.cfg
			curHostProxy = a.cachedHostProxy
			var obsCfg juice.Config
			obsCfg, fence, adopted = a.tracker.AdoptKeyWithFence(t.authID, fp, preFence, a.now())
			if !adopted || !obsCfg.Enabled || (fence.Epoch != 0 && fence.Epoch != listEpoch) || curCfg.BaseURL != obsCfg.BaseURL {
				adopted = false
			}
		}
		a.mu.RUnlock()
		if staleReload {
			completedInventory = false
			break
		}
		if !adopted {
			continue
		}

		usedProxy := a.resolveProxyURL(curCfg, proxyURL, curHostProxy, true)
		client, err := juice.NewClientWithProxy(curCfg.BaseURL, usedProxy)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", t.authID, err))
			continue
		}
		ctx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
		snap, err := client.GetAccount(ctx, apiKey)
		cancel()
		// Re-verify the auth is still enabled and holds the same key before
		// committing quota/error state so a file disabled, deleted, or rotated
		// during GetAccount is skipped (and removed from known so Prune drops it).
		postStatus, postProxy := a.inspectCommittedKeyWithProxy(t.authID, fp)
		if postStatus == committedAuthDisabled || postStatus == committedAuthDisabledMismatch {
			a.tracker.ClearPendingRegistrationIfFingerprint(t.authID, fp)
			delete(known, t.authID)
			continue
		}
		if postStatus == committedAuthNotFound && !a.tracker.IsPendingRegistration(t.authID, a.now()) {
			delete(known, t.authID)
			continue
		}
		if postStatus == committedAuthKeyMismatch || postStatus == committedAuthUnreadable {
			continue
		}
		if strings.TrimSpace(t.entry.Path) != "" {
			afterRaw, readErr := a.readAuthJSON(t.entry)
			if readErr != nil {
				if os.IsNotExist(readErr) {
					delete(known, t.authID)
				}
				continue
			}
			afterParsed, isJuiceAfter, keyErr := juice.ParseStoredAuth(afterRaw)
			if keyErr != nil || !isJuiceAfter || juice.KeyFingerprint(afterParsed.APIKey) != fp {
				continue
			}
			if afterParsed.Disabled {
				a.tracker.ClearPendingRegistrationIfFingerprint(t.authID, fp)
				delete(known, t.authID)
				continue
			}
			postProxy = afterParsed.ProxyURL
		}
		a.mu.RLock()
		if a.stopping || !a.hasValidConfig || !a.cfg.Enabled || a.awaitingHostSummary ||
			a.hostSummaryGen != listHostGen || a.tracker.Epoch() != listEpoch || a.cfg.BaseURL != listCfg.BaseURL {
			a.mu.RUnlock()
			completedInventory = false
			break
		}
		if a.resolveProxyURL(a.cfg, postProxy, a.cachedHostProxy, true) != usedProxy {
			a.mu.RUnlock()
			continue
		}
		if err != nil {
			var apiErr *juice.APIError
			if errors.As(err, &apiErr) {
				a.tracker.RecordAPIError(t.authID, fp, apiErr, fence, a.now())
			}
			a.mu.RUnlock()
			errs = append(errs, fmt.Sprintf("%s: %s", t.authID, juice.SanitizeMessage(err.Error())))
			continue
		}
		if _, accepted := a.tracker.RecordAccount(t.authID, t.entry.Label, prefix, fp, snap, fence, a.now()); accepted {
			refreshed++
		}
		a.mu.RUnlock()
	}
	if completedInventory && !savesActive && baseCtx.Err() == nil {
		a.mu.RLock()
		if !a.stopping && a.hasValidConfig && a.cfg.Enabled && !a.awaitingHostSummary &&
			a.hostSummaryGen == listHostGen && a.tracker.Epoch() == listEpoch && a.cfg.BaseURL == listCfg.BaseURL {
			a.tracker.Prune(known, invVersion, listSeq, listStartedAt)
		}
		a.mu.RUnlock()
	}
	return refreshed, errs
}

func (a *application) verifyPendingDiskFile(authID, fp string) (string, bool) {
	diskPath := a.resolveAuthFilePath(authID, nil)
	if diskPath == "" {
		return "", false
	}
	_, cachedDir := a.getCachedHostInfo()
	if normDir := normalizeDirPath(cachedDir); normDir != "" && !isPathWithinDir(diskPath, normDir) {
		return "", false
	}
	rawDisk, err := readRegularFileLimited(diskPath, 1<<20)
	if err != nil {
		return "", false
	}
	parsed, isJuice, err := juice.ParseStoredAuth(rawDisk)
	if err != nil || !isJuice || parsed.Disabled || juice.KeyFingerprint(parsed.APIKey) != fp {
		return "", false
	}
	return strings.TrimSpace(parsed.ProxyURL), true
}

var errStopWalk = errors.New("stop walk")

// walkAuthJSONFiles recursively walks rootDir for .json files (matching CPA's
// filestore traversal, including dot-prefixed auth files/directories; temp files
// like .juice-tmp-* are excluded by the .json suffix filter).
func walkAuthJSONFiles(rootDir string, fn func(fullPath, relName string) error) error {
	if rootDir == "" {
		return nil
	}
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".json") {
			return nil
		}
		rel, relErr := filepath.Rel(rootDir, path)
		if relErr != nil {
			rel = name
		}
		return fn(path, filepath.ToSlash(rel))
	})
	if errors.Is(err, errStopWalk) {
		return nil
	}
	return err
}

func (a *application) findExistingProxyForKey(fp string) (string, error) {
	if fp == "" {
		return "", nil
	}
	_, cachedDir := a.getCachedHostInfo()
	normDir := normalizeDirPath(cachedDir)
	if a.host != nil {
		var listResp struct {
			Files []pluginapi.HostAuthFileEntry `json:"files"`
		}
		if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); err != nil {
			return "", fmt.Errorf("unable to inspect existing auth files for proxy lookup: %w", err)
		}
		for _, f := range listResp.Files {
			if !strings.EqualFold(f.Provider, juice.ProviderID) && !strings.EqualFold(f.Type, juice.ProviderID) {
				continue
			}
			if p := strings.TrimSpace(f.Path); p != "" && normDir != "" && !isPathWithinDir(p, normDir) {
				continue
			}
			rawJSON, err := a.readAuthJSON(f)
			if err != nil {
				if os.IsNotExist(err) || strings.Contains(err.Error(), "exceeds") {
					continue
				}
				return "", fmt.Errorf("unable to read existing Juice auth file for proxy lookup: %w", err)
			}
			parsed, isJuiceFile, pErr := juice.ParseStoredAuth(rawJSON)
			if isJuiceFile && pErr != nil {
				if parsed.APIKey != "" {
					if juice.KeyFingerprint(parsed.APIKey) == fp {
						return "", fmt.Errorf("existing Juice auth file for this key has invalid proxy configuration: %w", pErr)
					}
					continue
				}
				return "", fmt.Errorf("existing Juice auth file is invalid: %w", pErr)
			}
			if isJuiceFile && juice.KeyFingerprint(parsed.APIKey) == fp {
				if p := strings.TrimSpace(parsed.ProxyURL); p != "" {
					return p, nil
				}
			}
		}
	}
	// Also check unregistered auth files recursively on disk in cachedAuthDir so
	// immediate duplicate retries or nested files before CPA watcher ingestion still
	// use the saved proxy (or reject if the saved proxy is invalid).
	if normDir != "" {
		var foundProxy string
		var lookupErr error
		walkErr := walkAuthJSONFiles(normDir, func(fullPath, _ string) error {
			rawJSON, err := readRegularFileLimited(fullPath, 1<<20)
			if err != nil {
				if os.IsNotExist(err) || strings.Contains(err.Error(), "exceeds") {
					return nil
				}
				lookupErr = fmt.Errorf("unable to read existing auth file on disk for proxy lookup: %w", err)
				return errStopWalk
			}
			parsed, isJuiceFile, pErr := juice.ParseStoredAuth(rawJSON)
			if isJuiceFile && pErr != nil {
				if parsed.APIKey != "" {
					if juice.KeyFingerprint(parsed.APIKey) == fp {
						lookupErr = fmt.Errorf("existing Juice auth file for this key has invalid proxy configuration: %w", pErr)
						return errStopWalk
					}
					return nil
				}
				lookupErr = fmt.Errorf("existing Juice auth file on disk is invalid: %w", pErr)
				return errStopWalk
			}
			if isJuiceFile && juice.KeyFingerprint(parsed.APIKey) == fp {
				if p := strings.TrimSpace(parsed.ProxyURL); p != "" {
					foundProxy = p
					return errStopWalk
				}
			}
			return nil
		})
		if lookupErr != nil {
			return "", lookupErr
		}
		if walkErr != nil {
			return "", fmt.Errorf("unable to scan auth directory for proxy lookup: %w", walkErr)
		}
		if foundProxy != "" {
			return foundProxy, nil
		}
	}
	return "", nil
}

func (a *application) refreshAccountAsync(cfg juice.Config, origFence juice.WriteFence, authID, apiKey, effectiveProxy, prefix, fp string) {
	if authID == "" || apiKey == "" {
		return
	}
	if origFence.Epoch != 0 && origFence.Epoch != a.tracker.Epoch() {
		return
	}
	workerCtx, ok := a.beginWork()
	if !ok {
		return
	}
	fence := juice.WriteFence{
		Epoch:       origFence.Epoch,
		CredVersion: origFence.CredVersion,
		PruneSeq:    origFence.PruneSeq,
		StartedAt:   a.now(),
	}
	go func() {
		defer a.endWork()
		defer func() {
			_ = recover()
		}()
		liveAuthProxy := ""
		if a.host != nil {
			st, committedProxy := a.inspectCommittedKeyWithProxy(authID, fp)
			if st != committedAuthActive {
				return
			}
			liveAuthProxy = committedProxy
		}
		curCfg, curEpoch, curHostProxy, awaiting, _, operational := a.operationalHostSnapshot()
		if !operational || awaiting || (origFence.Epoch != 0 && origFence.Epoch != curEpoch) {
			return
		}
		freshProxy := a.resolveProxyURL(curCfg, liveAuthProxy, curHostProxy, true)
		client, err := juice.NewClientWithProxy(curCfg.BaseURL, freshProxy)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(workerCtx, 15*time.Second)
		defer cancel()
		snap, err := client.GetAccount(ctx, apiKey)
		if a.host != nil {
			postStatus, postProxy := a.inspectCommittedKeyWithProxy(authID, fp)
			if postStatus != committedAuthActive {
				return
			}
			postCfg, postEpoch, postHostProxy, postAwaiting, _, postOp := a.operationalHostSnapshot()
			if !postOp || postAwaiting || (origFence.Epoch != 0 && origFence.Epoch != postEpoch) ||
				a.resolveProxyURL(postCfg, postProxy, postHostProxy, true) != freshProxy {
				return
			}
		}
		if err != nil {
			var apiErr *juice.APIError
			if errors.As(err, &apiErr) {
				a.tracker.RecordAPIError(authID, fp, apiErr, fence, a.now())
			}
			return
		}
		_, _ = a.tracker.RecordAccount(authID, "", prefix, fp, snap, fence, a.now())
	}()
}

type committedAuthStatus int

const (
	committedAuthNotFound committedAuthStatus = iota
	committedAuthActive
	committedAuthDisabled
	committedAuthDisabledMismatch
	committedAuthKeyMismatch
	committedAuthUnreadable
)

// inspectCommittedKey checks CPA's committed auth store for authID and compares
// its key fingerprint and disabled state.
func (a *application) inspectCommittedKey(authID, fingerprint string) committedAuthStatus {
	st, _ := a.inspectCommittedKeyWithProxy(authID, fingerprint)
	return st
}

// inspectCommittedKeyWithProxy checks CPA's committed auth store for authID and
// returns both its status and the current on-disk per-auth proxy_url.
func (a *application) inspectCommittedKeyWithProxy(authID, fingerprint string) (committedAuthStatus, string) {
	if authID == "" || fingerprint == "" || a.host == nil {
		return committedAuthNotFound, ""
	}
	var listResp struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); err != nil {
		return committedAuthUnreadable, ""
	}
	_, cachedAuthDir := a.getCachedHostInfo()
	normAuthDir := normalizeDirPath(cachedAuthDir)
	for _, f := range listResp.Files {
		if !strings.EqualFold(f.Provider, juice.ProviderID) && !strings.EqualFold(f.Type, juice.ProviderID) {
			continue
		}
		id := f.ID
		if id == "" {
			id = f.Name
		}
		if id != authID {
			continue
		}
		if p := strings.TrimSpace(f.Path); p != "" && normAuthDir != "" && !isPathWithinDir(p, normAuthDir) {
			// Listed credential belongs to a retired auth-dir after reload.
			return committedAuthNotFound, ""
		}
		rawJSON, err := a.readAuthJSON(f)
		if err != nil {
			if os.IsNotExist(err) {
				return committedAuthNotFound, ""
			}
			return committedAuthUnreadable, ""
		}
		parsed, isJuice, err := juice.ParseStoredAuth(rawJSON)
		if err != nil || !isJuice {
			if f.Disabled {
				return committedAuthDisabledMismatch, ""
			}
			return committedAuthKeyMismatch, ""
		}
		disabled := f.Disabled || parsed.Disabled
		if juice.KeyFingerprint(parsed.APIKey) != fingerprint {
			if disabled {
				return committedAuthDisabledMismatch, ""
			}
			return committedAuthKeyMismatch, ""
		}
		if disabled {
			return committedAuthDisabled, parsed.ProxyURL
		}
		return committedAuthActive, parsed.ProxyURL
	}
	return committedAuthNotFound, ""
}

// verifyCommittedKey checks CPA's committed auth store to distinguish a real
// committed key rotation (e.g. via CPA management upload) from a delayed caller
// holding a stale pre-rotation key.
func (a *application) verifyCommittedKey(authID, fingerprint string) bool {
	return a.inspectCommittedKey(authID, fingerprint) == committedAuthActive
}

func (a *application) emitStreamBounded(ctx context.Context, streamID string, payload []byte) error {
	done := make(chan error, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- errors.New("stream emit panic")
			}
		}()
		done <- a.host(pluginabi.MethodHostStreamEmit, map[string]any{
			"stream_id": streamID,
			"payload":   payload,
		}, nil)
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		// Close the host stream to unblock CPA's streamBridge.emit, then wait
		// briefly so plugin unload cannot hang if CPA already closed callbacks.
		a.closeStream(streamID, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeStreamTruncated,
			Message:    "stream emit canceled",
			HTTPStatus: http.StatusGatewayTimeout,
		})
		grace := time.NewTimer(250 * time.Millisecond)
		defer grace.Stop()
		select {
		case <-done:
		case <-grace.C:
		}
		return ctx.Err()
	case <-timer.C:
		a.closeStream(streamID, &pluginabi.Error{
			Code:       pluginabi.ErrorCodeStreamTruncated,
			Message:    "stream emit timed out",
			HTTPStatus: http.StatusGatewayTimeout,
		})
		grace := time.NewTimer(250 * time.Millisecond)
		defer grace.Stop()
		select {
		case <-done:
		case <-grace.C:
		}
		return context.DeadlineExceeded
	}
}

func (a *application) closeStream(streamID string, detail *pluginabi.Error) {
	req := map[string]any{
		"stream_id": streamID,
	}
	if detail != nil {
		req["error"] = detail.Message
		req["error_detail"] = detail
	}
	_ = a.host(pluginabi.MethodHostStreamClose, req, nil)
}

func buildQuotaResponse(st juice.AccountState) pluginapi.QuotaFetchResponse {
	tier := "Pay-as-you-go"
	if st.BillingExempt {
		tier = "Billing Exempt"
	} else if !st.Enabled {
		tier = "Disabled"
	} else if st.State == juice.StateExhausted {
		tier = "Exhausted"
	}

	// Report actual unheld balance fraction without a synthetic wallet-size denominator.
	creditFraction := 0.0
	if st.BillingExempt {
		creditFraction = 1.0
	} else if st.BalanceUSD > 0 {
		creditFraction = st.AvailableUSD / st.BalanceUSD
		if creditFraction < 0 {
			creditFraction = 0
		} else if creditFraction > 1.0 {
			creditFraction = 1.0
		}
	}

	concurrencyFraction := 1.0
	concurrencyDesc := fmt.Sprintf("%d active jobs", st.ActiveJobs)
	if st.MaxActiveJobs > 0 {
		remaining := st.MaxActiveJobs - st.ActiveJobs
		if remaining < 0 {
			remaining = 0
		}
		concurrencyFraction = float64(remaining) / float64(st.MaxActiveJobs)
		concurrencyDesc = fmt.Sprintf("%d / %d active jobs", st.ActiveJobs, st.MaxActiveJobs)
	}

	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     "Juice Platform",
			TierName: tier,
			TierID:   string(st.State),
		},
		Summary: []pluginapi.QuotaMetric{
			{Key: "available_usd", Label: "Available", Value: st.AvailableUSD, Format: "currency", Currency: "USD"},
			{Key: "balance_usd", Label: "Balance", Value: st.BalanceUSD, Format: "currency", Currency: "USD"},
			{Key: "designs_left", Label: "Designs Left", Value: float64(st.DesignsLeft), Unit: "designs", Format: "number"},
			{Key: "active_jobs", Label: "Active Jobs", Value: float64(st.ActiveJobs), Unit: "jobs", Format: "number"},
		},
		Groups: []pluginapi.QuotaGroup{
			{
				DisplayName: "Credits",
				Buckets: []pluginapi.QuotaBucket{
					{
						Window:            "Balance",
						RemainingFraction: creditFraction,
						Description:       fmt.Sprintf("$%.2f available ($%.2f balance, $%.2f held) — %d designs left", st.AvailableUSD, st.BalanceUSD, st.HeldUSD, st.DesignsLeft),
					},
				},
			},
			{
				DisplayName: "Concurrency",
				Buckets: []pluginapi.QuotaBucket{
					{
						Window:            "Active Jobs",
						RemainingFraction: concurrencyFraction,
						Description:       concurrencyDesc,
					},
				},
			},
		},
	}
}

func staticJuiceModels() []pluginapi.ModelInfo {
	return []pluginapi.ModelInfo{
		{
			ID:          juice.DefaultModelID,
			Object:      "model",
			OwnedBy:     "tryjuice",
			Type:        juice.ProviderID,
			DisplayName: "Juice 1",
			Name:        juice.DefaultModelID,
			Description: "TryJuice taste model for full-page HTML design generation.",
		},
		{
			ID:          juice.LatestModelAlias,
			Object:      "model",
			OwnedBy:     "tryjuice",
			Type:        juice.ProviderID,
			DisplayName: "Juice Latest",
			Name:        juice.LatestModelAlias,
			Description: "Alias for the latest TryJuice design model.",
		},
	}
}

func modelsFromAPI(entries []juice.ModelEntry) []pluginapi.ModelInfo {
	seen := make(map[string]struct{})
	out := make([]pluginapi.ModelInfo, 0, len(entries)*2)
	add := func(id, display string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, pluginapi.ModelInfo{
			ID:          id,
			Object:      "model",
			OwnedBy:     "tryjuice",
			Type:        juice.ProviderID,
			DisplayName: display,
			Name:        id,
		})
	}
	for _, m := range entries {
		name := m.Name
		if name == "" {
			name = m.ID
		}
		add(m.ID, name)
		for _, alias := range m.Aliases {
			add(alias, alias)
		}
	}
	if len(out) == 0 {
		return staticJuiceModels()
	}
	return out
}

func pluginRegistration() any {
	fields := []pluginapi.ConfigField{
		{Name: "enabled", Type: pluginapi.ConfigFieldTypeBoolean, Default: true, Description: "Enable or disable the Juice plugin."},
		{Name: "base_url", Type: pluginapi.ConfigFieldTypeString, Default: juice.DefaultBaseURL, Description: "TryJuice API base URL (default https://api.tryjuice.ai)."},
		{Name: "proxy_url", Type: pluginapi.ConfigFieldTypeString, Default: "", Description: "Optional plugin-level outbound proxy URL (overridden by per-auth or host proxy_url)."},
		{Name: "routing_strategy", Type: pluginapi.ConfigFieldTypeEnum, Default: juice.DefaultRoutingStrategy, EnumValues: []string{"drain_lowest", "highest_balance", "round_robin"}, Description: "Account selection policy across pooled Juice keys."},
		{Name: "poll_interval_seconds", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultPollIntervalSeconds, Description: "Polling interval in seconds while waiting for a generation (1-30)."},
		{Name: "wait_timeout_ms", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultWaitTimeoutMs, Description: "Reserved for future create-wait tuning (1000-60000)."},
		{Name: "max_wait_seconds", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultMaxWaitSeconds, Description: "Maximum total wait time per generation in seconds (30-3600)."},
		{Name: "quota_cache_seconds", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultQuotaCacheSeconds, Description: "Background reconciliation and quota cache interval in seconds (5-3600)."},
		{Name: "exhausted_cooldown_seconds", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultExhaustedCooldownSeconds, Description: "Cooldown in seconds when an account has 0 designs left (30-86400)."},
		{Name: "held_cooldown_seconds", Type: pluginapi.ConfigFieldTypeInteger, Default: juice.DefaultHeldCooldownSeconds, Description: "Cooldown in seconds when credits are temporarily held by in-flight jobs (5-600)."},
	}
	return struct {
		SchemaVersion uint32             `json:"schema_version"`
		Metadata      pluginapi.Metadata `json:"metadata"`
		Capabilities  map[string]any     `json:"capabilities"`
	}{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:             pluginName,
			Version:          pluginVersion,
			Author:           "NotRllyRn",
			GitHubRepository: pluginRepo,
			ConfigFields:     fields,
		},
		Capabilities: map[string]any{
			"auth_provider":               true,
			"model_registrar":             true,
			"model_provider":              true,
			"scheduler":                   true,
			"scheduler_across_priorities": true,
			"executor":                    true,
			"executor_model_scope":        pluginapi.ExecutorModelScopeOAuth,
			"executor_input_formats":      []string{string(translator.FormatOpenAI)},
			"executor_output_formats":     []string{string(translator.FormatOpenAI)},
			"quota_provider":              true,
			"management_api":              true,
		},
	}
}

func okEnvelope(v any) []byte {
	res, err := json.Marshal(v)
	if err != nil {
		return errorEnvelope(&pluginabi.Error{Code: "marshal_error", Message: err.Error(), HTTPStatus: 500})
	}
	b, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: res})
	return b
}

func errorEnvelope(e *pluginabi.Error) []byte {
	if e == nil {
		e = &pluginabi.Error{Code: "internal_error", Message: "unknown error", HTTPStatus: 500}
	}
	b, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: e})
	return b
}

func mgmtResponse(status int, contentType string, body []byte) []byte {
	csp := "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	if strings.HasPrefix(contentType, "text/html") {
		csp = dashboardCSP
	}
	return okEnvelope(pluginapi.ManagementResponse{
		StatusCode: status,
		Headers: http.Header{
			"Content-Type":            {contentType},
			"Cache-Control":           {"no-store"},
			"X-Content-Type-Options":  {"nosniff"},
			"Content-Security-Policy": {csp},
			"Referrer-Policy":         {"no-referrer"},
		},
		Body: body,
	})
}

func mgmtJSON(status int, v any) []byte {
	b, _ := json.Marshal(v)
	return mgmtResponse(status, "application/json", b)
}
