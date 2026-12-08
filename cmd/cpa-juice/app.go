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
	mu                  sync.RWMutex
	addMu               sync.Mutex // serializes POST /v0/management/cpa-juice/accounts
	cfg                 juice.Config
	configErr           string
	hasValidConfig      bool
	cachedHostProxy     string
	cachedAuthDir       string
	awaitingHostSummary bool
	hostSummaryGen      uint64
	tracker             *juice.Tracker
	host                hostFunc
	now                 func() time.Time

	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	stopping         bool
	reconcilerActive bool
	reconcilerWake   chan struct{}
}

func newApplication(host hostFunc) *application {
	cfg := juice.DefaultConfig()
	ctx, cancel := context.WithCancel(context.Background())
	return &application{
		cfg:                 cfg,
		hasValidConfig:      false,
		awaitingHostSummary: true,
		tracker:             juice.NewTracker(cfg),
		host:                host,
		now:                 time.Now,
		ctx:                 ctx,
		cancel:              cancel,
		reconcilerWake:      make(chan struct{}, 1),
	}
}

func (a *application) isOperational() (juice.Config, string, bool) {
	s := a.operationalHostSnapshotFull()
	return s.cfg, s.reason, s.operational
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

	oldTTL := a.cfg.QuotaCacheTTL()
	oldEnabled := a.cfg.Enabled
	a.cfg = cfg
	a.configErr = ""
	a.hasValidConfig = true
	a.stopping = false
	a.tracker.UpdateConfig(cfg, "")

	if a.ctx == nil || a.ctx.Err() != nil {
		a.ctx, a.cancel = context.WithCancel(context.Background())
		a.reconcilerActive = false
	}
	if cfg.Enabled && !a.reconcilerActive {
		a.reconcilerActive = true
		ctx := a.ctx
		a.wg.Add(1)
		go a.runReconciler(ctx)
	} else if reconfigure && (cfg.QuotaCacheTTL() != oldTTL || cfg.Enabled != oldEnabled) {
		select {
		case a.reconcilerWake <- struct{}{}:
		default:
		}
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

func (a *application) verifyRefreshDiskUnchanged(authID string, attrs map[string]string, storageJSON []byte) (string, error) {
	authPath := a.resolveAuthFilePath(authID, attrs)
	if authPath == "" {
		return "", nil
	}
	diskRaw, err := readRegularFileLimited(authPath, maxAuthFileBytes)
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

func (a *application) readAuthJSON(f pluginapi.HostAuthFileEntry) ([]byte, error) {
	if p := strings.TrimSpace(f.Path); p != "" {
		return readRegularFileLimited(p, maxAuthFileBytes)
	}
	var getResp pluginapi.HostAuthGetResponse
	if err := a.host(pluginabi.MethodHostAuthGet, pluginapi.HostAuthGetRequest{AuthIndex: f.AuthIndex}, &getResp); err != nil {
		return nil, err
	}
	return getResp.JSON, nil
}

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

func (a *application) verifyPendingDiskFile(authID, fp string) (string, bool) {
	diskPath := a.resolveAuthFilePath(authID, nil)
	if diskPath == "" {
		return "", false
	}
	_, cachedDir := a.getCachedHostInfo()
	if normDir := normalizeDirPath(cachedDir); normDir != "" && !isPathWithinDir(diskPath, normDir) {
		return "", false
	}
	rawDisk, err := readRegularFileLimited(diskPath, maxAuthFileBytes)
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

type committedAuthStatus int

const (
	committedAuthNotFound committedAuthStatus = iota
	committedAuthActive
	committedAuthDisabled
	committedAuthDisabledMismatch
	committedAuthKeyMismatch
	committedAuthUnreadable
)

func (a *application) inspectCommittedKey(authID, fingerprint string) committedAuthStatus {
	st, _ := a.inspectCommittedKeyWithProxy(authID, fingerprint)
	return st
}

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

func (a *application) verifyCommittedKey(authID, fingerprint string) bool {
	return a.inspectCommittedKey(authID, fingerprint) == committedAuthActive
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
