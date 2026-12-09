package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	loginSessionTTL     = 30 * time.Minute
	maxLoginSessions    = 64
	maxCallbackBytes    = 16 << 10
	staleCallbackAge    = 5 * time.Minute
	loginConnectRelPath = "/v0/resource/plugins/cpa-juice/status"
)

var loginStatePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type loginSession struct {
	state      string
	authDir    string
	authDirs   []string
	createdAt  time.Time
	expiresAt  time.Time
	processing bool
	done       bool
	result     pluginapi.AuthLoginPollResponse
}

func (a *application) oauthCallbackFilePath(authDir, state string) string {
	return filepath.Join(authDir, fmt.Sprintf(".oauth-%s-%s.oauth", juice.ProviderID, state))
}

func (a *application) removeSessionCallbackFiles(sess *loginSession) {
	if sess == nil {
		return
	}
	seen := make(map[string]struct{}, len(sess.authDirs)+1)
	if sess.authDir != "" {
		seen[sess.authDir] = struct{}{}
		_ = os.Remove(a.oauthCallbackFilePath(sess.authDir, sess.state))
	}
	for _, dir := range sess.authDirs {
		if dir == "" {
			continue
		}
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		_ = os.Remove(a.oauthCallbackFilePath(dir, sess.state))
	}
}

func (a *application) purgeExpiredLoginSessionsLocked(now time.Time) {
	for state, sess := range a.loginSessions {
		if now.After(sess.expiresAt) {
			a.removeSessionCallbackFiles(sess)
			delete(a.loginSessions, state)
		}
	}
	for name, exp := range a.reservedLoginFiles {
		if now.After(exp) {
			delete(a.reservedLoginFiles, name)
		}
	}
	for fp, exp := range a.reservedLoginFPs {
		if now.After(exp) {
			delete(a.reservedLoginFPs, fp)
		}
	}
}

func (a *application) trackRecentAuthDir(dir string) {
	norm := normalizeDirPath(dir)
	if norm == "" {
		return
	}
	now := a.now()
	a.loginMu.Lock()
	if a.recentAuthDirs == nil {
		a.recentAuthDirs = make(map[string]time.Time)
	}
	a.recentAuthDirs[norm] = now.Add(loginSessionTTL)
	a.loginMu.Unlock()
}

func (a *application) purgeExpiredLoginSessions() {
	now := a.now()
	a.loginMu.Lock()
	a.purgeExpiredLoginSessionsLocked(now)
	activeStates := make(map[string]struct{}, len(a.loginSessions))
	for st, sess := range a.loginSessions {
		if sess != nil && !sess.done {
			activeStates[st] = struct{}{}
		}
	}
	sweepDirs := make(map[string]struct{}, len(a.recentAuthDirs)+1)
	for dir, exp := range a.recentAuthDirs {
		sweepDirs[dir] = struct{}{}
		if now.After(exp) {
			delete(a.recentAuthDirs, dir)
		}
	}
	a.loginMu.Unlock()

	_, cachedDir := a.getCachedHostInfo()
	if normDir := normalizeDirPath(cachedDir); normDir != "" {
		sweepDirs[normDir] = struct{}{}
	}
	prefix := fmt.Sprintf(".oauth-%s-", juice.ProviderID)
	for dir := range sweepDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".oauth") {
				continue
			}
			st := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".oauth")
			if _, active := activeStates[st]; active {
				continue
			}
			if info, statErr := e.Info(); statErr == nil && now.Sub(info.ModTime()) >= staleCallbackAge {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
}

func (a *application) clearLoginSessions() {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	for state, sess := range a.loginSessions {
		a.removeSessionCallbackFiles(sess)
		delete(a.loginSessions, state)
	}
	clear(a.reservedLoginFiles)
	clear(a.reservedLoginFPs)
}

func (a *application) isLoginReserved(fileName, fp string) (bool, bool) {
	now := a.now()
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	a.purgeExpiredLoginSessionsLocked(now)
	_, fileRes := a.reservedLoginFiles[strings.ToLower(fileName)]
	_, fpRes := a.reservedLoginFPs[fp]
	return fileRes, fpRes
}

func (a *application) reserveLoginCommit(fileName, fp string, until time.Time) {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	if a.reservedLoginFiles == nil {
		a.reservedLoginFiles = make(map[string]time.Time)
	}
	if a.reservedLoginFPs == nil {
		a.reservedLoginFPs = make(map[string]time.Time)
	}
	a.reservedLoginFiles[strings.ToLower(fileName)] = until
	a.reservedLoginFPs[fp] = until
}

func buildLoginConnectURL(baseURL, state string) string {
	pathWithFrag := loginConnectRelPath + "#login=" + state
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return pathWithFrag
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return pathWithFrag
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return pathWithFrag
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return pathWithFrag
	}
	return u.Scheme + "://" + u.Host + pathWithFrag
}

func (a *application) handleAuthLoginStart(raw []byte) []byte {
	if _, reason, operational := a.isOperational(); !operational {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    reason,
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	var req pluginapi.AuthLoginStartRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "invalid auth.login_start request",
				HTTPStatus: http.StatusBadRequest,
			})
		}
	}
	if err := validateJuiceProvider(req.Provider); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	authDir := normalizeDirPath(req.Host.AuthDir)
	if authDir == "" {
		_, cachedDir := a.getCachedHostInfo()
		authDir = normalizeDirPath(cachedDir)
	}
	if authDir == "" {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "CPA auth directory is not yet known; retry after startup",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}

	var stateBytes [32]byte
	if _, err := rand.Read(stateBytes[:]); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "failed to generate login state",
			HTTPStatus: http.StatusInternalServerError,
		})
	}
	state := hex.EncodeToString(stateBytes[:])
	now := a.now()
	expiresAt := now.Add(loginSessionTTL)

	a.loginMu.Lock()
	if a.loginSessions == nil {
		a.loginSessions = make(map[string]*loginSession)
	}
	a.purgeExpiredLoginSessionsLocked(now)
	for len(a.loginSessions) >= maxLoginSessions {
		var oldestState string
		var oldestTime time.Time
		for st, sess := range a.loginSessions {
			if oldestState == "" || sess.createdAt.Before(oldestTime) {
				oldestState = st
				oldestTime = sess.createdAt
			}
		}
		if oldestState == "" {
			break
		}
		a.removeSessionCallbackFiles(a.loginSessions[oldestState])
		delete(a.loginSessions, oldestState)
	}
	a.loginSessions[state] = &loginSession{
		state:     state,
		authDir:   authDir,
		authDirs:  []string{authDir},
		createdAt: now,
		expiresAt: expiresAt,
	}
	if a.recentAuthDirs == nil {
		a.recentAuthDirs = make(map[string]time.Time)
	}
	a.recentAuthDirs[authDir] = expiresAt
	a.loginMu.Unlock()

	return okEnvelope(pluginapi.AuthLoginStartResponse{
		Provider:  juice.ProviderID,
		URL:       buildLoginConnectURL(req.BaseURL, state),
		State:     state,
		ExpiresAt: expiresAt,
	})
}

func (a *application) handleAuthLoginPoll(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "cpa-juice plugin is shutting down",
		})
	}
	defer a.endWork()

	var req pluginapi.AuthLoginPollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "invalid auth.login_poll request",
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
	state := strings.TrimSpace(req.State)
	if !loginStatePattern.MatchString(state) {
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "invalid login state; click Start over to try again",
		})
	}

	now := a.now()
	a.loginMu.Lock()
	a.purgeExpiredLoginSessionsLocked(now)
	sess, exists := a.loginSessions[state]
	if !exists || now.After(sess.expiresAt) {
		if exists {
			a.removeSessionCallbackFiles(sess)
			delete(a.loginSessions, state)
		}
		a.loginMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "login session expired; click Start over to try again",
		})
	}
	if sess.done {
		res := sess.result
		a.loginMu.Unlock()
		return okEnvelope(res)
	}
	if sess.processing {
		a.loginMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "verifying Juice API key...",
		})
	}
	authDir := sess.authDir
	if reqDir := normalizeDirPath(req.Host.AuthDir); reqDir != "" && reqDir != authDir {
		authDir = reqDir
		sess.authDir = reqDir
		sess.authDirs = append(sess.authDirs, reqDir)
	}
	// Look for callback file in current authDir first, then any prior authDir
	// recorded for this session so an auth-dir reload never orphans plaintext keys.
	callbackPath := ""
	for _, dir := range append([]string{authDir}, sess.authDirs...) {
		if dir == "" {
			continue
		}
		p := a.oauthCallbackFilePath(dir, state)
		if _, statErr := os.Lstat(p); statErr == nil {
			callbackPath = p
			break
		}
	}
	if callbackPath == "" {
		a.loginMu.Unlock()
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "open the login page and submit your Juice API key",
		})
	}
	sess.processing = true
	a.loginMu.Unlock()

	finish := func(resp pluginapi.AuthLoginPollResponse) []byte {
		a.loginMu.Lock()
		if cur, ok := a.loginSessions[state]; ok {
			cur.processing = false
			cur.done = true
			cur.result = resp
		}
		a.loginMu.Unlock()
		return okEnvelope(resp)
	}

	rawCB, readErr := readRegularFileLimited(callbackPath, maxCallbackBytes)
	_ = os.Remove(callbackPath)
	if readErr != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "failed to read submitted login callback; click Start over to try again",
		})
	}

	var cb struct {
		Code  string `json:"code"`
		State string `json:"state"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rawCB, &cb); err != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "invalid login callback payload",
		})
	}
	if cb.State != "" && cb.State != state {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "login callback state mismatch",
		})
	}
	if errMsg := strings.TrimSpace(cb.Error); errMsg != "" {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: juice.SanitizeMessage(errMsg),
		})
	}

	apiKeyRaw, labelRaw := parseLoginCallbackCode(cb.Code)
	apiKey, err := juice.ValidateAPIKey(apiKeyRaw)
	if err != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: err.Error(),
		})
	}
	label := strings.TrimSpace(labelRaw)
	if len(label) > 256 {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "label must be 256 bytes or fewer",
		})
	}
	fp := juice.KeyFingerprint(apiKey)

	// Serialize duplicate check, verification, filename allocation, and
	// reservation against POST /v0/management/cpa-juice/accounts so concurrent
	// adds cannot bypass a newly saved per-account proxy or race filenames.
	a.addMu.Lock()
	defer a.addMu.Unlock()

	if dupMsg, scanErr := a.findLoginDuplicateByFingerprint(authDir, fp); scanErr != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: scanErr.Error(),
		})
	} else if dupMsg != "" {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: dupMsg,
		})
	}

	snapCfg := a.operationalHostSnapshotFull()
	if !snapCfg.operational {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: snapCfg.reason,
		})
	}
	verifyProxy := a.resolveProxyURL(snapCfg.cfg, "", req.Host.ProxyURL, true)
	client, err := juice.NewClientWithProxy(snapCfg.cfg.BaseURL, verifyProxy)
	if err != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: juice.SanitizeMessage(err.Error()),
		})
	}
	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()
	accSnap, err := client.GetAccount(ctx, apiKey)
	if err != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "failed to verify Juice API key: " + juice.SanitizeMessage(err.Error()),
		})
	}

	if label == "" {
		label = strings.TrimSpace(accSnap.Auth.Name)
	}
	prefix := juice.SanitizeKeyPrefix(apiKey)
	baseFileName := juice.AuthFileName(accSnap.Auth.ID, apiKey)

	if _, fpReserved := a.isLoginReserved("", fp); fpReserved {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "This Juice API key is already being saved by another login; retry shortly",
		})
	}
	fileName, dupMsg, scanErr := a.selectUniqueLoginFileName(authDir, baseFileName, fp)
	if scanErr != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: scanErr.Error(),
		})
	}
	if dupMsg != "" {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: dupMsg,
		})
	}

	stored := juice.StoredAuth{
		Type:   juice.ProviderID,
		APIKey: apiKey,
		Label:  label,
	}
	storageJSON, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "failed to encode Juice auth file",
		})
	}

	// Revalidate configuration, proxy, and auth directory under a.mu.RLock
	// immediately before reserving filename/fingerprint and adopting into tracker.
	a.mu.RLock()
	normPostDir := normalizeDirPath(a.cachedAuthDir)
	postProxy := a.effectivePostProxy(a.cfg, "", req.Host.ProxyURL, a.cachedHostProxy, snapCfg.hostGen, a.hostSummaryGen)
	if a.stopping || !a.hasValidConfig || !a.cfg.Enabled ||
		a.tracker.Epoch() != snapCfg.epoch ||
		a.cfg.BaseURL != snapCfg.cfg.BaseURL ||
		(a.awaitingHostSummary && !snapCfg.awaiting) ||
		(normPostDir != "" && normPostDir != authDir) ||
		postProxy != verifyProxy {
		a.mu.RUnlock()
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "plugin or proxy configuration changed while verifying account; click Start over to retry",
		})
	}
	postNow := a.now()
	reserveUntil := sess.expiresAt
	if reserveUntil.Before(postNow.Add(loginSessionTTL)) {
		reserveUntil = postNow.Add(loginSessionTTL)
	}
	a.reserveLoginCommit(fileName, fp, reserveUntil)
	st := juice.BuildAccountState(fileName, label, prefix, &accSnap, snapCfg.cfg, postNow)
	preFence, _ := a.tracker.BeginRefreshObservation(fileName, 0, postNow)
	if _, authFence, adopted := a.tracker.AdoptVerifiedKey(fileName, fp, preFence, postNow); adopted {
		authFence.Epoch = snapCfg.epoch
		_, _ = a.tracker.RecordAccount(fileName, label, prefix, fp, accSnap, authFence, postNow)
		a.tracker.MarkPendingRegistration(fileName, postNow.Add(15*time.Second))
	}
	a.mu.RUnlock()

	if label == "" {
		label = strings.TrimSuffix(fileName, ".json")
	}
	return finish(pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: fmt.Sprintf("Connected %s ($%.2f available, %d designs left)", label, st.AvailableUSD, st.DesignsLeft),
		Auth: pluginapi.AuthData{
			Provider:    juice.ProviderID,
			FileName:    fileName,
			Label:       label,
			StorageJSON: storageJSON,
			Metadata: map[string]any{
				"key_prefix":    prefix,
				"account_id":    accSnap.Auth.ID,
				"balance_usd":   st.BalanceUSD,
				"available_usd": st.AvailableUSD,
				"designs_left":  st.DesignsLeft,
				"active_jobs":   st.ActiveJobs,
				"enabled":       st.Enabled,
			},
			Attributes: map[string]string{
				"key_prefix":      prefix,
				"api_key":         fp,
				"auth_kind":       "oauth",
				"raw_json_sha256": canonicalJSONHash(storageJSON),
			},
		},
	})
}

func parseLoginCallbackCode(code string) (apiKey, label string) {
	trimmed := strings.TrimSpace(code)
	if strings.HasPrefix(trimmed, "{") {
		var payload struct {
			APIKey string `json:"api_key"`
			Label  string `json:"label"`
		}
		if err := json.Unmarshal([]byte(trimmed), &payload); err == nil {
			return strings.TrimSpace(payload.APIKey), strings.TrimSpace(payload.Label)
		}
	}
	return trimmed, ""
}

func (a *application) findLoginDuplicateByFingerprint(authDir, fp string) (string, error) {
	_, dupMsg, err := a.scanAuthInventoryForLogin(authDir, fp)
	if err != nil || dupMsg != "" {
		return dupMsg, err
	}
	if _, fpReserved := a.isLoginReserved("", fp); fpReserved {
		return "This Juice API key is already being saved by another login; retry shortly", nil
	}
	return "", nil
}

func (a *application) selectUniqueLoginFileName(authDir, baseFileName, fp string) (string, string, error) {
	occupied, dupMsg, err := a.scanAuthInventoryForLogin(authDir, fp)
	if err != nil || dupMsg != "" {
		return "", dupMsg, err
	}
	isTaken := func(name string) bool {
		if _, ok := occupied[strings.ToLower(name)]; ok {
			return true
		}
		fileRes, _ := a.isLoginReserved(name, "")
		return fileRes
	}
	if !isTaken(baseFileName) {
		return baseFileName, "", nil
	}
	stem := strings.TrimSuffix(baseFileName, ".json")
	cand := fmt.Sprintf("%s-%s.json", stem, fp[:6])
	if !isTaken(cand) {
		return cand, "", nil
	}
	for i := 2; i <= 100; i++ {
		cand = fmt.Sprintf("%s-%s-%d.json", stem, fp[:6], i)
		if !isTaken(cand) {
			return cand, "", nil
		}
	}
	return "", "", fmt.Errorf("unable to allocate unique auth filename for %s", baseFileName)
}

func (a *application) scanAuthInventoryForLogin(authDir, fp string) (occupied map[string]struct{}, dupMsg string, err error) {
	normDir := normalizeDirPath(authDir)
	occupied = make(map[string]struct{})

	if a.host != nil {
		var listResp struct {
			Files []pluginapi.HostAuthFileEntry `json:"files"`
		}
		if listErr := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); listErr != nil {
			return nil, "", fmt.Errorf("unable to inspect existing auth files: %w", listErr)
		}
		for _, f := range listResp.Files {
			if p := strings.TrimSpace(f.Path); p != "" {
				if normDir != "" && !isPathWithinDir(p, normDir) {
					continue
				}
				if rel, rErr := filepath.Rel(normDir, normalizeDirPath(p)); rErr == nil {
					occupied[strings.ToLower(filepath.ToSlash(rel))] = struct{}{}
				}
				occupied[strings.ToLower(filepath.Base(p))] = struct{}{}
			}
			if f.Name != "" {
				occupied[strings.ToLower(f.Name)] = struct{}{}
			}
			if !strings.EqualFold(f.Provider, juice.ProviderID) && !strings.EqualFold(f.Type, juice.ProviderID) {
				continue
			}
			rawJSON, rErr := a.readAuthJSON(f)
			if rErr != nil {
				if os.IsNotExist(rErr) || strings.Contains(rErr.Error(), "exceeds") {
					continue
				}
				return nil, "", fmt.Errorf("unable to read existing Juice auth file for duplicate check")
			}
			parsed, matched, blockErr := storedAuthMatchesOrBlocksKey(rawJSON, fp)
			if blockErr != nil {
				return nil, "", blockErr
			}
			if matched {
				name := f.Name
				if name == "" {
					name = f.ID
				}
				if f.Disabled || parsed.Disabled {
					return occupied, fmt.Sprintf("This Juice API key is already registered in %s (disabled)", name), nil
				}
				return occupied, fmt.Sprintf("This Juice API key is already registered in %s", name), nil
			}
		}
	}

	if normDir != "" {
		var diskDup string
		var diskErr error
		walkErr := walkAuthJSONFiles(normDir, func(fullPath, relName string) error {
			occupied[strings.ToLower(relName)] = struct{}{}
			occupied[strings.ToLower(filepath.Base(fullPath))] = struct{}{}
			rawDisk, rErr := readRegularFileLimited(fullPath, maxAuthFileBytes)
			if rErr != nil {
				if os.IsNotExist(rErr) || strings.Contains(rErr.Error(), "exceeds") {
					return nil
				}
				diskErr = fmt.Errorf("unable to read existing auth file on disk for duplicate check")
				return errStopWalk
			}
			parsed, matched, blockErr := storedAuthMatchesOrBlocksKey(rawDisk, fp)
			if blockErr != nil {
				diskErr = blockErr
				return errStopWalk
			}
			if matched {
				if parsed.Disabled {
					diskDup = fmt.Sprintf("This Juice API key is already registered in %s (disabled)", relName)
				} else {
					diskDup = fmt.Sprintf("This Juice API key is already registered in %s", relName)
				}
				return errStopWalk
			}
			return nil
		})
		if diskErr != nil {
			return nil, "", diskErr
		}
		if walkErr != nil {
			return nil, "", fmt.Errorf("unable to scan auth directory for duplicate check: %w", walkErr)
		}
		if diskDup != "" {
			return occupied, diskDup, nil
		}
	}
	return occupied, "", nil
}
