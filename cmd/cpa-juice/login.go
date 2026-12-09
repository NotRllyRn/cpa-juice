package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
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
	loginSessionTTL  = 10 * time.Minute
	maxLoginSessions = 64
	maxCallbackBytes = 16 << 10
)

var loginStatePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type loginSession struct {
	state      string
	authDir    string
	createdAt  time.Time
	expiresAt  time.Time
	processing bool
	done       bool
	result     pluginapi.AuthLoginPollResponse
}

func (a *application) oauthCallbackFilePath(authDir, state string) string {
	return filepath.Join(authDir, fmt.Sprintf(".oauth-%s-%s.oauth", juice.ProviderID, state))
}

func (a *application) purgeExpiredLoginSessionsLocked(now time.Time) {
	for state, sess := range a.loginSessions {
		if now.After(sess.expiresAt) {
			if sess.authDir != "" {
				_ = os.Remove(a.oauthCallbackFilePath(sess.authDir, state))
			}
			delete(a.loginSessions, state)
		}
	}
}

func (a *application) clearLoginSessions() {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	for state, sess := range a.loginSessions {
		if sess.authDir != "" {
			_ = os.Remove(a.oauthCallbackFilePath(sess.authDir, state))
		}
		delete(a.loginSessions, state)
	}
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
		if old := a.loginSessions[oldestState]; old != nil && old.authDir != "" {
			_ = os.Remove(a.oauthCallbackFilePath(old.authDir, oldestState))
		}
		delete(a.loginSessions, oldestState)
	}
	a.loginSessions[state] = &loginSession{
		state:     state,
		authDir:   authDir,
		createdAt: now,
		expiresAt: expiresAt,
	}
	a.loginMu.Unlock()

	return okEnvelope(pluginapi.AuthLoginStartResponse{
		Provider:  juice.ProviderID,
		URL:       "/v0/resource/plugins/cpa-juice/status#login=" + state,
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
			if sess.authDir != "" {
				_ = os.Remove(a.oauthCallbackFilePath(sess.authDir, state))
			}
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
	if reqDir := normalizeDirPath(req.Host.AuthDir); reqDir != "" {
		authDir = reqDir
		sess.authDir = reqDir
	}
	callbackPath := a.oauthCallbackFilePath(authDir, state)
	if _, statErr := os.Lstat(callbackPath); os.IsNotExist(statErr) {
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

	// Read callback file and immediately unlink it before any network I/O so
	// the raw API key never lingers in a temporary callback file on disk.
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

	snapCfg := a.operationalHostSnapshotFull()
	if !snapCfg.operational {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: snapCfg.reason,
		})
	}
	// Use req.Host.ProxyURL (which already carries any explicit CPA OAuth
	// session proxy override) without mutating cachedHostProxy.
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
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	fileName := juice.AuthFileName(accSnap.Auth.ID, apiKey)

	// Serialize against POST /v0/management/cpa-juice/accounts and scan CPA +
	// disk for duplicates or filename collisions before returning Success.
	a.addMu.Lock()
	defer a.addMu.Unlock()

	if dupMsg, collided, scanErr := a.checkLoginDuplicatesAndCollision(authDir, fileName, fp); scanErr != nil {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: scanErr.Error(),
		})
	} else if dupMsg != "" {
		return finish(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: dupMsg,
		})
	} else if collided {
		// Disambiguate filename so CPA's savePluginLoginRecords never overwrites
		// a different credential occupying the default filename.
		base := strings.TrimSuffix(fileName, ".json")
		fileName = fmt.Sprintf("%s-%s.json", base, fp[:6])
	}

	// Leave StoredAuth.ProxyURL and AuthData.ProxyURL empty so CPA stamps any
	// explicit OAuth session proxy and never bakes CPA's global proxy-url into
	// individual auth files.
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

	postNow := a.now()
	st := juice.BuildAccountState(fileName, label, prefix, &accSnap, snapCfg.cfg, postNow)
	preFence, _ := a.tracker.BeginRefreshObservation(fileName, 0, postNow)
	if _, authFence, adopted := a.tracker.AdoptVerifiedKey(fileName, fp, preFence, postNow); adopted {
		authFence.Epoch = snapCfg.epoch
		_, _ = a.tracker.RecordAccount(fileName, label, prefix, fp, accSnap, authFence, postNow)
		a.tracker.MarkPendingRegistration(fileName, postNow.Add(15*time.Second))
	}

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

func (a *application) checkLoginDuplicatesAndCollision(authDir, fileName, fp string) (dupMsg string, collided bool, err error) {
	normDir := normalizeDirPath(authDir)
	targetPath := normalizeDirPath(filepath.Join(normDir, fileName))

	if a.host != nil {
		var listResp struct {
			Files []pluginapi.HostAuthFileEntry `json:"files"`
		}
		if listErr := a.host(pluginabi.MethodHostAuthList, struct{}{}, &listResp); listErr != nil {
			return "", false, fmt.Errorf("unable to inspect existing auth files: %w", listErr)
		}
		for _, f := range listResp.Files {
			if p := strings.TrimSpace(f.Path); p != "" {
				if normDir != "" && !isPathWithinDir(p, normDir) {
					continue
				}
				if normalizeDirPath(p) == targetPath {
					collided = true
				}
			} else if strings.EqualFold(f.Name, fileName) {
				collided = true
			}
			if !strings.EqualFold(f.Provider, juice.ProviderID) && !strings.EqualFold(f.Type, juice.ProviderID) {
				continue
			}
			rawJSON, rErr := a.readAuthJSON(f)
			if rErr != nil {
				if os.IsNotExist(rErr) || strings.Contains(rErr.Error(), "exceeds") {
					continue
				}
				return "", false, fmt.Errorf("unable to read existing Juice auth file for duplicate check")
			}
			parsed, matched, blockErr := storedAuthMatchesOrBlocksKey(rawJSON, fp)
			if blockErr != nil {
				return "", false, blockErr
			}
			if matched {
				name := f.Name
				if name == "" {
					name = f.ID
				}
				if f.Disabled || parsed.Disabled {
					return fmt.Sprintf("This Juice API key is already registered in %s (disabled)", name), false, nil
				}
				return fmt.Sprintf("This Juice API key is already registered in %s", name), false, nil
			}
		}
	}

	if normDir != "" {
		var diskDup string
		var diskErr error
		walkErr := walkAuthJSONFiles(normDir, func(fullPath, relName string) error {
			if normalizeDirPath(fullPath) == targetPath {
				collided = true
			}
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
			return "", false, diskErr
		}
		if walkErr != nil {
			return "", false, fmt.Errorf("unable to scan auth directory for duplicate check: %w", walkErr)
		}
		if diskDup != "" {
			return diskDup, false, nil
		}
	}
	return "", collided, nil
}
