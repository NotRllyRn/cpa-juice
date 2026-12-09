package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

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

// storedAuthMatchesOrBlocksKey parses a Juice auth JSON and classifies whether
// it matches fp, blocks fp due to an invalid/unidentifiable Juice record, or
// belongs to a different account (skip).
func storedAuthMatchesOrBlocksKey(raw []byte, fp string) (parsed juice.StoredAuth, matchedKey bool, blockErr error) {
	parsed, isJuice, pErr := juice.ParseStoredAuth(raw)
	if !isJuice {
		return juice.StoredAuth{}, false, nil
	}
	if pErr != nil {
		if parsed.APIKey != "" {
			if juice.KeyFingerprint(parsed.APIKey) == fp {
				return parsed, true, fmt.Errorf("existing Juice auth file for this key has invalid configuration: %w", pErr)
			}
			return juice.StoredAuth{}, false, nil
		}
		return juice.StoredAuth{}, false, fmt.Errorf("existing Juice auth file is invalid: %w", pErr)
	}
	return parsed, juice.KeyFingerprint(parsed.APIKey) == fp, nil
}

type replaceTargetSnapshot struct {
	existed bool
	info    os.FileInfo
	hash    [32]byte
}

func snapshotReplaceTarget(path string) (replaceTargetSnapshot, int, string) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return replaceTargetSnapshot{existed: false}, 0, ""
		}
		return replaceTargetSnapshot{}, http.StatusInternalServerError, "failed to inspect existing auth file"
	}
	if !info.Mode().IsRegular() {
		return replaceTargetSnapshot{}, http.StatusBadRequest, fmt.Sprintf("refusing to replace non-regular target %s", filepath.Base(path))
	}
	raw, rErr := readRegularFileLimited(path, maxAuthFileBytes)
	if rErr != nil {
		return replaceTargetSnapshot{}, http.StatusConflict, "existing target auth file changed while saving account; retry"
	}
	afterInfo, afterErr := os.Lstat(path)
	if afterErr != nil || !afterInfo.Mode().IsRegular() || !os.SameFile(info, afterInfo) ||
		afterInfo.Size() != info.Size() || !afterInfo.ModTime().Equal(info.ModTime()) {
		return replaceTargetSnapshot{}, http.StatusConflict, "existing target auth file changed while saving account; retry"
	}
	return replaceTargetSnapshot{
		existed: true,
		info:    afterInfo,
		hash:    sha256.Sum256(raw),
	}, 0, ""
}

func verifyReplaceTargetUnchanged(path string, snap replaceTargetSnapshot, fp string) string {
	preInfo, lErr := os.Lstat(path)
	if lErr != nil || !preInfo.Mode().IsRegular() || !os.SameFile(snap.info, preInfo) ||
		preInfo.Size() != snap.info.Size() || !preInfo.ModTime().Equal(snap.info.ModTime()) {
		return "target auth file changed while saving account; retry"
	}
	rawDisk, rErr := readRegularFileLimited(path, maxAuthFileBytes)
	if rErr != nil {
		return "target auth file changed while saving account; retry"
	}
	postInfo, postLErr := os.Lstat(path)
	if postLErr != nil || !postInfo.Mode().IsRegular() || !os.SameFile(snap.info, postInfo) ||
		postInfo.Size() != snap.info.Size() || !postInfo.ModTime().Equal(snap.info.ModTime()) ||
		sha256.Sum256(rawDisk) != snap.hash {
		return "target auth file changed while saving account; retry"
	}
	if _, matched, blockErr := storedAuthMatchesOrBlocksKey(rawDisk, fp); matched || blockErr != nil {
		return "account was uploaded concurrently; retry"
	}
	return ""
}

func (a *application) handleAddAccount(baseCtx context.Context, hostCallbackID string, body []byte) []byte {
	a.addMu.Lock()
	defer a.addMu.Unlock()

	if !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}

	initSnap := a.operationalHostSnapshotFull()
	if !initSnap.operational {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": initSnap.reason})
	}
	if initSnap.awaiting {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{
			"error": "CPA host configuration refresh in progress after reload; retry",
		})
	}
	origEpoch := initSnap.epoch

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
	if _, fpRes := a.isLoginReserved("", fp); fpRes {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "account save in progress via OAuth login; retry"})
	}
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
	cfg := midSnap.cfg
	usedVerifyProxy := a.resolveProxyURL(cfg, verifyProxyURL, midSnap.cachedProxy, true)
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
		if strings.EqualFold(f.Provider, juice.ProviderID) || strings.EqualFold(f.Type, juice.ProviderID) {
			rawJSON, err := a.readAuthJSON(f)
			if err != nil {
				if strings.Contains(err.Error(), "exceeds") {
					continue
				}
				return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "unable to read existing Juice auth file for duplicate check"})
			}
			if parsed, isJuiceFile, err := juice.ParseStoredAuth(rawJSON); err == nil && isJuiceFile && juice.KeyFingerprint(parsed.APIKey) == fp {
				authID := f.ID
				if authID == "" {
					authID = f.Name
				}
				isDisabled := f.Disabled || parsed.Disabled
				var st juice.AccountState
				curSnap := a.operationalHostSnapshotFull()
				if !isDisabled && curSnap.operational && curSnap.epoch == origEpoch && !curSnap.awaiting &&
					a.resolveProxyURL(curSnap.cfg, parsed.ProxyURL, curSnap.cachedProxy, true) == usedVerifyProxy {
					if _, fence, matched := a.tracker.BeginObservation(authID, fp, reqStartedAt); matched {
						fence.Epoch = origEpoch
						if recSt, accepted := a.tracker.RecordAccount(authID, f.Label, prefix, fp, snap, fence, a.now()); accepted {
							st = recSt
						}
					}
				}
				if !isDisabled && st.AuthID == "" {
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

	var foundDiskResp []byte
	_ = walkAuthJSONFiles(authDir, func(fullPath, relName string) error {
		rawDisk, rErr := readRegularFileLimited(fullPath, maxAuthFileBytes)
		if rErr != nil {
			return nil
		}
		if parsedDisk, isJuiceDisk, pErr := juice.ParseStoredAuth(rawDisk); pErr == nil && isJuiceDisk && juice.KeyFingerprint(parsedDisk.APIKey) == fp {
			var existingState juice.AccountState
			if !parsedDisk.Disabled {
				if curSt, ok := a.tracker.GetForKey(relName, fp, origEpoch, a.now()); ok {
					existingState = curSt
				} else {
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

	rawAuth, err := json.MarshalIndent(juice.StoredAuth{
		Type:     juice.ProviderID,
		APIKey:   apiKey,
		Label:    label,
		ProxyURL: proxyURL,
	}, "", "  ")
	if err != nil {
		return mgmtJSON(http.StatusInternalServerError, map[string]string{"error": "failed to encode auth file"})
	}
	if len(rawAuth) > 64<<10 {
		return mgmtJSON(http.StatusBadRequest, map[string]string{"error": "serialized auth file exceeds size limit"})
	}

	a.tracker.BeginSave()
	defer a.tracker.EndSave()

	if origEpoch != a.tracker.Epoch() {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "plugin configuration changed while saving account; retry"})
	}

	candidatePath := filepath.Join(authDir, fileName)
	if fileRes, fpRes := a.isLoginReserved(fileName, fp); fileRes || fpRes {
		return mgmtJSON(http.StatusConflict, map[string]string{"error": "account save in progress via OAuth login; retry"})
	}
	var targetSnap replaceTargetSnapshot
	if input.Replace {
		var snapStatus int
		var snapMsg string
		targetSnap, snapStatus, snapMsg = snapshotReplaceTarget(candidatePath)
		if snapStatus != 0 {
			return mgmtJSON(snapStatus, map[string]string{"error": snapMsg})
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

	var prePublishList struct {
		Files []pluginapi.HostAuthFileEntry `json:"files"`
	}
	if err := a.host(pluginabi.MethodHostAuthList, struct{}{}, &prePublishList); err != nil {
		return mgmtJSON(http.StatusServiceUnavailable, map[string]string{"error": "unable to re-verify existing auth files before saving: " + err.Error()})
	}
	for _, f := range prePublishList.Files {
		if p := strings.TrimSpace(f.Path); p != "" && !isPathWithinDir(p, authDir) {
			return mgmtJSON(http.StatusConflict, map[string]string{"error": "CPA auth directory changed while saving account; retry"})
		}
		if strings.EqualFold(f.Provider, juice.ProviderID) || strings.EqualFold(f.Type, juice.ProviderID) {
			rawExist, rErr := a.readAuthJSON(f)
			if rErr != nil {
				if strings.Contains(rErr.Error(), "exceeds") || os.IsNotExist(rErr) {
					continue
				}
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "existing Juice auth file changed while saving account; retry"})
			}
			if _, matched, _ := storedAuthMatchesOrBlocksKey(rawExist, fp); matched {
				return mgmtJSON(http.StatusConflict, map[string]string{"error": "account was uploaded concurrently; retry"})
			}
		}
	}
	if reqCtx.Err() != nil || !a.isHostCallbackAlive(hostCallbackID) {
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}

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

	var finalScanConflict string
	scanErr := walkAuthJSONFiles(authDir, func(fullPath, _ string) error {
		if input.Replace && normalizeDirPath(fullPath) == normalizeDirPath(candidatePath) {
			return nil
		}
		rawDisk, rErr := readRegularFileLimited(fullPath, maxAuthFileBytes)
		if rErr != nil {
			if os.IsNotExist(rErr) || strings.Contains(rErr.Error(), "exceeds") {
				return nil
			}
			finalScanConflict = "existing auth file changed while saving account; retry"
			return errStopWalk
		}
		if _, matched, blockErr := storedAuthMatchesOrBlocksKey(rawDisk, fp); matched || blockErr != nil {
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
	if input.Replace && targetSnap.existed {
		if msg := verifyReplaceTargetUnchanged(candidatePath, targetSnap, fp); msg != "" {
			a.mu.RUnlock()
			return mgmtJSON(http.StatusConflict, map[string]string{"error": msg})
		}
	}
	if reqCtx.Err() != nil {
		a.mu.RUnlock()
		return mgmtJSON(499, map[string]string{"error": "request canceled"})
	}

	preFence, _ := a.tracker.BeginRefreshObservation(fileName, 0, a.now())
	var publishErr error
	if !input.Replace || !targetSnap.existed {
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
			}
			a.tracker.MarkPendingRegistration(fileName, a.now().Add(15*time.Second))
		}
		if st.AuthID == "" {
			if curSt, ok := a.tracker.GetForKey(fileName, fp, origEpoch, a.now()); ok {
				st = curSt
			} else {
				st = juice.BuildAccountState(fileName, label, prefix, &snap, cfg, a.now())
			}
		}
	}
	a.mu.RUnlock()

	if publishErr != nil {
		if !input.Replace && os.IsExist(publishErr) {
			if existingRaw, readErr := readRegularFileLimited(candidatePath, maxAuthFileBytes); readErr == nil {
				if parsed, isJuiceFile, parseErr := juice.ParseStoredAuth(existingRaw); parseErr == nil && isJuiceFile && juice.KeyFingerprint(parsed.APIKey) == fp {
					var existingState juice.AccountState
					if !parsed.Disabled {
						if curSt, ok := a.tracker.GetForKey(fileName, fp, origEpoch, a.now()); ok {
							existingState = curSt
						} else {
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
		if input.Replace && !targetSnap.existed && os.IsExist(publishErr) {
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

func (a *application) inventoryFenceMatchesLocked(listSnap hostSnapshot) bool {
	return !a.stopping && a.hasValidConfig && a.cfg.Enabled && !a.awaitingHostSummary &&
		a.hostSummaryGen == listSnap.hostGen && a.tracker.Epoch() == listSnap.epoch && a.cfg.BaseURL == listSnap.cfg.BaseURL
}

func (a *application) refreshAllAccounts(baseCtx context.Context) (int, []string) {
	listSnap := a.operationalHostSnapshotFull()
	if !listSnap.operational {
		return 0, []string{listSnap.reason}
	}
	if listSnap.awaiting {
		return 0, []string{"CPA host configuration refresh in progress; retry"}
	}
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
			continue
		}
		authID := f.ID
		if authID == "" {
			authID = f.Name
		}
		if f.Disabled {
			if authID != "" {
				if rawJSON, err := a.readAuthJSON(f); err == nil {
					if parsed, isJuice, pErr := juice.ParseStoredAuth(rawJSON); pErr == nil && isJuice && parsed.Disabled {
						a.tracker.ClearPendingRegistrationIfFingerprint(authID, juice.KeyFingerprint(parsed.APIKey))
					}
				}
			}
			continue
		}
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
				errs = append(errs, fmt.Sprintf("%s: host auth read failed", t.authID))
			}
			continue
		}
		parsedAuth, isJuiceAuth, err := juice.ParseStoredAuth(rawJSON)
		if err != nil || !isJuiceAuth {
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", t.authID, err))
			}
			continue
		}
		apiKey := parsedAuth.APIKey
		proxyURL := parsedAuth.ProxyURL
		fp := juice.KeyFingerprint(apiKey)
		if parsedAuth.Disabled {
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
		if !a.inventoryFenceMatchesLocked(listSnap) {
			staleReload = true
		} else {
			curCfg = a.cfg
			curHostProxy = a.cachedHostProxy
			var obsCfg juice.Config
			obsCfg, fence, adopted = a.tracker.AdoptKeyWithFence(t.authID, fp, preFence, a.now())
			if !adopted || !obsCfg.Enabled || (fence.Epoch != 0 && fence.Epoch != listSnap.epoch) || curCfg.BaseURL != obsCfg.BaseURL {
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
		if !a.inventoryFenceMatchesLocked(listSnap) {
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
		if a.inventoryFenceMatchesLocked(listSnap) {
			a.tracker.Prune(known, invVersion, listSeq, listStartedAt)
		}
		a.mu.RUnlock()
	}
	return refreshed, errs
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
			parsed, matched, blockErr := storedAuthMatchesOrBlocksKey(rawJSON, fp)
			if blockErr != nil {
				return "", blockErr
			}
			if matched {
				if p := strings.TrimSpace(parsed.ProxyURL); p != "" {
					return p, nil
				}
			}
		}
	}
	if normDir != "" {
		var foundProxy string
		var lookupErr error
		walkErr := walkAuthJSONFiles(normDir, func(fullPath, _ string) error {
			rawJSON, err := readRegularFileLimited(fullPath, maxAuthFileBytes)
			if err != nil {
				if os.IsNotExist(err) || strings.Contains(err.Error(), "exceeds") {
					return nil
				}
				lookupErr = fmt.Errorf("unable to read existing auth file on disk for proxy lookup: %w", err)
				return errStopWalk
			}
			parsed, matched, blockErr := storedAuthMatchesOrBlocksKey(rawJSON, fp)
			if blockErr != nil {
				lookupErr = blockErr
				return errStopWalk
			}
			if matched {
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
		curSnap := a.operationalHostSnapshotFull()
		if !curSnap.operational || curSnap.awaiting || (origFence.Epoch != 0 && origFence.Epoch != curSnap.epoch) {
			return
		}
		freshProxy := a.resolveProxyURL(curSnap.cfg, liveAuthProxy, curSnap.cachedProxy, true)
		client, err := juice.NewClientWithProxy(curSnap.cfg.BaseURL, freshProxy)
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
			postSnap := a.operationalHostSnapshotFull()
			if !postSnap.operational || postSnap.awaiting || (origFence.Epoch != 0 && origFence.Epoch != postSnap.epoch) ||
				a.resolveProxyURL(postSnap.cfg, postProxy, postSnap.cachedProxy, true) != freshProxy {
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
