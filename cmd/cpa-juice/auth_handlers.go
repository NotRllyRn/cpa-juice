package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	maxAuthFileBytes      = 1 << 20
	maxPersistedAuthBytes = (1 << 20) - (8 << 10)
)

type authRouteSession struct {
	authID        string
	apiKey        string
	fp            string
	prefix        string
	cfg           juice.Config
	fence         juice.WriteFence
	midSnap       hostSnapshot
	baseHostProxy string
	usedProxy     string
	client        *juice.Client
	trackInPool   bool
	needsAdopt    bool
	wasPending    bool
}

type authRouteOpts struct {
	allowDisabled       bool
	requireStrictProxy  bool // reject if live/disk per-auth proxy != StorageJSON proxy
	requireExistingPend bool // only allow pending grace when tracker already has the entry
	adoptOnMissing      bool // adopt untracked entries via AdoptVerifiedKey
}

type authRouteErrKind int

const (
	authRouteOK authRouteErrKind = iota
	authRouteDisabled
	authRouteSuperseded
	authRouteClientErr
)

// prepareAuthRoute unifies pre-lookup host snapshot, tracker peek, CPA
// committed-key inspection, pending-registration disk fallback, mid-lookup
// route revalidation, and HTTP client construction across auth/model/quota RPCs.
func (a *application) prepareAuthRoute(
	authID, apiKey, storageProxy, reqHostProxy string,
	opts authRouteOpts,
) (*authRouteSession, authRouteErrKind, error) {
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	preSnap := a.operationalHostSnapshotFull()
	if !preSnap.operational {
		return nil, authRouteSuperseded, errors.New(preSnap.reason)
	}

	cfg, fence, matched, exists := a.tracker.PeekObservationWithExists(authID, fp, a.now())
	proxyURL := storageProxy
	trackInPool := true
	needsAdopt := false
	wasPending := false

	if a.host != nil {
		status, liveProxy := a.inspectCommittedKeyWithProxy(authID, fp)
		switch status {
		case committedAuthKeyMismatch, committedAuthDisabledMismatch:
			return nil, authRouteSuperseded, errors.New("superseded by newer or deleted credential")
		case committedAuthDisabled:
			if !opts.allowDisabled {
				return nil, authRouteDisabled, errors.New("credential is disabled in CPA")
			}
			if opts.requireStrictProxy && strings.TrimSpace(liveProxy) != strings.TrimSpace(proxyURL) {
				return nil, authRouteSuperseded, errors.New("superseded by proxy or configuration change")
			}
			proxyURL = liveProxy
			trackInPool = false
		case committedAuthActive:
			if opts.requireStrictProxy && strings.TrimSpace(liveProxy) != strings.TrimSpace(proxyURL) {
				return nil, authRouteSuperseded, errors.New("superseded by proxy or configuration change")
			}
			proxyURL = liveProxy
			if !matched || (opts.adoptOnMissing && !exists) {
				needsAdopt = true
			}
		case committedAuthNotFound:
			canCheckPending := matched && (!opts.requireExistingPend || exists) && a.tracker.IsPendingRegistration(authID, a.now())
			if !canCheckPending {
				return nil, authRouteSuperseded, errors.New("superseded by newer or deleted credential")
			}
			diskProxy, okDisk := a.verifyPendingDiskFile(authID, fp)
			if !okDisk {
				return nil, authRouteSuperseded, errors.New("superseded by newer or deleted credential")
			}
			if opts.requireStrictProxy && strings.TrimSpace(diskProxy) != strings.TrimSpace(proxyURL) {
				return nil, authRouteSuperseded, errors.New("superseded by proxy or configuration change")
			}
			proxyURL = diskProxy
			wasPending = true
		default: // committedAuthUnreadable
			return nil, authRouteSuperseded, errors.New("superseded by newer or deleted credential")
		}
	} else if opts.adoptOnMissing && (!matched || !exists) {
		needsAdopt = true
	}

	midSnap := a.operationalHostSnapshotFull()
	if !midSnap.operational || (midSnap.awaiting && (!preSnap.awaiting || midSnap.epoch != preSnap.epoch)) || midSnap.cfg.BaseURL != cfg.BaseURL {
		return nil, authRouteSuperseded, errors.New("superseded by proxy or configuration change")
	}
	baseHostProxy := reqHostProxy
	if midSnap.hostGen != preSnap.hostGen {
		baseHostProxy = midSnap.cachedProxy
	}
	cfg = midSnap.cfg
	usedProxy := a.resolveProxyURL(cfg, proxyURL, baseHostProxy, true)
	client, err := juice.NewClientWithProxy(cfg.BaseURL, usedProxy)
	if err != nil {
		return nil, authRouteClientErr, err
	}
	return &authRouteSession{
		authID:        authID,
		apiKey:        apiKey,
		fp:            fp,
		prefix:        prefix,
		cfg:           cfg,
		fence:         fence,
		midSnap:       midSnap,
		baseHostProxy: baseHostProxy,
		usedProxy:     usedProxy,
		client:        client,
		trackInPool:   trackInPool,
		needsAdopt:    needsAdopt,
		wasPending:    wasPending,
	}, authRouteOK, nil
}

// verifyPostAccount re-checks committed key identity, disabled state, pending
// disk file, and effective route/proxy after GetAccount returns.
func (a *application) verifyPostAccount(s *authRouteSession, allowDisabled, reenableOnActive bool) (postSnap hostSnapshot, postProxy string, kind authRouteErrKind) {
	if a.host == nil {
		postSnap = a.operationalHostSnapshotFull()
		return postSnap, "", authRouteOK
	}
	postStatus, liveProxy := a.inspectCommittedKeyWithProxy(s.authID, s.fp)
	postProxy = liveProxy
	switch postStatus {
	case committedAuthKeyMismatch, committedAuthDisabledMismatch:
		return hostSnapshot{}, "", authRouteSuperseded
	case committedAuthDisabled:
		if !allowDisabled {
			return hostSnapshot{}, "", authRouteDisabled
		}
		s.trackInPool = false
	case committedAuthActive:
		if reenableOnActive {
			s.trackInPool = true
		}
	case committedAuthNotFound:
		if s.wasPending && a.tracker.IsPendingRegistration(s.authID, a.now()) {
			diskProxy, okDisk := a.verifyPendingDiskFile(s.authID, s.fp)
			if !okDisk {
				return hostSnapshot{}, "", authRouteSuperseded
			}
			postProxy = diskProxy
		} else {
			return hostSnapshot{}, "", authRouteSuperseded
		}
	default:
		return hostSnapshot{}, "", authRouteSuperseded
	}

	postSnap = a.operationalHostSnapshotFull()
	if !postSnap.operational || postSnap.cfg.BaseURL != s.cfg.BaseURL ||
		(postSnap.awaiting && (!s.midSnap.awaiting || postSnap.epoch != s.midSnap.epoch)) ||
		a.effectivePostProxy(postSnap.cfg, postProxy, s.baseHostProxy, postSnap.cachedProxy, s.midSnap.hostGen, postSnap.hostGen) != s.usedProxy {
		return postSnap, postProxy, authRouteSuperseded
	}
	return postSnap, postProxy, authRouteOK
}

func (a *application) adoptIfNeeded(s *authRouteSession, preserveStartedAt bool) bool {
	if !s.trackInPool || !s.needsAdopt {
		return true
	}
	obsStartedAt := s.fence.StartedAt
	adoptNow := obsStartedAt
	if preserveStartedAt || adoptNow.IsZero() {
		adoptNow = a.now()
	}
	adoptedCfg, adoptedFence, adopted := a.tracker.AdoptVerifiedKey(s.authID, s.fp, s.fence, adoptNow)
	if !adopted {
		return false
	}
	if preserveStartedAt {
		adoptedFence.CheckedAt = obsStartedAt
	}
	s.cfg = adoptedCfg
	s.fence = adoptedFence
	return true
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
	if len(req.RawJSON) > maxAuthFileBytes {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "Juice auth file exceeds 1 MiB limit",
			HTTPStatus: http.StatusBadRequest,
		})
	}
	var rawObj any
	if uErr := json.Unmarshal(req.RawJSON, &rawObj); uErr == nil {
		if escaped, mErr := json.Marshal(rawObj); mErr == nil && len(escaped) > maxPersistedAuthBytes {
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
	storageBytes := append([]byte(nil), req.RawJSON...)
	fp := juice.KeyFingerprint(stored.APIKey)
	rawHash := canonicalJSONHash(req.RawJSON)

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

func (a *application) handleAuthRefresh(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	defer a.endWork()

	if _, reason, operational := a.isOperational(); !operational {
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
	if _, diskErr := a.verifyRefreshDiskUnchanged(req.AuthID, req.Attributes, req.StorageJSON); diskErr != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    diskErr.Error(),
			HTTPStatus: http.StatusConflict,
		})
	}

	s, kind, routeErr := a.prepareAuthRoute(req.AuthID, apiKey, proxyURL, req.Host.ProxyURL, authRouteOpts{
		allowDisabled:      true,
		requireStrictProxy: true,
	})
	if kind != authRouteOK {
		status := http.StatusConflict
		msg := "auth refresh superseded by newer or deleted credential"
		if kind == authRouteClientErr {
			status = http.StatusBadGateway
			msg = routeErr.Error()
		}
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    msg,
			HTTPStatus: status,
		})
	}

	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()
	snap, err := s.client.GetAccount(ctx, apiKey)

	if _, _, postKind := a.verifyPostAccount(s, true, true); postKind != authRouteOK {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "auth refresh superseded by proxy or configuration change; retry",
			HTTPStatus: http.StatusConflict,
		})
	}
	diskHash, diskErr := a.verifyRefreshDiskUnchanged(req.AuthID, req.Attributes, req.StorageJSON)
	if diskErr != nil {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    diskErr.Error(),
			HTTPStatus: http.StatusConflict,
		})
	}
	if !a.adoptIfNeeded(s, true) {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "auth refresh superseded by newer or deleted credential",
			HTTPStatus: http.StatusConflict,
		})
	}
	if err != nil {
		var apiErr *juice.APIError
		if s.trackInPool && errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(s.authID, s.fp, apiErr, s.fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, s.cfg, false))
	}

	var st juice.AccountState
	if !s.trackInPool {
		st = juice.BuildAccountState(s.authID, "", s.prefix, &snap, s.cfg, a.now())
	} else {
		var accepted bool
		st, accepted = a.tracker.RecordAccount(s.authID, "", s.prefix, s.fp, snap, s.fence, a.now())
		if !accepted {
			curSt, ok := a.tracker.GetVerifiedForFence(s.authID, s.fp, s.fence, a.now())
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
	if uErr := json.Unmarshal(req.StorageJSON, &projected); uErr == nil {
		for k, v := range meta {
			projected[k] = v
		}
		if encoded, mErr := json.Marshal(projected); mErr == nil && len(encoded) > maxPersistedAuthBytes {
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
	attrs["api_key"] = s.fp
	attrs["auth_kind"] = "oauth"
	if diskHash != "" {
		attrs["raw_json_sha256"] = diskHash
	}
	nextRefresh := a.now().Add(s.cfg.QuotaCacheTTL())
	return okEnvelope(pluginapi.AuthRefreshResponse{
		Auth: pluginapi.AuthData{
			Provider:         juice.ProviderID,
			ID:               req.AuthID,
			StorageJSON:      req.StorageJSON,
			Metadata:         meta,
			Attributes:       attrs,
			NextRefreshAfter: nextRefresh,
		},
		NextRefreshAfter: nextRefresh,
	})
}

func (a *application) handleModelsForAuth(raw []byte) []byte {
	staticResp := func() []byte {
		return okEnvelope(pluginapi.ModelResponse{Provider: juice.ProviderID, Models: staticJuiceModels()})
	}
	baseCtx, ok := a.beginWork()
	if !ok {
		return staticResp()
	}
	defer a.endWork()

	var req pluginapi.AuthModelRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return staticResp()
	}
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return okEnvelope(pluginapi.ModelResponse{Provider: req.AuthProvider})
	}
	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return staticResp()
	}
	s, kind, _ := a.prepareAuthRoute(req.AuthID, apiKey, proxyURL, req.Host.ProxyURL, authRouteOpts{
		requireExistingPend: true,
		adoptOnMissing:      true,
	})
	if kind != authRouteOK {
		return staticResp()
	}

	ctx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
	defer cancel()
	client := s.client
	if s.needsAdopt || a.tracker.ShouldRefresh(s.authID, a.now()) {
		snap, accErr := client.GetAccount(ctx, apiKey)
		postSnap, postProxy, postKind := a.verifyPostAccount(s, false, false)
		stillTrack := true
		if postKind != authRouteOK {
			if postKind == authRouteDisabled || !postSnap.operational ||
				(postSnap.awaiting && (!s.midSnap.awaiting || postSnap.epoch != s.midSnap.epoch)) {
				return staticResp()
			}
			// Route/proxy/endpoint changed during GetAccount: skip tracker commit
			// and rebuild the client for GetModels on the current route.
			stillTrack = false
			postEffectiveProxy := a.effectivePostProxy(postSnap.cfg, postProxy, s.baseHostProxy, postSnap.cachedProxy, s.midSnap.hostGen, postSnap.hostGen)
			updatedClient, cErr := juice.NewClientWithProxy(postSnap.cfg.BaseURL, postEffectiveProxy)
			if cErr != nil {
				return staticResp()
			}
			client = updatedClient
		}
		if stillTrack && a.adoptIfNeeded(s, false) {
			if accErr == nil {
				_, _ = a.tracker.RecordAccount(s.authID, "", s.prefix, s.fp, snap, s.fence, a.now())
			} else {
				var apiErr *juice.APIError
				if errors.As(accErr, &apiErr) {
					a.tracker.RecordAPIError(s.authID, s.fp, apiErr, s.fence, a.now())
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
	return staticResp()
}

func (a *application) handleQuotaFetch(raw []byte) []byte {
	baseCtx, ok := a.beginWork()
	if !ok {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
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

	supersededErr := func() []byte {
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "quota fetch superseded by configuration or credential change; retry",
			HTTPStatus: http.StatusConflict,
		})
	}

	s, kind, routeErr := a.prepareAuthRoute(req.AuthID, apiKey, proxyURL, req.Host.ProxyURL, authRouteOpts{
		allowDisabled:       true,
		requireExistingPend: true,
		adoptOnMissing:      true,
	})
	if kind != authRouteOK {
		if kind == authRouteClientErr {
			return errorEnvelope(&pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    routeErr.Error(),
				HTTPStatus: http.StatusBadGateway,
			})
		}
		return supersededErr()
	}

	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()
	snap, err := s.client.GetAccount(ctx, apiKey)

	if _, _, postKind := a.verifyPostAccount(s, true, false); postKind != authRouteOK {
		return supersededErr()
	}
	if !a.adoptIfNeeded(s, false) {
		return supersededErr()
	}
	if err != nil {
		var apiErr *juice.APIError
		if s.trackInPool && errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(s.authID, s.fp, apiErr, s.fence, a.now())
		}
		return errorEnvelope(juice.MapErrorToPluginError(err, s.cfg, false))
	}

	if !s.trackInPool {
		if s.fence.Epoch != 0 && s.fence.Epoch != a.tracker.Epoch() {
			return supersededErr()
		}
		st := juice.BuildAccountState(s.authID, "", s.prefix, &snap, s.cfg, a.now())
		st.Enabled = false
		st.State = juice.StateDisabled
		return okEnvelope(buildQuotaResponse(st))
	}
	st, accepted := a.tracker.RecordAccount(s.authID, "", s.prefix, s.fp, snap, s.fence, a.now())
	if !accepted {
		curSt, ok := a.tracker.GetVerifiedForFence(s.authID, s.fp, s.fence, a.now())
		if !ok {
			return supersededErr()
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

	supersededResp := func() []byte {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: "refresh was superseded by newer account state; retry",
		})
	}

	s, kind, routeErr := a.prepareAuthRoute(req.AuthID, apiKey, proxyURL, req.Host.ProxyURL, authRouteOpts{
		requireExistingPend: true,
		adoptOnMissing:      true,
	})
	switch kind {
	case authRouteDisabled:
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: "credential is disabled in CPA"})
	case authRouteClientErr:
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: routeErr.Error()})
	case authRouteSuperseded:
		return supersededResp()
	}

	ctx, cancel := context.WithTimeout(baseCtx, 20*time.Second)
	defer cancel()
	snap, err := s.client.GetAccount(ctx, apiKey)

	switch _, _, postKind := a.verifyPostAccount(s, false, false); postKind {
	case authRouteDisabled:
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: "credential is disabled in CPA"})
	case authRouteSuperseded:
		return supersededResp()
	}
	if !a.adoptIfNeeded(s, false) {
		return supersededResp()
	}
	if err != nil {
		var apiErr *juice.APIError
		if errors.As(err, &apiErr) {
			a.tracker.RecordAPIError(s.authID, s.fp, apiErr, s.fence, a.now())
		}
		return okEnvelope(pluginapi.QuotaResetResponse{Success: false, Message: juice.SanitizeMessage(err.Error())})
	}
	st, accepted := a.tracker.RecordAccount(s.authID, "", s.prefix, s.fp, snap, s.fence, a.now())
	if !accepted {
		return supersededResp()
	}
	if st.State != juice.StateAvailable {
		return okEnvelope(pluginapi.QuotaResetResponse{
			Success: false,
			Message: fmt.Sprintf("account still unavailable: $%.2f available (%d designs left, state=%s)", st.AvailableUSD, st.DesignsLeft, st.State),
		})
	}
	return okEnvelope(pluginapi.QuotaResetResponse{
		Success: true,
		Message: fmt.Sprintf("refreshed and ready to clear cooldown: $%.2f available (%d designs left)", st.AvailableUSD, st.DesignsLeft),
	})
}

func buildQuotaResponse(st juice.AccountState) pluginapi.QuotaFetchResponse {
	tier := "Pay-As-You-Go"
	if st.BillingExempt {
		tier = "Billing Exempt"
	} else if !st.Enabled {
		tier = "Disabled"
	}

	estCost := st.EstimatedPerDesignUSD
	if estCost <= 0 {
		estCost = 0.60
	}

	summary := []pluginapi.QuotaMetric{
		{Key: "available_usd", Label: "Available", Value: st.AvailableUSD, Format: "currency", Currency: "USD"},
	}
	if st.HeldUSD > 0 {
		summary = append(summary, pluginapi.QuotaMetric{
			Key: "held_usd", Label: "Held", Value: st.HeldUSD, Format: "currency", Currency: "USD",
		})
	}
	if !st.BillingExempt {
		summary = append(summary, pluginapi.QuotaMetric{
			Key: "designs_left", Label: "Designs Left", Value: float64(st.DesignsLeft), Format: "number",
		})
	}
	if st.MaxActiveJobs <= 0 && st.ActiveJobs > 0 {
		summary = append(summary, pluginapi.QuotaMetric{
			Key: "active_jobs", Label: "Active Jobs", Value: float64(st.ActiveJobs), Format: "number",
		})
	}

	creditFraction := 0.0
	var creditDesc string
	switch {
	case !st.Enabled:
		creditFraction = 0.0
		creditDesc = "Platform access disabled"
	case st.BillingExempt:
		creditFraction = 1.0
		creditDesc = "Billing exempt (unlimited)"
	case st.DesignsLeft <= 0:
		creditFraction = 0.0
		if st.HeldUSD > 0 {
			creditDesc = fmt.Sprintf("$%.2f free · $%.2f held", st.AvailableUSD, st.HeldUSD)
		} else if st.AvailableUSD > 0 {
			creditDesc = fmt.Sprintf("$%.2f (<$%.2f/design)", st.AvailableUSD, estCost)
		} else {
			creditDesc = "$0.00 · 0 designs left"
		}
	default:
		if st.BalanceUSD > 0 {
			creditFraction = st.AvailableUSD / st.BalanceUSD
			if creditFraction < 0 {
				creditFraction = 0
			} else if creditFraction > 1.0 {
				creditFraction = 1.0
			}
		} else {
			creditFraction = 1.0
		}
		if st.HeldUSD > 0 {
			creditDesc = fmt.Sprintf("$%.2f free · $%.2f held", st.AvailableUSD, st.HeldUSD)
		} else {
			designWord := "designs"
			if st.DesignsLeft == 1 {
				designWord = "design"
			}
			creditDesc = fmt.Sprintf("$%.2f · %d %s (~$%.2f/ea)", st.AvailableUSD, st.DesignsLeft, designWord, estCost)
		}
	}

	groups := []pluginapi.QuotaGroup{
		{
			DisplayName: "Credits",
			Buckets: []pluginapi.QuotaBucket{
				{
					Window:            "Spendable",
					RemainingFraction: creditFraction,
					Description:       creditDesc,
				},
			},
		},
	}

	if st.Enabled && st.MaxActiveJobs > 0 {
		free := st.MaxActiveJobs - st.ActiveJobs
		if free < 0 {
			free = 0
		}
		if free > st.MaxActiveJobs {
			free = st.MaxActiveJobs
		}
		groups = append(groups, pluginapi.QuotaGroup{
			DisplayName: "Concurrency",
			Buckets: []pluginapi.QuotaBucket{
				{
					Window:            "Slots",
					RemainingFraction: float64(free) / float64(st.MaxActiveJobs),
					Description:       fmt.Sprintf("%d / %d slots free", free, st.MaxActiveJobs),
				},
			},
		})
	}

	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     "Juice",
			TierName: tier,
			TierID:   string(st.State),
		},
		Summary: summary,
		Groups:  groups,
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
