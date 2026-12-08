package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/NotRllyRn/cpa-juice/internal/juice"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type execPrepared struct {
	authID         string
	apiKey         string
	fp             string
	prefix         string
	proxyURL       string
	effectiveProxy string
	hostCallbackID string
	cfg            juice.Config
	fence          juice.WriteFence
	client         *juice.Client
	params         juice.ChatParams
	createReq      juice.CreateGenerationRequest
	resID          string
}

func (a *application) prepareExecution(req pluginapi.ExecutorRequest, hostCallbackID string) (*execPrepared, []byte) {
	if err := validateJuiceProvider(req.AuthProvider); err != nil {
		return nil, errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}
	if _, reason, operational := a.isOperational(); !operational {
		return nil, errorEnvelope(&pluginabi.Error{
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
		return nil, errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadRequest,
		})
	}

	apiKey, proxyURL, err := juice.ExtractAPIKey(req.StorageJSON)
	if err != nil {
		return nil, errorEnvelope(&pluginabi.Error{
			Code:             pluginabi.ErrorCodeCredentialQuota,
			Message:          err.Error(),
			HTTPStatus:       http.StatusUnauthorized,
			CredentialScoped: true,
		})
	}
	fp := juice.KeyFingerprint(apiKey)
	prefix := juice.SanitizeKeyPrefix(apiKey)
	if a.host != nil && a.inspectCommittedKey(req.AuthID, fp) != committedAuthActive {
		return nil, errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "Juice credential is disabled, deleted, or rotated; retry with current credential",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 1,
		})
	}
	cfg, fence, matched := a.tracker.BeginObservation(req.AuthID, fp, a.now())
	if !cfg.Enabled {
		return nil, errorEnvelope(&pluginabi.Error{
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
			return nil, errorEnvelope(&pluginabi.Error{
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
		return nil, errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    err.Error(),
			HTTPStatus: http.StatusBadGateway,
		})
	}
	if !a.isHostCallbackAlive(hostCallbackID) {
		return nil, errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "request canceled",
			HTTPStatus: 499,
		})
	}

	resID := juice.NewIdempotencyKey()
	if !a.tracker.TryReserve(req.AuthID, resID, fence, a.now()) {
		return nil, errorEnvelope(&pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           "selected Juice account has no remaining unreserved capacity",
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 2,
		})
	}

	return &execPrepared{
		authID:         req.AuthID,
		apiKey:         apiKey,
		fp:             fp,
		prefix:         prefix,
		proxyURL:       proxyURL,
		effectiveProxy: effectiveProxy,
		hostCallbackID: hostCallbackID,
		cfg:            cfg,
		fence:          fence,
		client:         client,
		params:         params,
		createReq: juice.CreateGenerationRequest{
			Prompt: params.Prompt,
			Model:  params.Model,
			Seed:   params.Seed,
			Images: params.Images,
			Wait:   "none",
		},
		resID: resID,
	}, nil
}

func (a *application) buildCreateCheck(p *execPrepared) func() error {
	return func() error {
		liveAuthProxy := p.proxyURL
		if a.host != nil {
			st, committedProxy := a.inspectCommittedKeyWithProxy(p.authID, p.fp)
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
		if !a.isHostCallbackAlive(p.hostCallbackID) {
			return &juice.APIError{
				HTTPStatus: 499,
				Code:       "CLIENT_DISCONNECTED",
				Message:    "request canceled",
			}
		}
		curCfg, curEpoch, curHostProxy, awaiting, reason, operational := a.operationalHostSnapshot()
		if !operational || awaiting || (p.fence.Epoch != 0 && p.fence.Epoch != curEpoch) || curCfg.BaseURL != p.cfg.BaseURL {
			if reason == "" {
				reason = "cpa-juice configuration changed; retry"
			}
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    reason,
			}
		}
		if a.resolveProxyURL(curCfg, liveAuthProxy, curHostProxy, true) != p.effectiveProxy {
			return &juice.APIError{
				HTTPStatus: http.StatusServiceUnavailable,
				Code:       "PLUGIN_DISABLED",
				Message:    "cpa-juice proxy configuration changed; retry",
			}
		}
		return nil
	}
}

func shouldRefreshBalanceOnAPIError(apiErr *juice.APIError) bool {
	return (apiErr.HTTPStatus == http.StatusPaymentRequired && apiErr.WireCode == "INSUFFICIENT_FUNDS") ||
		(apiErr.HTTPStatus == http.StatusUnauthorized && apiErr.WireCode == "UNAUTHORIZED") ||
		(apiErr.HTTPStatus == http.StatusForbidden && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED")
}

// handleCreateError classifies CreateGenerationWithCheck errors, updates
// tracker state, and returns (removeIfUnknown, shouldRefresh, responseEnvelope).
func (a *application) handleCreateError(p *execPrepared, err error) (removeIfUnknown bool, shouldRefresh bool, resp []byte) {
	var amb *juice.AmbiguousCreateError
	var guardAPIErr *juice.APIError
	if !errors.As(err, &amb) && errors.As(err, &guardAPIErr) &&
		(guardAPIErr.Code == "CREDENTIAL_INACTIVE" || guardAPIErr.Code == "PLUGIN_DISABLED" || guardAPIErr.Code == "CLIENT_DISCONNECTED") {
		return true, false, errorEnvelope(juice.MapErrorToPluginError(err, p.cfg, false))
	}
	if amb != nil {
		var wrappedAPI *juice.APIError
		if errors.As(amb, &wrappedAPI) {
			a.tracker.RecordAPIError(p.authID, p.fp, wrappedAPI, p.fence, a.now())
		}
		a.tracker.MarkReservationAccepted(p.authID, p.resID, p.fence, a.now())
		a.tracker.MarkNeedsReconcile(p.authID, p.fence, a.now())
		return false, true, errorEnvelope(juice.MapErrorToPluginError(err, p.cfg, false))
	}
	var apiErr *juice.APIError
	if errors.As(err, &apiErr) {
		a.tracker.RecordAPIError(p.authID, p.fp, apiErr, p.fence, a.now())
		shouldRefresh = shouldRefreshBalanceOnAPIError(apiErr)
	}
	return false, shouldRefresh, errorEnvelope(juice.MapErrorToPluginError(err, p.cfg, false))
}

func (a *application) recordExecutionError(authID, fp string, fence juice.WriteFence, err error) {
	var apiErr *juice.APIError
	if errors.As(err, &apiErr) {
		a.tracker.RecordAPIError(authID, fp, apiErr, fence, a.now())
	}
	var uncertain *juice.UncertainJobStateError
	if errors.As(err, &uncertain) {
		a.tracker.MarkNeedsReconcile(authID, fence, a.now())
	}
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

	p, errResp := a.prepareExecution(req.ExecutorRequest, req.HostCallbackID)
	if errResp != nil {
		return errResp
	}

	shouldRefresh := false
	removeIfUnknown := false
	defer func() {
		a.tracker.ReleaseReservation(p.authID, p.resID, p.fence, a.now())
		if removeIfUnknown {
			a.tracker.RemoveIfUnknown(p.authID, p.fence)
		}
		if shouldRefresh {
			a.refreshAccountAsync(p.cfg, p.fence, p.authID, p.apiKey, p.effectiveProxy, p.prefix, p.fp)
		}
	}()

	ctx, cancel := context.WithDeadline(baseCtx, a.now().Add(p.cfg.MaxWait()))
	defer cancel()
	stopWatcher := a.startDisconnectWatcher(ctx, cancel, p.hostCallbackID)
	defer stopWatcher()

	gen, err := p.client.CreateGenerationWithCheck(ctx, p.apiKey, p.createReq, p.resID, a.buildCreateCheck(p))
	if err != nil {
		var resp []byte
		removeIfUnknown, shouldRefresh, resp = a.handleCreateError(p, err)
		return resp
	}
	a.tracker.MarkReservationAccepted(p.authID, p.resID, p.fence, a.now())
	shouldRefresh = true

	gen, err = p.client.WaitForGeneration(ctx, p.apiKey, gen, p.cfg.PollInterval(), p.cfg.MaxWait(), nil)
	if err != nil {
		a.recordExecutionError(p.authID, p.fp, p.fence, err)
		return errorEnvelope(juice.MapErrorToPluginError(err, p.cfg, true))
	}

	html, err := p.client.GetGenerationHTML(ctx, p.apiKey, gen.ID)
	if err != nil {
		a.recordExecutionError(p.authID, p.fp, p.fence, err)
		return errorEnvelope(juice.MapErrorToPluginError(err, p.cfg, true))
	}

	payload, err := juice.BuildChatCompletionResponse(gen, html, p.params.Model)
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

	p, errResp := a.prepareExecution(req.ExecutorRequest, req.HostCallbackID)
	if errResp != nil {
		return errResp
	}

	transferredReservation := false
	shouldRefreshOnExit := false
	removeIfUnknown := false
	defer func() {
		if !transferredReservation {
			a.tracker.ReleaseReservation(p.authID, p.resID, p.fence, a.now())
			if removeIfUnknown {
				a.tracker.RemoveIfUnknown(p.authID, p.fence)
			}
			if shouldRefreshOnExit {
				a.refreshAccountAsync(p.cfg, p.fence, p.authID, p.apiKey, p.effectiveProxy, p.prefix, p.fp)
			}
		}
	}()

	sharedDeadline := a.now().Add(p.cfg.MaxWait())
	createDeadline := a.now().Add(30 * time.Second)
	if sharedDeadline.Before(createDeadline) {
		createDeadline = sharedDeadline
	}
	createCtx, createCancel := context.WithDeadline(baseCtx, createDeadline)
	defer createCancel()
	stopCreateWatcher := a.startDisconnectWatcher(createCtx, createCancel, p.hostCallbackID)
	defer stopCreateWatcher()

	gen, err := p.client.CreateGenerationWithCheck(createCtx, p.apiKey, p.createReq, p.resID, a.buildCreateCheck(p))
	if err != nil {
		var resp []byte
		removeIfUnknown, shouldRefreshOnExit, resp = a.handleCreateError(p, err)
		return resp
	}
	a.tracker.MarkReservationAccepted(p.authID, p.resID, p.fence, a.now())

	workerCtx, workerOK := a.beginWork()
	if !workerOK {
		if !p.client.CancelBestEffort(p.apiKey, gen.ID) {
			a.tracker.MarkNeedsReconcile(p.authID, p.fence, a.now())
		}
		return errorEnvelope(&pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "cpa-juice plugin is shutting down",
			HTTPStatus: http.StatusServiceUnavailable,
		})
	}
	transferredReservation = true

	streamID := req.StreamID
	streamModel := juice.EffectiveModel(gen, p.params.Model)
	includeUsage := p.params.IncludeUsage
	created := a.now().Unix()

	go func() {
		defer a.endWork()
		defer func() {
			if recover() != nil {
				if !p.client.CancelBestEffort(p.apiKey, gen.ID) {
					a.tracker.MarkNeedsReconcile(p.authID, p.fence, a.now())
				}
				a.closeStream(streamID, &pluginabi.Error{
					Code:       pluginabi.ErrorCodeStreamTruncated,
					Message:    "cpa-juice stream worker recovered from panic",
					HTTPStatus: http.StatusInternalServerError,
				})
			}
			a.tracker.ReleaseReservation(p.authID, p.resID, p.fence, a.now())
			a.refreshAccountAsync(p.cfg, p.fence, p.authID, p.apiKey, p.effectiveProxy, p.prefix, p.fp)
		}()

		streamCtx, cancel := context.WithDeadline(workerCtx, sharedDeadline)
		defer cancel()
		stopStreamWatcher := a.startDisconnectWatcher(streamCtx, cancel, p.hostCallbackID)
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
			if !p.client.CancelBestEffort(p.apiKey, gen.ID) {
				a.tracker.MarkNeedsReconcile(p.authID, p.fence, a.now())
			}
			a.closeStream(streamID, truncatedErr("stream closed before role frame"))
			return
		}

		pollCount := 0
		finalGen, err := p.client.WaitForGeneration(streamCtx, p.apiKey, gen, p.cfg.PollInterval(), p.cfg.MaxWait(), func() {
			pollCount++
			if pollCount%3 == 0 {
				if emitErr := a.emitStreamBounded(streamCtx, streamID, juice.BuildStreamHeartbeatChunk(gen.ID, streamModel, created, includeUsage)); emitErr != nil {
					cancel()
				}
			}
		})
		if err != nil {
			a.recordExecutionError(p.authID, p.fp, p.fence, err)
			detail := juice.MapErrorToPluginError(err, p.cfg, true)
			if detail != nil {
				detail.Code = pluginabi.ErrorCodeStreamTruncated
			}
			a.closeStream(streamID, detail)
			return
		}

		html, err := p.client.GetGenerationHTML(streamCtx, p.apiKey, finalGen.ID)
		if err != nil {
			a.recordExecutionError(p.authID, p.fp, p.fence, err)
			detail := juice.MapErrorToPluginError(err, p.cfg, true)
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
