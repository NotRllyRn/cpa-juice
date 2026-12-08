package juice

import (
	"context"
	"errors"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

// AmbiguousCreateError marks a create outcome where an earlier attempt may have
// already created a billable job on the server; cross-account failover is forbidden.
type AmbiguousCreateError struct {
	Cause error
}

func (e *AmbiguousCreateError) Error() string {
	if e == nil || e.Cause == nil {
		return "ambiguous juice create outcome"
	}
	return e.Cause.Error()
}

func (e *AmbiguousCreateError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// ClassifyInsufficientFunds is the single source of truth shared between Tracker
// and error mapping for distinguishing temporarily held 402s from exhausted 402s.
func ClassifyInsufficientFunds(details *ErrorDetails) (held bool, balanceUSD float64, inFlight int, estPerDesign float64) {
	estPerDesign = 0.60
	if details == nil {
		return false, 0, 0, estPerDesign
	}
	if details.EstimatedPerDesignUSD != nil && *details.EstimatedPerDesignUSD > 0 {
		estPerDesign = *details.EstimatedPerDesignUSD
	}
	if details.BalanceUSD != nil {
		balanceUSD = *details.BalanceUSD
	}
	if details.InFlightDesigns != nil && *details.InFlightDesigns > 0 {
		inFlight = *details.InFlightDesigns
	}
	if inFlight > 0 && balanceUSD >= estPerDesign {
		return true, balanceUSD, inFlight, estPerDesign
	}
	return false, balanceUSD, inFlight, estPerDesign
}

// MapErrorToPluginError translates Juice API / transport errors into structured CPA
// pluginabi.Error values.
//
// Cross-account failover is restricted strictly to documented pre-create rejections
// (status + documented code) that Juice guarantees created NO job. Any ambiguous
// create outcome or post-create error (including lifecycle cancellation!) is mapped
// to ErrorCodeRequestScoped so CPA NEVER replays on a second account.
func MapErrorToPluginError(err error, cfg Config, afterCreate bool) *pluginabi.Error {
	if err == nil {
		return nil
	}

	var ambig *AmbiguousCreateError
	if errors.As(err, &ambig) {
		afterCreate = true
		err = ambig.Cause
	}

	if afterCreate {
		if errors.Is(err, context.Canceled) {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "request canceled after generation submission",
				HTTPStatus: 499,
			}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    "juice request timed out",
				HTTPStatus: http.StatusGatewayTimeout,
			}
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			status := apiErr.HTTPStatus
			if status < 400 {
				status = http.StatusBadGateway
			}
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    apiErr.PublicMessage(),
				HTTPStatus: status,
			}
		}
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "juice upstream transport error",
			HTTPStatus: http.StatusBadGateway,
		}
	}

	if errors.Is(err, context.Canceled) {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "request canceled",
			HTTPStatus: 499,
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "juice request timed out",
			HTTPStatus: http.StatusGatewayTimeout,
		}
	}

	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    "juice upstream transport error",
			HTTPStatus: http.StatusBadGateway,
		}
	}

	switch apiErr.HTTPStatus {
	case http.StatusPaymentRequired: // 402 INSUFFICIENT_FUNDS (nothing created)
		if apiErr.Code != "" && apiErr.Code != "INSUFFICIENT_FUNDS" {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    apiErr.PublicMessage(),
				HTTPStatus: http.StatusPaymentRequired,
			}
		}
		held, _, _, _ := ClassifyInsufficientFunds(apiErr.Details)
		if held {
			return &pluginabi.Error{
				Code:              pluginabi.ErrorCodeTransientRateLimit,
				Message:           apiErr.PublicMessage(),
				HTTPStatus:        http.StatusTooManyRequests,
				RetryAfterSeconds: clampRetryAfter(cfg.HeldCooldownSeconds, 15),
				Retryable:         true,
			}
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 1,
			Retryable:         true,
		}

	case http.StatusTooManyRequests: // 429 TOO_MANY_REQUESTS (nothing created)
		if apiErr.Code != "" && apiErr.Code != "TOO_MANY_REQUESTS" {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    apiErr.PublicMessage(),
				HTTPStatus: http.StatusTooManyRequests,
			}
		}
		retryAfter := clampRetryAfter(apiErr.RetryAfterSeconds, 15)
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: retryAfter,
			Retryable:         true,
		}

	case http.StatusUnauthorized: // 401 UNAUTHORIZED (nothing created)
		if apiErr.Code != "" && apiErr.Code != "UNAUTHORIZED" {
			return &pluginabi.Error{
				Code:       pluginabi.ErrorCodeRequestScoped,
				Message:    apiErr.PublicMessage(),
				HTTPStatus: http.StatusUnauthorized,
			}
		}
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeCredentialQuota,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusUnauthorized,
			RetryAfterSeconds: cfg.ExhaustedCooldownSeconds,
			CredentialScoped:  true,
			Retryable:         true,
		}

	case http.StatusForbidden:
		if apiErr.Code == "PLATFORM_ACCESS_DISABLED" {
			return &pluginabi.Error{
				Code:              pluginabi.ErrorCodeCredentialQuota,
				Message:           apiErr.PublicMessage(),
				HTTPStatus:        http.StatusForbidden,
				RetryAfterSeconds: cfg.ExhaustedCooldownSeconds,
				CredentialScoped:  true,
				Retryable:         true,
			}
		}
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    apiErr.PublicMessage(),
			HTTPStatus: http.StatusForbidden,
		}

	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusNotFound, http.StatusConflict:
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    apiErr.PublicMessage(),
			HTTPStatus: apiErr.HTTPStatus,
		}

	default:
		status := apiErr.HTTPStatus
		if status < 400 {
			status = http.StatusBadGateway
		}
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeRequestScoped,
			Message:    apiErr.PublicMessage(),
			HTTPStatus: status,
		}
	}
}

func clampRetryAfter(secs, fallback int) int {
	if secs <= 0 {
		return fallback
	}
	if secs > 86400 {
		return 86400
	}
	return secs
}
