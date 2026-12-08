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

// UncertainJobStateError marks a post-create error where best-effort cancellation
// failed, so the generation may still be occupying an active job slot on Juice.
type UncertainJobStateError struct {
	Cause error
}

func (e *UncertainJobStateError) Error() string {
	if e == nil || e.Cause == nil {
		return "uncertain juice generation state after cancel failure"
	}
	return e.Cause.Error()
}

func (e *UncertainJobStateError) Unwrap() error {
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
// Cross-account failover is restricted strictly to exact wire status+code pairs
// (402 INSUFFICIENT_FUNDS, 429 TOO_MANY_REQUESTS, 401 UNAUTHORIZED,
// 403 PLATFORM_ACCESS_DISABLED). Any ambiguous create outcome or post-create
// error (including cancellation) is mapped to ErrorCodeRequestScoped so CPA
// NEVER replays on a second account.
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

	// Match exact unnormalized wire code for routing classification.
	switch {
	case apiErr.HTTPStatus == http.StatusPaymentRequired && apiErr.WireCode == "INSUFFICIENT_FUNDS":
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

	case apiErr.HTTPStatus == http.StatusTooManyRequests && apiErr.WireCode == "TOO_MANY_REQUESTS":
		retryAfter := clampRetryAfter(apiErr.RetryAfterSeconds, 15)
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: retryAfter,
			Retryable:         true,
		}

	case apiErr.HTTPStatus == http.StatusUnauthorized && apiErr.WireCode == "UNAUTHORIZED":
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeCredentialQuota,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusUnauthorized,
			RetryAfterSeconds: cfg.ExhaustedCooldownSeconds,
			CredentialScoped:  true,
			Retryable:         true,
		}

	case apiErr.HTTPStatus == http.StatusForbidden && apiErr.WireCode == "PLATFORM_ACCESS_DISABLED":
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeCredentialQuota,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusForbidden,
			RetryAfterSeconds: cfg.ExhaustedCooldownSeconds,
			CredentialScoped:  true,
			Retryable:         true,
		}

	case apiErr.Code == "CLIENT_DISCONNECTED":
		return &pluginabi.Error{
			Code:       pluginabi.ErrorCodeConnectionLifecycle,
			Message:    "request canceled",
			HTTPStatus: 499,
		}

	case apiErr.Code == "CREDENTIAL_INACTIVE":
		return &pluginabi.Error{
			Code:              pluginabi.ErrorCodeTransientRateLimit,
			Message:           apiErr.PublicMessage(),
			HTTPStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds: 1,
			Retryable:         true,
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
