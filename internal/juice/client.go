package juice

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const (
	maxJSONResponseBytes  = 4 << 20
	maxHTMLResponseBytes  = 32 << 20
	maxJuiceRequestBytes  = 32 << 20
	defaultHTTPTimeout    = 90 * time.Second
	pollAttemptTimeout    = 30 * time.Second
	cancelHTTPTimeout     = 5 * time.Second
	maxCreateRetries      = 2
	maxPollTransientError = 5
	maxHTMLRetries        = 3
	userAgent             = "cpa-juice/0.1.0"
)

var (
	generationIDPattern = regexp.MustCompile(`^gen_[A-Za-z0-9_-]{8,64}$`)
	requestIDPattern    = regexp.MustCompile(`^req_[A-Za-z0-9_-]{8,40}$`)
	secretLeakPattern   = regexp.MustCompile(`(?i)(ms_live_[A-Za-z0-9_-]+|bearer\s+[A-Za-z0-9._-]+)`)
	allowedErrorCodes   = map[string]struct{}{
		"INVALID_REQUEST":           {},
		"UNAUTHORIZED":              {},
		"INSUFFICIENT_FUNDS":        {},
		"PLATFORM_ACCESS_DISABLED":  {},
		"REQUEST_NOT_ALLOWED":       {},
		"NOT_FOUND":                 {},
		"GENERATION_NOT_COMPLETED":  {},
		"PAYLOAD_TOO_LARGE":         {},
		"TOO_MANY_REQUESTS":         {},
		"INTERNAL_ERROR":            {},
		"PLATFORM_UNAVAILABLE":      {},
		"CONTENT_FILTERED":          {},
		"EMPTY_OUTPUT":              {},
		"TIMEOUT":                   {},
		"INTERRUPTED":               {},
		"GENERATION_FAILED":         {},
		"GENERATION_CANCELED":       {},
		"GENERATION_DELETED":        {},
		"GENERATION_TIMEOUT":        {},
		"MCP_ERROR":                 {},
		"MCP_TOOL_ERROR":            {},
		"INVALID_UPSTREAM_RESPONSE": {},
		"EMPTY_UPSTREAM_RESPONSE":   {},
	}
)

type Client struct {
	baseURL    string
	httpClient *http.Client
}

const maxCachedProxyTransports = 64

var (
	transportPoolMu     sync.RWMutex
	directTransport     *http.Transport
	proxyTransportCache = make(map[string]*http.Transport)
)

func getDirectTransport() *http.Transport {
	transportPoolMu.RLock()
	tr := directTransport
	transportPoolMu.RUnlock()
	if tr != nil {
		return tr
	}
	transportPoolMu.Lock()
	defer transportPoolMu.Unlock()
	if directTransport == nil {
		directTransport = proxyutil.NewDirectTransport()
		disableHTTP2(directTransport)
	}
	return directTransport
}

// disableHTTP2 keeps pooled transports on HTTP/1.1 keep-alive (including TLS
// ALPN advertisement) so HTTPS servers never negotiate h2 and POST bodies are
// never buffered ahead of HTTP/2 flow-control credit or retried internally.
func disableHTTP2(tr *http.Transport) {
	if tr == nil {
		return
	}
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
}

func getProxyTransport(proxyURL string) (*http.Transport, error) {
	transportPoolMu.RLock()
	tr, ok := proxyTransportCache[proxyURL]
	transportPoolMu.RUnlock()
	if ok {
		return tr, nil
	}
	built, _, err := proxyutil.BuildHTTPTransport(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("build proxy transport: %w", err)
	}
	disableHTTP2(built)
	transportPoolMu.Lock()
	defer transportPoolMu.Unlock()
	if existing, ok := proxyTransportCache[proxyURL]; ok {
		built.CloseIdleConnections()
		return existing, nil
	}
	if len(proxyTransportCache) >= maxCachedProxyTransports {
		for k, old := range proxyTransportCache {
			old.CloseIdleConnections()
			delete(proxyTransportCache, k)
			break
		}
	}
	proxyTransportCache[proxyURL] = built
	return built, nil
}

// CloseIdleTransports closes idle connections across shared HTTP transports on plugin stop.
func CloseIdleTransports() {
	transportPoolMu.RLock()
	defer transportPoolMu.RUnlock()
	if directTransport != nil {
		directTransport.CloseIdleConnections()
	}
	for _, tr := range proxyTransportCache {
		tr.CloseIdleConnections()
	}
}

func NewClient(baseURL string, httpClient *http.Client) *Client {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: getDirectTransport(),
		}
	}
	c := *httpClient
	// Unconditionally enforce redirect refusal so caller-supplied http.Clients
	// cannot override the no-redirect security contract.
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return errors.New("redirects are not allowed for Juice API requests")
	}
	return &Client{
		baseURL:    base,
		httpClient: &c,
	}
}

func NewClientWithProxy(baseURL, proxyURL string) (*Client, error) {
	proxyURL, err := ValidateProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	if proxyURL == "" {
		return NewClient(baseURL, nil), nil
	}
	setting, err := proxyutil.Parse(proxyURL)
	if err != nil {
		return nil, errors.New("invalid proxy_url")
	}
	switch setting.Mode {
	case proxyutil.ModeDirect, proxyutil.ModeInherit:
		return NewClient(baseURL, nil), nil
	case proxyutil.ModeProxy:
		transport, err := getProxyTransport(proxyURL)
		if err != nil {
			return nil, err
		}
		return NewClient(baseURL, &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: transport,
		}), nil
	default:
		return nil, errors.New("unsupported proxy_url mode")
	}
}

func NewIdempotencyKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("cpajuice-%d", time.Now().UnixNano())
	}
	return "cpajuice-" + hex.EncodeToString(b[:])
}

type AccountAuth struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
}

type AccountLimits struct {
	RetentionDays    *int `json:"retention_days"`
	WaitTimeoutMaxMs int  `json:"wait_timeout_max_ms"`
	MaxActiveJobs    *int `json:"max_active_jobs"`
}

type AccountCredits struct {
	AvailableUSD          float64 `json:"available_usd"`
	BalanceUSD            float64 `json:"balance_usd"`
	HeldUSD               float64 `json:"held_usd"`
	InFlightDesigns       int     `json:"in_flight_designs"`
	EstimatedPerDesignUSD float64 `json:"estimated_per_design_usd"`
	DesignsLeft           int     `json:"designs_left"`
	BillingExempt         bool    `json:"billing_exempt"`
	BillingURL            string  `json:"billing_url"`
}

type rawAccountCredits struct {
	AvailableUSD          *float64 `json:"available_usd"`
	BalanceUSD            *float64 `json:"balance_usd"`
	HeldUSD               *float64 `json:"held_usd"`
	InFlightDesigns       *int     `json:"in_flight_designs"`
	EstimatedPerDesignUSD *float64 `json:"estimated_per_design_usd"`
	DesignsLeft           *int     `json:"designs_left"`
	BillingExempt         *bool    `json:"billing_exempt"`
	BillingURL            string   `json:"billing_url"`
}

type AccountSnapshot struct {
	Auth       AccountAuth    `json:"auth"`
	Enabled    bool           `json:"enabled"`
	ActiveJobs int            `json:"active_jobs"`
	Limits     AccountLimits  `json:"limits"`
	Credits    AccountCredits `json:"credits"`
}

type rawAccountSnapshot struct {
	Auth       *AccountAuth       `json:"auth"`
	Enabled    *bool              `json:"enabled"`
	ActiveJobs *int               `json:"active_jobs"`
	Limits     *AccountLimits     `json:"limits"`
	Credits    *rawAccountCredits `json:"credits"`
}

type ModelEntry struct {
	ID      string   `json:"id"`
	Object  string   `json:"object"`
	Default bool     `json:"default"`
	Name    string   `json:"name"`
	Aliases []string `json:"aliases"`
}

type ModelListResponse struct {
	Object string       `json:"object"`
	Data   []ModelEntry `json:"data"`
}

type CreateGenerationRequest struct {
	Prompt            string   `json:"prompt"`
	Model             string   `json:"model,omitempty"`
	Seed              *int     `json:"seed,omitempty"`
	ExternalReference string   `json:"external_reference,omitempty"`
	Images            []string `json:"images,omitempty"`
	ReferenceIDs      []string `json:"reference_ids,omitempty"`
	Count             int      `json:"count,omitempty"`
	Wait              string   `json:"wait,omitempty"`
	WaitTimeoutMs     int      `json:"wait_timeout_ms,omitempty"`
}

type GenerationUsage struct {
	PromptTokens     *int `json:"prompt_tokens,omitempty"`
	CompletionTokens *int `json:"completion_tokens,omitempty"`
	ImagesGenerated  *int `json:"images_generated,omitempty"`
}

type GenerationStagePage struct {
	Status       string  `json:"status"`
	FinishReason *string `json:"finish_reason,omitempty"`
}

type GenerationStages struct {
	Page *GenerationStagePage `json:"page,omitempty"`
}

type GenerationError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Generation struct {
	ID          string            `json:"id"`
	Object      string            `json:"object"`
	Status      string            `json:"status"`
	Model       string            `json:"model"`
	Title       *string           `json:"title,omitempty"`
	ShareURL    *string           `json:"share_url,omitempty"`
	Stages      *GenerationStages `json:"stages,omitempty"`
	Usage       *GenerationUsage  `json:"usage,omitempty"`
	Error       *GenerationError  `json:"error,omitempty"`
	CreatedAt   string            `json:"created_at,omitempty"`
	CompletedAt *string           `json:"completed_at,omitempty"`
}

type ErrorDetails struct {
	BalanceUSD            *float64 `json:"balance_usd,omitempty"`
	InFlightDesigns       *int     `json:"in_flight_designs,omitempty"`
	EstimatedPerDesignUSD *float64 `json:"estimated_per_design_usd,omitempty"`
	BillingURL            string   `json:"billing_url,omitempty"`
	ActiveJobs            *int     `json:"active_jobs,omitempty"`
	MaxActiveJobs         *int     `json:"max_active_jobs,omitempty"`
}

type APIError struct {
	HTTPStatus        int
	WireCode          string // exact unnormalized wire error code for routing classification
	Code              string // display-sanitized error code
	Message           string
	RequestID         string
	RetryAfterSeconds int
	Details           *ErrorDetails
}

func (e *APIError) Error() string {
	return e.PublicMessage()
}

func (e *APIError) PublicMessage() string {
	if e == nil {
		return ""
	}
	code := sanitizeErrorCode(e.Code)
	if code == "" && e.WireCode != "" {
		code = sanitizeErrorCode(e.WireCode)
	}
	msg := SanitizeMessage(e.Message)
	if msg == "" {
		msg = http.StatusText(e.HTTPStatus)
	}
	reqID := sanitizeRequestID(e.RequestID)
	var out string
	if reqID != "" {
		if code != "" {
			out = fmt.Sprintf("juice %s (%d, req %s): %s", code, e.HTTPStatus, reqID, msg)
		} else {
			out = fmt.Sprintf("juice error (%d, req %s): %s", e.HTTPStatus, reqID, msg)
		}
	} else if code != "" {
		out = fmt.Sprintf("juice %s (%d): %s", code, e.HTTPStatus, msg)
	} else {
		out = fmt.Sprintf("juice error (%d): %s", e.HTTPStatus, msg)
	}
	return SanitizeMessage(out)
}

func SanitizeMessage(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = secretLeakPattern.ReplaceAllString(s, "[redacted]")
	if len(s) > 240 {
		s = s[:240] + "..."
	}
	return s
}

func redactToken(s, token string) string {
	if token != "" {
		s = strings.ReplaceAll(s, token, "[redacted]")
	}
	return SanitizeMessage(s)
}

func sanitizeErrorCode(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if c == "" {
		return ""
	}
	if _, ok := allowedErrorCodes[c]; ok {
		return c
	}
	return "UPSTREAM_ERROR"
}

func sanitizeRequestID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" || !requestIDPattern.MatchString(id) {
		return ""
	}
	return id
}

func isValidGenerationStatus(status string) bool {
	switch status {
	case "pending", "processing", "completed", "failed", "canceled", "deleted":
		return true
	default:
		return false
	}
}

type apiErrorEnvelope struct {
	Error struct {
		Code      string        `json:"code"`
		Message   string        `json:"message"`
		RequestID string        `json:"request_id"`
		Details   *ErrorDetails `json:"details,omitempty"`
	} `json:"error"`
}

func (c *Client) GetAccount(ctx context.Context, apiKey string) (AccountSnapshot, error) {
	rpcBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "get_account",
			"arguments": map[string]any{},
		},
	}
	bodyBytes, err := json.Marshal(rpcBody)
	if err != nil {
		return AccountSnapshot{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/mcp", bytes.NewReader(bodyBytes))
	if err != nil {
		return AccountSnapshot{}, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return AccountSnapshot{}, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxJSONResponseBytes+1)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(limited)
		return AccountSnapshot{}, parseAPIError(resp.StatusCode, resp.Header, raw, apiKey)
	}

	var payload []byte
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		extracted, ok, readErr := readMatchingSSEJSONRPC(limited, 1)
		if readErr != nil {
			return AccountSnapshot{}, readErr
		}
		if !ok {
			return AccountSnapshot{}, errors.New("juice mcp SSE stream missing matching JSON-RPC 2.0 id=1 reply")
		}
		payload = extracted
	} else {
		raw, err := io.ReadAll(limited)
		if err != nil {
			return AccountSnapshot{}, err
		}
		if len(raw) > maxJSONResponseBytes {
			return AccountSnapshot{}, errors.New("juice mcp response exceeds 4 MiB limit")
		}
		payload = raw
	}

	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			Content           []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return AccountSnapshot{}, fmt.Errorf("decode juice mcp response: %w", err)
	}
	var idInt int
	if envelope.JSONRPC != "2.0" || json.Unmarshal(envelope.ID, &idInt) != nil || idInt != 1 {
		return AccountSnapshot{}, errors.New("juice mcp response has invalid jsonrpc version or mismatched id")
	}
	if envelope.Error != nil {
		return AccountSnapshot{}, &APIError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "MCP_ERROR",
			Message:    "juice mcp returned JSON-RPC error",
			RequestID:  resp.Header.Get("X-Request-Id"),
		}
	}
	if envelope.Result.IsError {
		return AccountSnapshot{}, &APIError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "MCP_TOOL_ERROR",
			Message:    "juice mcp get_account tool failed",
			RequestID:  resp.Header.Get("X-Request-Id"),
		}
	}

	var rawSnap rawAccountSnapshot
	decoded := false
	if len(envelope.Result.StructuredContent) > 0 && string(envelope.Result.StructuredContent) != "null" {
		if err := json.Unmarshal(envelope.Result.StructuredContent, &rawSnap); err != nil {
			return AccountSnapshot{}, fmt.Errorf("decode juice account structuredContent: %w", err)
		}
		decoded = true
	} else {
		for _, item := range envelope.Result.Content {
			if item.Type == "text" && strings.TrimSpace(item.Text) != "" {
				if err := json.Unmarshal([]byte(item.Text), &rawSnap); err != nil {
					return AccountSnapshot{}, fmt.Errorf("decode juice account content text: %w", err)
				}
				decoded = true
				break
			}
		}
	}
	if !decoded || rawSnap.Enabled == nil || rawSnap.Credits == nil ||
		rawSnap.Credits.AvailableUSD == nil || rawSnap.Credits.BalanceUSD == nil ||
		rawSnap.Credits.DesignsLeft == nil || rawSnap.Credits.BillingExempt == nil {
		return AccountSnapshot{}, errors.New("juice mcp get_account response missing required enabled/credits routing fields")
	}
	credits := AccountCredits{
		AvailableUSD:  *rawSnap.Credits.AvailableUSD,
		BalanceUSD:    *rawSnap.Credits.BalanceUSD,
		DesignsLeft:   *rawSnap.Credits.DesignsLeft,
		BillingExempt: *rawSnap.Credits.BillingExempt,
		BillingURL:    rawSnap.Credits.BillingURL,
	}
	if rawSnap.Credits.HeldUSD != nil {
		credits.HeldUSD = *rawSnap.Credits.HeldUSD
	}
	if rawSnap.Credits.InFlightDesigns != nil {
		credits.InFlightDesigns = *rawSnap.Credits.InFlightDesigns
	}
	if rawSnap.Credits.EstimatedPerDesignUSD != nil {
		credits.EstimatedPerDesignUSD = *rawSnap.Credits.EstimatedPerDesignUSD
	}

	snap := AccountSnapshot{
		Enabled: *rawSnap.Enabled,
		Credits: credits,
	}
	if rawSnap.Auth != nil {
		snap.Auth = *rawSnap.Auth
	}
	if rawSnap.ActiveJobs != nil {
		snap.ActiveJobs = *rawSnap.ActiveJobs
	}
	if rawSnap.Limits != nil {
		snap.Limits = *rawSnap.Limits
	}
	return snap, nil
}

func (c *Client) GetModels(ctx context.Context, apiKey string) ([]ModelEntry, error) {
	var out ModelListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/v1/models", apiKey, "", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *Client) CreateGeneration(ctx context.Context, apiKey string, reqBody CreateGenerationRequest, idempotencyKey string) (Generation, error) {
	return c.CreateGenerationWithCheck(ctx, apiKey, reqBody, idempotencyKey, nil)
}

// CreateGenerationWithCheck creates a generation, invoking canAttempt (when
// non-nil) immediately before each POST attempt so a credential disabled or
// rotated during retry backoff is never billed on a subsequent attempt.
func (c *Client) CreateGenerationWithCheck(ctx context.Context, apiKey string, reqBody CreateGenerationRequest, idempotencyKey string, canAttempt func() error) (Generation, error) {
	if ctx.Err() != nil {
		return Generation{}, ctx.Err()
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		idempotencyKey = NewIdempotencyKey()
	}
	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return Generation{}, err
	}
	if len(encoded) > maxJuiceRequestBytes {
		return Generation{}, &APIError{
			HTTPStatus: http.StatusRequestEntityTooLarge,
			WireCode:   "PAYLOAD_TOO_LARGE",
			Code:       "PAYLOAD_TOO_LARGE",
			Message:    "serialized Juice request exceeds 32 MiB limit",
		}
	}

	var lastErr error
	ambiguous := false
	for attempt := 0; attempt <= maxCreateRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(attempt) * time.Second
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				if ambiguous {
					return Generation{}, &AmbiguousCreateError{Cause: ctx.Err()}
				}
				return Generation{}, ctx.Err()
			case <-timer.C:
			}
		}
		attemptCtx := ctx
		var cancelAttempt context.CancelFunc
		var guardErr atomic.Pointer[error]
		var wroteBody atomic.Bool
		bodyGuard := func() error {
			// Guard enforcement runs strictly BEFORE headers via GetConn + GotConn
			// (which closes info.Conn synchronously); bodyGuard only records that
			// Go reached body serialization for ambiguity accounting.
			wroteBody.Store(true)
			return nil
		}
		if canAttempt != nil {
			if checkErr := canAttempt(); checkErr != nil {
				if ambiguous {
					return Generation{}, &AmbiguousCreateError{Cause: checkErr}
				}
				return Generation{}, checkErr
			}
			attemptCtx, cancelAttempt = context.WithCancel(ctx)
			trace := &httptrace.ClientTrace{
				GetConn: func(string) {
					if err := canAttempt(); err != nil {
						guardErr.CompareAndSwap(nil, &err)
						cancelAttempt()
					}
				},
				GotConn: func(info httptrace.GotConnInfo) {
					if err := canAttempt(); err != nil {
						guardErr.CompareAndSwap(nil, &err)
						// Close the connection synchronously before roundTrip can queue
						// any request headers (including Authorization) on the socket.
						if info.Conn != nil {
							_ = info.Conn.Close()
						}
						cancelAttempt()
					}
				},
			}
			attemptCtx = httptrace.WithClientTrace(attemptCtx, trace)
		}

		raw, reqID, err := c.doRawBytesGuarded(attemptCtx, http.MethodPost, "/v1/generations", apiKey, idempotencyKey, encoded, bodyGuard)
		if cancelAttempt != nil {
			cancelAttempt()
		}
		if gErr := guardErr.Load(); gErr != nil && err != nil {
			if ambiguous || wroteBody.Load() {
				return Generation{}, &AmbiguousCreateError{Cause: *gErr}
			}
			return Generation{}, *gErr
		}
		if err == nil {
			var idProbe struct {
				ID    string `json:"id"`
				Model string `json:"model"`
			}
			_ = json.Unmarshal(raw, &idProbe)
			if !generationIDPattern.MatchString(idProbe.ID) {
				return Generation{}, &AmbiguousCreateError{
					Cause: &APIError{
						HTTPStatus: http.StatusBadGateway,
						Code:       "INVALID_UPSTREAM_RESPONSE",
						Message:    "juice create generation response missing valid id",
						RequestID:  reqID,
					},
				}
			}
			var out Generation
			if json.Unmarshal(raw, &out) != nil {
				out = Generation{
					ID:     idProbe.ID,
					Model:  idProbe.Model,
					Status: "pending",
				}
			}
			out.ID = idProbe.ID
			if !isValidGenerationStatus(out.Status) {
				out.Status = "pending"
			}
			return out, nil
		}

		lastErr = err
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			if ambiguous || wroteBody.Load() {
				return Generation{}, &AmbiguousCreateError{Cause: err}
			}
			return Generation{}, err
		}
		if isRetryableCreateError(err) {
			if wroteBody.Load() {
				ambiguous = true
			}
			continue
		}
		if ambiguous {
			return Generation{}, &AmbiguousCreateError{Cause: err}
		}
		return Generation{}, err
	}
	if ambiguous {
		return Generation{}, &AmbiguousCreateError{Cause: lastErr}
	}
	return Generation{}, lastErr
}

func isRetryableCreateError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.HTTPStatus == http.StatusInternalServerError ||
			apiErr.HTTPStatus == http.StatusBadGateway ||
			apiErr.HTTPStatus == http.StatusServiceUnavailable ||
			apiErr.HTTPStatus == http.StatusGatewayTimeout
	}
	return true
}

func (c *Client) GetGeneration(ctx context.Context, apiKey, id string) (Generation, error) {
	if !generationIDPattern.MatchString(id) {
		return Generation{}, fmt.Errorf("invalid generation id %q", id)
	}
	var out Generation
	if err := c.doJSON(ctx, http.MethodGet, "/v1/generations/"+url.PathEscape(id), apiKey, "", nil, &out); err != nil {
		return Generation{}, err
	}
	if out.ID != id {
		return Generation{}, &APIError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "INVALID_UPSTREAM_RESPONSE",
			Message:    "juice generation poll response id did not match requested id",
		}
	}
	if !isValidGenerationStatus(out.Status) {
		return Generation{}, &APIError{
			HTTPStatus: http.StatusBadGateway,
			Code:       "INVALID_UPSTREAM_RESPONSE",
			Message:    "juice generation poll response returned unknown status",
		}
	}
	return out, nil
}

func (c *Client) GetGenerationHTML(ctx context.Context, apiKey, id string) (string, error) {
	if !generationIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid generation id %q", id)
	}

	var lastErr error
	for attempt := 0; attempt <= maxHTMLRetries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Duration(attempt) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", ctx.Err()
			case <-timer.C:
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/generations/"+url.PathEscape(id)+"/html", nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Accept", "text/html, */*;q=0.8")
		req.Header.Set("User-Agent", userAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			mediaType, _, parseErr := mime.ParseMediaType(strings.TrimSpace(resp.Header.Get("Content-Type")))
			if parseErr != nil || !strings.EqualFold(mediaType, "text/html") {
				resp.Body.Close()
				return "", &APIError{
					HTTPStatus: http.StatusBadGateway,
					Code:       "INVALID_UPSTREAM_RESPONSE",
					Message:    "juice html endpoint missing or non-HTML content type",
					RequestID:  resp.Header.Get("X-Request-Id"),
				}
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTMLResponseBytes+1))
			resp.Body.Close()
			if readErr != nil {
				lastErr = readErr
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				continue
			}
			if len(raw) > maxHTMLResponseBytes {
				return "", &APIError{
					HTTPStatus: http.StatusBadGateway,
					Code:       "INVALID_UPSTREAM_RESPONSE",
					Message:    "juice html response exceeds 32 MiB limit",
				}
			}
			html := string(raw)
			if strings.TrimSpace(html) == "" {
				return "", &APIError{
					HTTPStatus: http.StatusBadGateway,
					Code:       "EMPTY_UPSTREAM_RESPONSE",
					Message:    "juice returned an empty HTML page",
					RequestID:  resp.Header.Get("X-Request-Id"),
				}
			}
			return html, nil
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponseBytes+1))
		resp.Body.Close()
		apiErr := parseAPIError(resp.StatusCode, resp.Header, raw, apiKey)
		lastErr = apiErr
		if resp.StatusCode != http.StatusInternalServerError && resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusServiceUnavailable && resp.StatusCode != http.StatusGatewayTimeout {
			return "", apiErr
		}
	}
	return "", lastErr
}

func (c *Client) CancelGeneration(ctx context.Context, apiKey, id string) (Generation, error) {
	if !generationIDPattern.MatchString(id) {
		return Generation{}, fmt.Errorf("invalid generation id %q", id)
	}
	var out Generation
	err := c.doJSON(ctx, http.MethodPost, "/v1/generations/"+url.PathEscape(id)+"/cancel", apiKey, "", nil, &out)
	return out, err
}

// CancelBestEffort attempts to cancel an in-flight generation and reports
// whether Juice confirmed the job is in a terminal state (2xx with matching
// job ID and terminal status, or 404/409).
func (c *Client) CancelBestEffort(apiKey, id string) bool {
	if id == "" || apiKey == "" || !generationIDPattern.MatchString(id) {
		return false
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), cancelHTTPTimeout)
	defer cancel()
	gen, err := c.CancelGeneration(cancelCtx, apiKey, id)
	if err == nil {
		if gen.ID != id {
			return false
		}
		switch gen.Status {
		case "canceled", "cancelled", "completed", "failed":
			return true
		default:
			return false
		}
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && (apiErr.HTTPStatus == http.StatusNotFound || apiErr.HTTPStatus == http.StatusConflict) {
		return true
	}
	return false
}

func (c *Client) WaitForGeneration(
	ctx context.Context,
	apiKey string,
	gen Generation,
	pollInterval time.Duration,
	maxWait time.Duration,
	onPoll func(),
) (Generation, error) {
	if pollInterval <= 0 {
		pollInterval = 3 * time.Second
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		if maxWait <= 0 {
			maxWait = 15 * time.Minute
		}
		deadline = time.Now().Add(maxWait)
	}
	current := gen
	consecutiveTransient := 0
	cancelAndWrap := func(cause error) error {
		if !c.CancelBestEffort(apiKey, current.ID) {
			return &UncertainJobStateError{Cause: cause}
		}
		return cause
	}

	for {
		switch current.Status {
		case "completed":
			return current, nil
		case "failed":
			msg := "juice generation failed"
			code := "GENERATION_FAILED"
			if current.Error != nil {
				if current.Error.Message != "" {
					msg = redactToken(current.Error.Message, apiKey)
				}
				if current.Error.Code != "" {
					code = sanitizeErrorCode(current.Error.Code)
				}
			}
			return current, &APIError{
				HTTPStatus: http.StatusBadGateway,
				Code:       code,
				Message:    msg,
			}
		case "canceled":
			return current, &APIError{
				HTTPStatus: http.StatusConflict,
				Code:       "GENERATION_CANCELED",
				Message:    "juice generation was canceled",
			}
		case "deleted":
			return current, &APIError{
				HTTPStatus: http.StatusGone,
				Code:       "GENERATION_DELETED",
				Message:    "juice generation was deleted before completion",
			}
		case "pending", "processing":
		default:
			return current, cancelAndWrap(&APIError{
				HTTPStatus: http.StatusBadGateway,
				Code:       "INVALID_UPSTREAM_RESPONSE",
				Message:    "juice generation returned unknown status",
			})
		}

		if time.Now().After(deadline) {
			return current, cancelAndWrap(&APIError{
				HTTPStatus: http.StatusGatewayTimeout,
				Code:       "GENERATION_TIMEOUT",
				Message:    "timed out waiting for juice generation to complete",
			})
		}

		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return current, cancelAndWrap(ctx.Err())
		case <-timer.C:
		}

		if onPoll != nil {
			onPoll()
			if ctx.Err() != nil {
				return current, cancelAndWrap(ctx.Err())
			}
		}

		attemptCtx, attemptCancel := context.WithTimeout(ctx, pollAttemptTimeout)
		next, err := c.GetGeneration(attemptCtx, apiKey, current.ID)
		attemptCancel()
		if err != nil {
			if ctx.Err() != nil {
				return current, cancelAndWrap(ctx.Err())
			}
			// Retry per-attempt poll timeouts until the shared overall deadline expires.
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			if isRetryablePollError(err) && consecutiveTransient < maxPollTransientError {
				consecutiveTransient++
				continue
			}
			return current, cancelAndWrap(err)
		}
		consecutiveTransient = 0
		current = next
	}
}

func isRetryablePollError(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.HTTPStatus == http.StatusInternalServerError ||
			apiErr.HTTPStatus == http.StatusBadGateway ||
			apiErr.HTTPStatus == http.StatusServiceUnavailable ||
			apiErr.HTTPStatus == http.StatusGatewayTimeout
	}
	return true
}

func (c *Client) doJSON(ctx context.Context, method, path, apiKey, idempotencyKey string, reqBody any, dst any) error {
	var encoded []byte
	if reqBody != nil {
		var err error
		encoded, err = json.Marshal(reqBody)
		if err != nil {
			return err
		}
	}
	raw, reqID, err := c.doRawBytes(ctx, method, path, apiKey, idempotencyKey, encoded)
	if err != nil {
		return err
	}
	if dst != nil {
		if len(bytes.TrimSpace(raw)) == 0 {
			return &APIError{
				HTTPStatus: http.StatusBadGateway,
				Code:       "EMPTY_UPSTREAM_RESPONSE",
				Message:    "juice returned an empty JSON body",
				RequestID:  reqID,
			}
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode juice api response: %w", err)
		}
	}
	return nil
}

type guardedBodyReader struct {
	r       *bytes.Reader
	check   func() error
	checked bool
}

func (g *guardedBodyReader) Read(p []byte) (int, error) {
	if !g.checked {
		g.checked = true
		if g.check != nil {
			if err := g.check(); err != nil {
				return 0, err
			}
		}
	}
	return g.r.Read(p)
}

func (c *Client) doRawBytes(ctx context.Context, method, path, apiKey, idempotencyKey string, encoded []byte) ([]byte, string, error) {
	return c.doRawBytesGuarded(ctx, method, path, apiKey, idempotencyKey, encoded, nil)
}

func (c *Client) doRawBytesGuarded(ctx context.Context, method, path, apiKey, idempotencyKey string, encoded []byte, beforeBody func() error) ([]byte, string, error) {
	var reader io.Reader
	if len(encoded) > 0 {
		if beforeBody != nil {
			reader = &guardedBodyReader{r: bytes.NewReader(encoded), check: beforeBody}
		} else {
			reader = bytes.NewReader(encoded)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, "", err
	}
	if len(encoded) > 0 {
		req.ContentLength = int64(len(encoded))
	}
	// Disable transparent net/http retries so every POST attempt passes through
	// our explicit retry loop and pre-attempt credential/enabled eligibility check.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if len(encoded) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		req.Header.Set("Idempotency-Key", strings.TrimSpace(idempotencyKey))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponseBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxJSONResponseBytes {
		return nil, "", errors.New("juice api response exceeds 4 MiB limit")
	}
	reqID := sanitizeRequestID(resp.Header.Get("X-Request-Id"))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, reqID, parseAPIError(resp.StatusCode, resp.Header, raw, apiKey)
	}
	return raw, reqID, nil
}

func parseAPIError(status int, headers http.Header, raw []byte, apiKey string) *APIError {
	apiErr := &APIError{
		HTTPStatus:        status,
		RequestID:         sanitizeRequestID(headers.Get("X-Request-Id")),
		RetryAfterSeconds: parseRetryAfter(headers.Get("Retry-After")),
	}
	var env apiErrorEnvelope
	if json.Unmarshal(raw, &env) == nil && (env.Error.Code != "" || env.Error.Message != "") {
		// Keep exact unnormalized wire code for routing checks; sanitize separately for display.
		apiErr.WireCode = env.Error.Code
		apiErr.Code = sanitizeErrorCode(env.Error.Code)
		apiErr.Message = redactToken(env.Error.Message, apiKey)
		if rid := sanitizeRequestID(env.Error.RequestID); rid != "" {
			apiErr.RequestID = rid
		}
		apiErr.Details = env.Error.Details
	}
	if apiErr.Message == "" {
		apiErr.Message = http.StatusText(status)
	}
	return apiErr
}

func parseRetryAfter(val string) int {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return clampRetryAfter(secs, 0)
	}
	if t, err := http.ParseTime(val); err == nil {
		diff := int(time.Until(t).Seconds())
		if diff > 0 {
			return clampRetryAfter(diff, 0)
		}
	}
	return 0
}

func readMatchingSSEJSONRPC(r io.Reader, targetID int) ([]byte, bool, error) {
	reader := bufio.NewReader(r)
	var eventBuf bytes.Buffer
	flush := func() ([]byte, bool) {
		if eventBuf.Len() == 0 {
			return nil, false
		}
		data := append([]byte(nil), eventBuf.Bytes()...)
		eventBuf.Reset()
		var probe struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
		}
		if json.Unmarshal(data, &probe) != nil || probe.JSONRPC != "2.0" {
			return nil, false
		}
		var idInt int
		if json.Unmarshal(probe.ID, &idInt) == nil && idInt == targetID {
			return data, true
		}
		return nil, false
	}

	for {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if matched, ok := flush(); ok {
				return matched, true, nil
			}
		} else if strings.HasPrefix(trimmed, "data:") {
			if eventBuf.Len() > 0 {
				eventBuf.WriteByte('\n')
			}
			eventBuf.WriteString(strings.TrimSpace(strings.TrimPrefix(trimmed, "data:")))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if matched, ok := flush(); ok {
					return matched, true, nil
				}
				return nil, false, nil
			}
			return nil, false, err
		}
	}
}
