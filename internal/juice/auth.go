package juice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/proxyutil"
)

const ProviderID = "juice"

// TryJuice Platform API keys follow the documented ms_live_<token> format.
var apiKeyPattern = regexp.MustCompile(`^ms_live_[A-Za-z0-9_-]{8,240}$`)

type StoredAuth struct {
	Type     string `json:"type"`
	APIKey   string `json:"api_key"`
	Label    string `json:"label,omitempty"`
	ProxyURL string `json:"proxy_url,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

func ValidateAPIKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("api_key is required")
	}
	if !apiKeyPattern.MatchString(key) {
		return "", errors.New("api_key must match documented TryJuice format (ms_live_...)")
	}
	return key, nil
}

func ValidateProxyURL(proxyURL string) (string, error) {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return "", nil
	}
	setting, err := proxyutil.Parse(proxyURL)
	if err != nil {
		return "", errors.New("invalid proxy_url")
	}
	switch setting.Mode {
	case proxyutil.ModeDirect, proxyutil.ModeInherit:
		return proxyURL, nil
	case proxyutil.ModeProxy:
		if setting.URL == nil {
			return "", errors.New("invalid proxy_url")
		}
		switch strings.ToLower(setting.URL.Scheme) {
		case "http", "https", "socks5", "socks5h":
			return proxyURL, nil
		default:
			return "", errors.New("proxy_url scheme must be http, https, socks5, or socks5h")
		}
	default:
		return "", errors.New("unsupported proxy_url")
	}
}

func KeyFingerprint(apiKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(apiKey)))
	return hex.EncodeToString(sum[:8])
}

func SanitizeKeyPrefix(key string) string {
	key = strings.TrimSpace(key)
	if len(key) <= 12 {
		if len(key) <= 4 {
			return "****"
		}
		return key[:4] + "..."
	}
	return key[:12] + "..."
}

// countTopLevelAPIKeyFields streams top-level JSON object keys so exact
// duplicate keys (e.g. {"api_key":"ms_live_...","api_key":null}) and case/alias
// duplicates ("API_KEY", "api-key", "apikey") are all detected before map collapse.
func countTopLevelAPIKeyFields(raw []byte) (int, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return 0, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return 0, errors.New("expected JSON object")
	}
	count := 0
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return 0, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return 0, errors.New("expected string key")
		}
		lk := strings.ToLower(strings.TrimSpace(key))
		if lk == "api_key" || lk == "api-key" || lk == "apikey" {
			count++
		}
		var discard json.RawMessage
		if err := dec.Decode(&discard); err != nil && err != io.EOF {
			return 0, err
		}
	}
	return count, nil
}

func ParseStoredAuth(raw []byte) (StoredAuth, bool, error) {
	if len(raw) == 0 {
		return StoredAuth{}, false, nil
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return StoredAuth{}, false, nil
	}
	rawType, hasType := envelope["type"]
	if !hasType {
		return StoredAuth{}, false, nil
	}
	var authType string
	if err := json.Unmarshal(rawType, &authType); err != nil {
		return StoredAuth{}, false, nil
	}
	if !strings.EqualFold(strings.TrimSpace(authType), ProviderID) {
		return StoredAuth{}, false, nil
	}
	apiKeyAliases, err := countTopLevelAPIKeyFields(raw)
	if err != nil {
		return StoredAuth{}, true, fmt.Errorf("invalid juice auth JSON: %w", err)
	}
	if apiKeyAliases > 1 {
		return StoredAuth{}, true, errors.New("juice auth JSON must not contain duplicate api_key fields")
	}
	// Decode and validate api_key independently first so subsequent field errors
	// (malformed label, disabled, or proxy_url) still preserve the validated key
	// for fingerprint-scoped duplicate/proxy scans.
	rawAPIKey, hasAPIKey := envelope["api_key"]
	if !hasAPIKey {
		return StoredAuth{}, true, errors.New("api_key is required")
	}
	var rawKeyStr string
	if err := json.Unmarshal(rawAPIKey, &rawKeyStr); err != nil {
		return StoredAuth{}, true, fmt.Errorf("invalid api_key in juice auth JSON: %w", err)
	}
	key, err := ValidateAPIKey(rawKeyStr)
	if err != nil {
		return StoredAuth{}, true, err
	}
	partial := StoredAuth{
		Type:   ProviderID,
		APIKey: key,
	}
	if rawLabel, hasLabel := envelope["label"]; hasLabel && string(bytes.TrimSpace(rawLabel)) != "null" {
		var labelStr string
		if err := json.Unmarshal(rawLabel, &labelStr); err != nil {
			return partial, true, fmt.Errorf("invalid label in juice auth JSON: %w", err)
		}
		partial.Label = strings.TrimSpace(labelStr)
	}
	if rawDisabled, hasDisabled := envelope["disabled"]; hasDisabled && string(bytes.TrimSpace(rawDisabled)) != "null" {
		var disabledVal bool
		if err := json.Unmarshal(rawDisabled, &disabledVal); err != nil {
			return partial, true, fmt.Errorf("invalid disabled flag in juice auth JSON: %w", err)
		}
		partial.Disabled = disabledVal
	}
	var rawProxy string
	if rawVal, hasCanonicalProxy := envelope["proxy_url"]; hasCanonicalProxy {
		if err := json.Unmarshal(rawVal, &rawProxy); err != nil {
			return partial, true, fmt.Errorf("invalid proxy_url in juice auth JSON: %w", err)
		}
	} else if rawLegacy, hasLegacyProxy := envelope["proxy-url"]; hasLegacyProxy {
		if err := json.Unmarshal(rawLegacy, &rawProxy); err != nil {
			return partial, true, fmt.Errorf("invalid proxy-url in juice auth JSON: %w", err)
		}
	}
	proxyURL, err := ValidateProxyURL(strings.TrimSpace(rawProxy))
	if err != nil {
		return partial, true, err
	}
	partial.ProxyURL = proxyURL
	return partial, true, nil
}

// ExtractAPIKey strictly requires type == "juice" and a valid ms_live_... key so
// foreign provider credentials can never be sent to TryJuice endpoints.
func ExtractAPIKey(storageJSON []byte) (string, string, error) {
	auth, matched, err := ParseStoredAuth(storageJSON)
	if err != nil {
		return "", "", err
	}
	if !matched {
		return "", "", fmt.Errorf("credential is not a juice auth record")
	}
	return auth.APIKey, auth.ProxyURL, nil
}

func AuthFileName(keyID, apiKey string) string {
	idSlug := sanitizeSlug(keyID, 24)
	if idSlug == "" {
		idSlug = KeyFingerprint(apiKey)
	}
	return filepath.Base("juice-" + idSlug + ".json")
}

func sanitizeSlug(s string, maxLen int) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-_")
	if len(slug) > maxLen {
		slug = slug[:maxLen]
		slug = strings.TrimRight(slug, "-_")
	}
	return slug
}
