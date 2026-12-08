package juice

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	apiKeyAliases := 0
	for k := range envelope {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "api_key" || lk == "api-key" || lk == "apikey" {
			apiKeyAliases++
		}
	}
	if apiKeyAliases > 1 {
		return StoredAuth{}, true, errors.New("juice auth JSON must not contain duplicate api_key fields")
	}
	var auth StoredAuth
	if err := json.Unmarshal(raw, &auth); err != nil {
		return StoredAuth{}, true, fmt.Errorf("invalid juice auth JSON: %w", err)
	}
	key, err := ValidateAPIKey(auth.APIKey)
	if err != nil {
		return StoredAuth{}, true, err
	}
	proxyURL, err := ValidateProxyURL(auth.ProxyURL)
	if err != nil {
		return StoredAuth{}, true, err
	}
	auth.Type = ProviderID
	auth.APIKey = key
	auth.Label = strings.TrimSpace(auth.Label)
	auth.ProxyURL = proxyURL
	return auth, true, nil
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
