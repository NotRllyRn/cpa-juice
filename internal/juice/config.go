package juice

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultBaseURL                  = "https://api.tryjuice.ai"
	DefaultRoutingStrategy          = "drain_lowest"
	DefaultPollIntervalSeconds      = 3
	DefaultWaitTimeoutMs            = 55000
	DefaultMaxWaitSeconds           = 900
	DefaultQuotaCacheSeconds        = 60
	DefaultExhaustedCooldownSeconds = 3600
	DefaultHeldCooldownSeconds      = 30
)

var (
	ErrInvalidConfig = errors.New("invalid cpa-juice configuration")
)

type Config struct {
	Enabled                  bool   `yaml:"enabled"`
	Priority                 int    `yaml:"priority"` // CPA-injected runtime plugin priority
	Store                    any    `yaml:"store"`    // CPA-owned plugin store metadata block
	BaseURL                  string `yaml:"base_url"`
	ProxyURL                 string `yaml:"proxy_url"`
	RoutingStrategy          string `yaml:"routing_strategy"`
	PollIntervalSeconds      int    `yaml:"poll_interval_seconds"`
	WaitTimeoutMs            int    `yaml:"wait_timeout_ms"`
	MaxWaitSeconds           int    `yaml:"max_wait_seconds"`
	QuotaCacheSeconds        int    `yaml:"quota_cache_seconds"`
	ExhaustedCooldownSeconds int    `yaml:"exhausted_cooldown_seconds"`
	HeldCooldownSeconds      int    `yaml:"held_cooldown_seconds"`
	// GlobalProxyURL is inherited from CPA's top-level proxy-url setting when present.
	GlobalProxyURL string `yaml:"-"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:                  true,
		BaseURL:                  DefaultBaseURL,
		RoutingStrategy:          DefaultRoutingStrategy,
		PollIntervalSeconds:      DefaultPollIntervalSeconds,
		WaitTimeoutMs:            DefaultWaitTimeoutMs,
		MaxWaitSeconds:           DefaultMaxWaitSeconds,
		QuotaCacheSeconds:        DefaultQuotaCacheSeconds,
		ExhaustedCooldownSeconds: DefaultExhaustedCooldownSeconds,
		HeldCooldownSeconds:      DefaultHeldCooldownSeconds,
	}
}

func (c Config) PollInterval() time.Duration {
	return time.Duration(c.PollIntervalSeconds) * time.Second
}

func (c Config) MaxWait() time.Duration {
	return time.Duration(c.MaxWaitSeconds) * time.Second
}

func (c Config) QuotaCacheTTL() time.Duration {
	return time.Duration(c.QuotaCacheSeconds) * time.Second
}

func (c Config) ExhaustedCooldown() time.Duration {
	return time.Duration(c.ExhaustedCooldownSeconds) * time.Second
}

func (c Config) HeldCooldown() time.Duration {
	return time.Duration(c.HeldCooldownSeconds) * time.Second
}

// ParseConfig strictly parses either a plugin-scoped YAML block (including
// CPA-owned `enabled`, `priority`, and `store` fields) or a full CPA root YAML
// containing `plugins.configs.cpa-juice` / `plugins.configs.juice`.
func ParseConfig(raw []byte) (Config, error) {
	cfg := DefaultConfig()
	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, nil
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, fmt.Errorf("%w: unexpected trailing YAML document", ErrInvalidConfig)
	}

	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return cfg, nil
	}
	top := root.Content[0]
	if top.Kind == yaml.ScalarNode && top.Tag == "!!null" {
		return cfg, nil
	}
	if top.Kind != yaml.MappingNode {
		return Config{}, fmt.Errorf("%w: root config must be a YAML mapping", ErrInvalidConfig)
	}

	sectionNode, isFullCPA, err := extractPluginNode(top)
	if err != nil {
		return Config{}, err
	}
	if isFullCPA {
		if proxyNode, ok := mappingLookup(top, "proxy-url"); ok && proxyNode.Kind == yaml.ScalarNode && proxyNode.Tag != "!!null" {
			p := strings.TrimSpace(proxyNode.Value)
			if p != "" {
				if _, err := ValidateProxyURL(p); err == nil {
					cfg.GlobalProxyURL = p
				}
			}
		}
	}
	if sectionNode != nil {
		if err := decodeStrictConfigNode(sectionNode, &cfg); err != nil {
			return Config{}, err
		}
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func extractPluginNode(top *yaml.Node) (*yaml.Node, bool, error) {
	if pluginsNode, ok := mappingLookup(top, "plugins"); ok {
		if pluginsNode.Kind == yaml.ScalarNode && pluginsNode.Tag == "!!null" {
			return nil, true, nil
		}
		if pluginsNode.Kind != yaml.MappingNode {
			return nil, true, fmt.Errorf("%w: plugins must be a YAML mapping", ErrInvalidConfig)
		}
		configsNode, hasConfigs := mappingLookup(pluginsNode, "configs")
		if !hasConfigs || (configsNode.Kind == yaml.ScalarNode && configsNode.Tag == "!!null") {
			return nil, true, nil
		}
		if configsNode.Kind != yaml.MappingNode {
			return nil, true, fmt.Errorf("%w: plugins.configs must be a YAML mapping", ErrInvalidConfig)
		}
		for _, key := range []string{"cpa-juice", "juice"} {
			if valNode, ok := mappingLookup(configsNode, key); ok {
				if valNode.Kind != yaml.MappingNode {
					return nil, true, fmt.Errorf("%w: plugins.configs.%s must be a YAML mapping", ErrInvalidConfig, key)
				}
				return valNode, true, nil
			}
		}
		return nil, true, nil
	}

	// Only treat as full CPA root config when unambiguous CPA root keys are present.
	for _, cpaKey := range []string{"remote-management", "auth-dir", "api-keys"} {
		if _, ok := mappingLookup(top, cpaKey); ok {
			return nil, true, nil
		}
	}
	return top, false, nil
}

func decodeStrictConfigNode(node *yaml.Node, cfg *Config) error {
	raw, err := yaml.Marshal(node)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return nil
}

func mappingLookup(m *yaml.Node, key string) (*yaml.Node, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], true
		}
	}
	return nil, false
}

func (c *Config) Validate() error {
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%w: invalid base_url", ErrInvalidConfig)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return fmt.Errorf("%w: non-loopback base_url must use https", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: base_url must use https", ErrInvalidConfig)
	}

	if strings.TrimSpace(c.ProxyURL) != "" {
		p, err := ValidateProxyURL(c.ProxyURL)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		c.ProxyURL = p
	}

	c.RoutingStrategy = strings.ToLower(strings.TrimSpace(c.RoutingStrategy))
	if c.RoutingStrategy == "" {
		c.RoutingStrategy = DefaultRoutingStrategy
	}
	switch c.RoutingStrategy {
	case "drain_lowest", "highest_balance", "round_robin":
	default:
		return fmt.Errorf("%w: unsupported routing_strategy %q", ErrInvalidConfig, c.RoutingStrategy)
	}

	if c.PollIntervalSeconds < 1 || c.PollIntervalSeconds > 30 {
		return fmt.Errorf("%w: poll_interval_seconds must be 1..30", ErrInvalidConfig)
	}
	if c.WaitTimeoutMs < 1000 || c.WaitTimeoutMs > 60000 {
		return fmt.Errorf("%w: wait_timeout_ms must be 1000..60000", ErrInvalidConfig)
	}
	if c.MaxWaitSeconds < 30 || c.MaxWaitSeconds > 3600 {
		return fmt.Errorf("%w: max_wait_seconds must be 30..3600", ErrInvalidConfig)
	}
	if c.QuotaCacheSeconds < 5 || c.QuotaCacheSeconds > 3600 {
		return fmt.Errorf("%w: quota_cache_seconds must be 5..3600", ErrInvalidConfig)
	}
	if c.ExhaustedCooldownSeconds < 30 || c.ExhaustedCooldownSeconds > 86400 {
		return fmt.Errorf("%w: exhausted_cooldown_seconds must be 30..86400", ErrInvalidConfig)
	}
	if c.HeldCooldownSeconds < 5 || c.HeldCooldownSeconds > 600 {
		return fmt.Errorf("%w: held_cooldown_seconds must be 5..600", ErrInvalidConfig)
	}
	return nil
}
