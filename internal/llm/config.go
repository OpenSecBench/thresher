package llm

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

type ProviderConfig struct {
	Type        string   `yaml:"type" json:"type"`
	Model       string   `yaml:"model" json:"model"`
	APIKeyEnv   string   `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
	Endpoint    string   `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Region      string   `yaml:"region,omitempty" json:"region,omitempty"`
	AWSProfile  string   `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
	AllowLocal  bool     `yaml:"allow_local,omitempty" json:"allow_local,omitempty"`
	Temperature *float64 `yaml:"temperature,omitempty" json:"temperature,omitempty"`
	Seed        *int     `yaml:"seed,omitempty" json:"seed,omitempty"`
	TopP        *float64 `yaml:"top_p,omitempty" json:"top_p,omitempty"`
}

func (c *ProviderConfig) Validate() error {
	switch c.Type {
	case "anthropic", "openai", "ollama", "bedrock":
	default:
		return fmt.Errorf("unknown provider type: %q (must be anthropic, openai, ollama, or bedrock)", c.Type)
	}
	if c.Model == "" {
		return fmt.Errorf("provider model is required")
	}
	if (c.Type == "anthropic" || c.Type == "openai") && c.APIKeyEnv == "" {
		return fmt.Errorf("api_key_env is required for %s providers", c.Type)
	}
	if c.Endpoint != "" && !c.AllowLocal && c.Type != "ollama" {
		if err := ValidateEndpointURL(c.Endpoint); err != nil {
			return fmt.Errorf("endpoint: %w", err)
		}
	}
	return nil
}

func ValidateEndpointURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("endpoint must use http or https scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("endpoint URL has no host")
	}
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("endpoint must not target localhost")
	}

	ips, err := net.LookupHost(host)
	if err != nil {
		return fmt.Errorf("endpoint DNS lookup failed for %q: %w", host, err)
	}
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return fmt.Errorf("endpoint resolves to non-public address %s", ipStr)
		}
		if ip.Equal(net.IPv4(169, 254, 169, 254)) {
			return fmt.Errorf("endpoint resolves to cloud metadata address")
		}
	}
	return nil
}

type PromptConfig struct {
	System     string   `yaml:"system,omitempty" json:"system,omitempty"`
	SystemFile string   `yaml:"system_file,omitempty" json:"system_file,omitempty"`
	User       string   `yaml:"user,omitempty" json:"user,omitempty"`
	UserFile   string   `yaml:"user_file,omitempty" json:"user_file,omitempty"`
	Focus      []string `yaml:"focus,omitempty" json:"focus,omitempty"`
}

func (c *PromptConfig) Validate() error {
	if c.System != "" && c.SystemFile != "" {
		return fmt.Errorf("system and system_file are mutually exclusive")
	}
	if c.System == "" && c.SystemFile == "" {
		return fmt.Errorf("either system or system_file is required")
	}
	return nil
}

type ToolsConfig struct {
	Builtins []string          `yaml:"builtins,omitempty" json:"builtins,omitempty"`
	Custom   []CustomToolDef   `yaml:"custom,omitempty" json:"custom,omitempty"`
}

type CustomToolDef struct {
	Name        string         `yaml:"name" json:"name"`
	Command     string         `yaml:"command" json:"command"`
	Description string         `yaml:"description" json:"description"`
	Parameters  map[string]any `yaml:"parameters,omitempty" json:"parameters,omitempty"`
}

type AgentConfig struct {
	MaxTurns          int    `yaml:"max_turns,omitempty" json:"max_turns,omitempty"`
	ContextManagement string `yaml:"context_management,omitempty" json:"context_management,omitempty"`
}

func (c *AgentConfig) Validate() error {
	if c.MaxTurns < 0 {
		return fmt.Errorf("max_turns must be non-negative")
	}
	switch c.ContextManagement {
	case "", "truncate", "summarize":
	default:
		return fmt.Errorf("context_management must be truncate or summarize, got %q", c.ContextManagement)
	}
	return nil
}

func (c *AgentConfig) EffectiveMaxTurns() int {
	if c.MaxTurns == 0 {
		return 10
	}
	return c.MaxTurns
}

func (c *AgentConfig) EffectiveContextManagement() string {
	if c.ContextManagement == "" {
		return "truncate"
	}
	return c.ContextManagement
}

type BudgetConfig struct {
	MaxTokens       int64   `yaml:"max_tokens,omitempty" json:"max_tokens,omitempty"`
	MaxOutputTokens int     `yaml:"max_output_tokens,omitempty" json:"max_output_tokens,omitempty"`
	MaxCostUSD      float64 `yaml:"max_cost_usd,omitempty" json:"max_cost_usd,omitempty"`
}
