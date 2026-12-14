package llm

import "fmt"

type ProviderConfig struct {
	Type       string `yaml:"type" json:"type"`
	Model      string `yaml:"model" json:"model"`
	APIKeyEnv  string `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
	Endpoint   string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	Region     string `yaml:"region,omitempty" json:"region,omitempty"`
	AWSProfile string `yaml:"aws_profile,omitempty" json:"aws_profile,omitempty"`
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
	return nil
}

type PromptConfig struct {
	System     string   `yaml:"system,omitempty" json:"system,omitempty"`
	SystemFile string   `yaml:"system_file,omitempty" json:"system_file,omitempty"`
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
	MaxTokens  int64   `yaml:"max_tokens,omitempty" json:"max_tokens,omitempty"`
	MaxCostUSD float64 `yaml:"max_cost_usd,omitempty" json:"max_cost_usd,omitempty"`
}
