package core

import "time"

type ModuleSpec struct {
	Name        string            `yaml:"name" json:"name"`
	Type        string            `yaml:"type,omitempty" json:"type,omitempty"`
	Command     string            `yaml:"command,omitempty" json:"command,omitempty"`
	Args        []string          `yaml:"args,omitempty" json:"args,omitempty"`
	Env         map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	Provider    string            `yaml:"provider,omitempty" json:"provider,omitempty"`
	Prompt      *ModulePrompt     `yaml:"prompt,omitempty" json:"prompt,omitempty"`
	Tools       *ModuleTools      `yaml:"tools,omitempty" json:"tools,omitempty"`
	Agent       *ModuleAgent      `yaml:"agent,omitempty" json:"agent,omitempty"`
	Budget      *ModuleBudget     `yaml:"budget,omitempty" json:"budget,omitempty"`
	Timeout     time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Scope       string            `yaml:"scope,omitempty" json:"scope,omitempty"`
	Inputs      []string          `yaml:"inputs,omitempty" json:"inputs,omitempty"`
	Sensitivity string            `yaml:"sensitivity,omitempty" json:"sensitivity,omitempty"`
	Config      map[string]any    `yaml:"config,omitempty" json:"config,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	Cache        *bool             `yaml:"cache,omitempty" json:"cache,omitempty"`
	OutputFormat string            `yaml:"output_format,omitempty" json:"output_format,omitempty"`
	Rescan       *ModuleRescan     `yaml:"rescan,omitempty" json:"rescan,omitempty"`
}

type ModuleRescan struct {
	Mode         string  `yaml:"mode,omitempty" json:"mode,omitempty"`
	MinUncovered float64 `yaml:"min_uncovered,omitempty" json:"min_uncovered,omitempty"`
}

func (s *ModuleSpec) IsLLM() bool {
	return s.Type == "llm"
}

type ModulePrompt struct {
	System      string   `yaml:"system,omitempty" json:"system,omitempty"`
	SystemFile  string   `yaml:"system_file,omitempty" json:"system_file,omitempty"`
	User        string   `yaml:"user,omitempty" json:"user,omitempty"`
	UserFile    string   `yaml:"user_file,omitempty" json:"user_file,omitempty"`
	Focus       []string `yaml:"focus,omitempty" json:"focus,omitempty"`
	IncludeCode *bool    `yaml:"include_code,omitempty" json:"include_code,omitempty"`
}

type ModuleTools struct {
	Builtins []string           `yaml:"builtins,omitempty" json:"builtins,omitempty"`
	Custom   []ModuleCustomTool `yaml:"custom,omitempty" json:"custom,omitempty"`
}

type ModuleCustomTool struct {
	Name        string         `yaml:"name" json:"name"`
	Command     string         `yaml:"command" json:"command"`
	Description string         `yaml:"description" json:"description"`
	Parameters  map[string]any `yaml:"parameters,omitempty" json:"parameters,omitempty"`
}

type ModuleAgent struct {
	MaxTurns          int    `yaml:"max_turns,omitempty" json:"max_turns,omitempty"`
	ContextManagement string `yaml:"context_management,omitempty" json:"context_management,omitempty"`
	MaxContextTokens  int    `yaml:"max_context_tokens,omitempty" json:"max_context_tokens,omitempty"`
}

type ModuleBudget struct {
	MaxTokens       int64   `yaml:"max_tokens,omitempty" json:"max_tokens,omitempty"`
	MaxOutputTokens int     `yaml:"max_output_tokens,omitempty" json:"max_output_tokens,omitempty"`
	MaxCostUSD      float64 `yaml:"max_cost_usd,omitempty" json:"max_cost_usd,omitempty"`
}

type RunStatus string

const (
	StatusSuccess RunStatus = "success"
	StatusFailure RunStatus = "failure"
	StatusSkipped RunStatus = "skipped"
	StatusError   RunStatus = "error"
)

type ModuleResult struct {
	ModuleName string        `json:"module_name"`
	Status     RunStatus     `json:"status"`
	Artifacts  []Artifact    `json:"artifacts,omitempty"`
	Findings   []Finding     `json:"findings,omitempty"`
	Log        string        `json:"log,omitempty"`
	Duration   time.Duration `json:"duration"`
	Error      string        `json:"error,omitempty"`
	Usage      Usage         `json:"usage,omitempty"`
}

type Usage struct {
	InputTokens  int64   `json:"input_tokens,omitempty"`
	OutputTokens int64   `json:"output_tokens,omitempty"`
	TotalTokens  int64   `json:"total_tokens,omitempty"`
	Cost         float64 `json:"cost,omitempty"`
	Model        string  `json:"model,omitempty"`
	BytesIn      int64   `json:"bytes_in,omitempty"`
	BytesSkipped int64   `json:"bytes_skipped,omitempty"`
	ChunksRun    int     `json:"chunks_run,omitempty"`
	ChunksSkipped int    `json:"chunks_skipped,omitempty"`
}
