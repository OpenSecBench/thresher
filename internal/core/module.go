package core

import "time"

type ModuleSpec struct {
	Name        string            `yaml:"name" json:"name"`
	Command     string            `yaml:"command" json:"command"`
	Args        []string          `yaml:"args,omitempty" json:"args,omitempty"`
	Env         map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	Timeout     time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Scope       string            `yaml:"scope,omitempty" json:"scope,omitempty"`
	Inputs      []string          `yaml:"inputs,omitempty" json:"inputs,omitempty"`
	Sensitivity string            `yaml:"sensitivity,omitempty" json:"sensitivity,omitempty"`
	Config      map[string]any    `yaml:"config,omitempty" json:"config,omitempty"`
	Tags        map[string]string `yaml:"tags,omitempty" json:"tags,omitempty"`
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
