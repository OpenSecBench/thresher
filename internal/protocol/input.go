package protocol

import "github.com/opensecbench/thresher/internal/core"

type ExecContext string

const (
	ContextModule  ExecContext = "module"
	ContextChunker ExecContext = "chunker"
	ContextHook    ExecContext = "hook"
)

type ExecInput struct {
	Version string            `json:"version"`
	Context ExecContext        `json:"context"`
	Target  core.Target       `json:"target"`
	Chunk   *core.Chunk       `json:"chunk,omitempty"`
	Config  map[string]any    `json:"config,omitempty"`
	Event   *core.Event       `json:"event,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	RunContext *core.RunContext  `json:"run_context,omitempty"`

	ArtifactsDir      string          `json:"artifacts_dir,omitempty"`
	PreviousArtifacts []core.Artifact `json:"previous_artifacts,omitempty"`
	InputArtifacts    []core.Artifact `json:"input_artifacts,omitempty"`
	Cache             *CacheInfo      `json:"cache,omitempty"`
}

type CacheInfo struct {
	ChangedFiles []string `json:"changed_files,omitempty"`
	AllChanged   bool     `json:"all_changed"`
}
