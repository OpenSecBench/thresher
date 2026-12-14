// Package protocol provides types for writing thresher executables in Go.
// Module, chunker, and hook authors import this package to work with the unified exec protocol.
package protocol

type ExecContext string

const (
	ContextModule  ExecContext = "module"
	ContextChunker ExecContext = "chunker"
	ContextHook    ExecContext = "hook"
)

type ExecInput struct {
	Version string            `json:"version"`
	Context ExecContext        `json:"context"`
	Target  Target            `json:"target"`
	Chunk   *Chunk            `json:"chunk,omitempty"`
	Config  map[string]any    `json:"config,omitempty"`
	Event   *Event            `json:"event,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	RunContext *RunContext       `json:"run_context,omitempty"`

	ArtifactsDir      string     `json:"artifacts_dir,omitempty"`
	PreviousArtifacts []Artifact `json:"previous_artifacts,omitempty"`
	InputArtifacts    []Artifact `json:"input_artifacts,omitempty"`
	Cache             *CacheInfo `json:"cache,omitempty"`
}

type Event struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Target    string         `json:"target"`
	Module    string         `json:"module,omitempty"`
	Timestamp string         `json:"timestamp"`
	Data      map[string]any `json:"data,omitempty"`
}

type Target struct {
	Kind     string            `json:"kind"`
	Name     string            `json:"name"`
	Path     string            `json:"path"`
	Remote   string            `json:"remote,omitempty"`
	Ref      string            `json:"ref,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
}

type Chunk struct {
	Name   string            `json:"name"`
	Files  []string          `json:"files"`
	Hash   string            `json:"hash"`
	Labels map[string]string `json:"labels,omitempty"`
}

type Artifact struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Source    string            `json:"source"`
	Path      string            `json:"path"`
	CreatedAt string            `json:"created_at"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type CacheInfo struct {
	ChangedFiles []string `json:"changed_files,omitempty"`
	AllChanged   bool     `json:"all_changed"`
}

type OutputMessage struct {
	Type    string `json:"type"`
	Message string `json:"message,omitempty"`

	Current int `json:"current,omitempty"`
	Total   int `json:"total,omitempty"`

	Finding  *FindingOutput  `json:"finding,omitempty"`
	Artifact *ArtifactOutput `json:"artifact,omitempty"`
	Usage    *UsageOutput    `json:"usage,omitempty"`

	TotalFindings int            `json:"total_findings,omitempty"`
	BySeverity    map[string]int `json:"by_severity,omitempty"`
}

// UsageOutput reports token and cost metrics from LLM-based modules.
// Emit one or more {"type": "usage", "usage": {...}} messages during execution.
type UsageOutput struct {
	InputTokens  int64   `json:"input_tokens,omitempty"`
	OutputTokens int64   `json:"output_tokens,omitempty"`
	TotalTokens  int64   `json:"total_tokens,omitempty"`
	Cost         float64 `json:"cost,omitempty"`
	Model        string  `json:"model,omitempty"`
}

type FindingOutput struct {
	RuleID       string            `json:"rule_id"`
	Severity     string            `json:"severity"`
	Title        string            `json:"title"`
	Description  string            `json:"description,omitempty"`
	Location     *Location         `json:"location,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	Metadata     map[string]any    `json:"metadata,omitempty"`
	Status       string            `json:"status,omitempty"`
	StatusDetail *StatusDetail     `json:"status_detail,omitempty"`
	Relations    []FindingRelation `json:"relations,omitempty"`
	ParentID     string            `json:"parent_id,omitempty"`
}

type StatusDetail struct {
	Reason    string `json:"reason"`
	Rationale string `json:"rationale,omitempty"`
	Author    string `json:"author,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type FindingRelation struct {
	Kind      string `json:"kind"`
	FindingID string `json:"finding_id"`
	Label     string `json:"label,omitempty"`
	Viable    *bool  `json:"viable,omitempty"`
	Source    string `json:"source,omitempty"`
}

type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

type ArtifactOutput struct {
	Kind    string            `json:"kind"`
	Labels  map[string]string `json:"labels,omitempty"`
	Inline  bool              `json:"inline"`
	Content string            `json:"content,omitempty"`
	Path    string            `json:"path,omitempty"`
}
