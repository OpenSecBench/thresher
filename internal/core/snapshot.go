package core

import "time"

type ChunkState struct {
	ContentHash string `json:"content_hash"`
	FileCount   int    `json:"file_count"`
	ByteSize    int64  `json:"byte_size,omitempty"`
}

type Snapshot struct {
	ID            string                      `json:"id"`
	Target        string                      `json:"target"`
	Ref           string                      `json:"ref,omitempty"`
	BaseRef       string                      `json:"base_ref,omitempty"`
	CommitSHA     string                      `json:"commit_sha,omitempty"`
	TreeHash      string                      `json:"tree_hash"`
	ChunkerConfig string                      `json:"chunker_config"`
	Chunks        map[string]ChunkState       `json:"chunks"`
	Artifacts     map[string][]string         `json:"artifacts"`
	CreatedAt     time.Time                   `json:"created_at"`
	Complete      bool                        `json:"complete"`
	Provenance    map[string]ModuleProvenance `json:"provenance,omitempty"`
	RunContext    *RunContext                  `json:"run_context,omitempty"`
}

type ModuleProvenance struct {
	Command          string        `json:"command"`
	Args             []string      `json:"args,omitempty"`
	ConfigHash       string        `json:"config_hash,omitempty"`
	Timestamp        time.Time     `json:"timestamp"`
	Status           RunStatus     `json:"status"`
	FindingsCount    int           `json:"findings_count"`
	FindingsHash     string        `json:"findings_hash,omitempty"`
	InputFindingsHash string       `json:"input_findings_hash,omitempty"`
	Duration         time.Duration `json:"duration,omitempty"`
	Usage            *Usage        `json:"usage,omitempty"`
}
