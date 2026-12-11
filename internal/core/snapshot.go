package core

import "time"

type ChunkState struct {
	ContentHash string `json:"content_hash"`
	FileCount   int    `json:"file_count"`
	ByteSize    int64  `json:"byte_size,omitempty"`
}

type Snapshot struct {
	ID            string                    `json:"id"`
	Target        string                    `json:"target"`
	Ref           string                    `json:"ref,omitempty"`
	TreeHash      string                    `json:"tree_hash"`
	ChunkerConfig string                    `json:"chunker_config"`
	Chunks        map[string]ChunkState     `json:"chunks"`
	Artifacts     map[string][]string       `json:"artifacts"`
	CreatedAt     time.Time                 `json:"created_at"`
	Complete      bool                      `json:"complete"`
	Provenance    map[string]Provenance     `json:"provenance,omitempty"`
}
