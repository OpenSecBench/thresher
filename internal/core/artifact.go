package core

import "time"

type Artifact struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Source      string            `json:"source"`
	Target      string            `json:"target"`
	Chunk       string            `json:"chunk,omitempty"`
	Ref         string            `json:"ref,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	Labels      map[string]string `json:"labels,omitempty"`
	Path        string            `json:"path"`
	Size        int64             `json:"size"`
	Hash        string            `json:"hash"`
	Provenance  Provenance        `json:"provenance"`
	Sensitivity string            `json:"sensitivity,omitempty"`
}

type Provenance struct {
	Command    string    `json:"command"`
	Args       []string  `json:"args,omitempty"`
	ConfigHash string    `json:"config_hash"`
	Timestamp  time.Time `json:"timestamp"`
}
