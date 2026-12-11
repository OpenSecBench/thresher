package core

type Chunk struct {
	Name     string            `json:"name"`
	Files    []string          `json:"files"`
	Hash     string            `json:"hash"`
	ByteSize int64             `json:"byte_size,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

type ChunkerSpec struct {
	Strategy string         `yaml:"strategy" json:"strategy"`
	Command  string         `yaml:"command,omitempty" json:"command,omitempty"`
	Config   map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}
