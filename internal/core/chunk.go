package core

type Chunk struct {
	Name     string            `json:"name"`
	Files    []string          `json:"files"`
	Hash     string            `json:"hash"`
	ByteSize int64             `json:"byte_size,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

type ChunkerSpec struct {
	Strategy string         `yaml:"strategy" json:"strategy"`
	Command  string         `yaml:"command,omitempty" json:"command,omitempty"`
	Config   map[string]any `yaml:"config,omitempty" json:"config,omitempty"`
}
