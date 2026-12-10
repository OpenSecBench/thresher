package core

type TargetKind string

const (
	TargetDirectory TargetKind = "directory"
	TargetRepo      TargetKind = "repo"
	TargetOrg       TargetKind = "org"
)

type Target struct {
	Kind     TargetKind        `json:"kind" yaml:"kind"`
	Name     string            `json:"name" yaml:"name"`
	Path     string            `json:"path" yaml:"path"`
	Remote   string            `json:"remote,omitempty" yaml:"remote,omitempty"`
	Ref      string            `json:"ref,omitempty" yaml:"ref,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}
