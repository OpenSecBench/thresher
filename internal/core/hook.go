package core

import "time"

type HookSpec struct {
	Name      string            `yaml:"name" json:"name"`
	On        []EventKind       `yaml:"on" json:"on"`
	Command   string            `yaml:"command,omitempty" json:"command,omitempty"`
	URL       string            `yaml:"url,omitempty" json:"url,omitempty"`
	Timeout   time.Duration     `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	Retries   int               `yaml:"retries,omitempty" json:"retries,omitempty"`
	Config    map[string]any    `yaml:"config,omitempty" json:"config,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
	MatchLabels map[string]string `yaml:"match_labels,omitempty" json:"match_labels,omitempty"`
}
