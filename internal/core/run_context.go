package core

type RunMode string

const (
	ModeLocal RunMode = "local"
	ModeCI    RunMode = "ci"
)

type RunTrigger string

const (
	TriggerManual      RunTrigger = "manual"
	TriggerPullRequest RunTrigger = "pull_request"
	TriggerPush        RunTrigger = "push"
	TriggerSchedule    RunTrigger = "schedule"
	TriggerTag         RunTrigger = "tag"
)

type RunContext struct {
	Mode     RunMode           `json:"mode" yaml:"mode"`
	Trigger  RunTrigger        `json:"trigger,omitempty" yaml:"trigger,omitempty"`
	Ref      string            `json:"ref,omitempty" yaml:"ref,omitempty"`
	BaseRef  string            `json:"base_ref,omitempty" yaml:"base_ref,omitempty"`
	Provider string            `json:"provider,omitempty" yaml:"provider,omitempty"`
	RunID    string            `json:"run_id,omitempty" yaml:"run_id,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}
