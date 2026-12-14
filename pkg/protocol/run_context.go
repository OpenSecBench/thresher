package protocol

type RunContext struct {
	Mode     string            `json:"mode"`
	Trigger  string            `json:"trigger,omitempty"`
	Ref      string            `json:"ref,omitempty"`
	BaseRef  string            `json:"base_ref,omitempty"`
	Provider string            `json:"provider,omitempty"`
	RunID    string            `json:"run_id,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}
