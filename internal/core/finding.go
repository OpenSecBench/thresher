package core

import "time"

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type FindingStatus string

// Well-known statuses. The engine uses open and absent for reconciliation.
// Modules and users may use any string value as a status.
const (
	FindingOpen            FindingStatus = "open"
	FindingFixed           FindingStatus = "fixed"
	FindingAbsent          FindingStatus = "absent"
	FindingNotReproduced   FindingStatus = "not_reproduced"
	FindingSuppressed      FindingStatus = "suppressed"
	FindingDismissed       FindingStatus = "dismissed"
)

type RelationKind string

// Well-known relation kinds. Modules may use any string value.
const (
	RelChain      RelationKind = "chain"
	RelDuplicate  RelationKind = "duplicate"
	RelVariant    RelationKind = "variant"
	RelSupersedes RelationKind = "supersedes"
	RelMitigates  RelationKind = "mitigates"
)

type StatusDetail struct {
	Reason    string    `json:"reason"`
	Rationale string    `json:"rationale,omitempty"`
	Author    string    `json:"author,omitempty"`
	Timestamp time.Time `json:"timestamp,omitempty"`
}

type FindingRelation struct {
	Kind      RelationKind `json:"kind"`
	FindingID string       `json:"finding_id"`
	Label     string       `json:"label,omitempty"`
	Viable    *bool        `json:"viable,omitempty"`
	Source    string       `json:"source,omitempty"`
}

type Finding struct {
	ID           string            `json:"id"`
	RuleID       string            `json:"rule_id"`
	Source       string            `json:"source"`
	Severity     Severity          `json:"severity"`
	Title        string            `json:"title"`
	Description  string            `json:"description,omitempty"`
	Location     *Location         `json:"location,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	Metadata     map[string]any    `json:"metadata,omitempty"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
	Status       FindingStatus     `json:"status"`
	StatusDetail *StatusDetail     `json:"status_detail,omitempty"`
	Relations    []FindingRelation `json:"relations,omitempty"`
	ParentID     string            `json:"parent_id,omitempty"`
}

type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}
