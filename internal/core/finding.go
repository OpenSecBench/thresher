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

const (
	FindingOpen       FindingStatus = "open"
	FindingFixed      FindingStatus = "fixed"
	FindingAbsent     FindingStatus = "absent"
	FindingSuppressed FindingStatus = "suppressed"
)

type Finding struct {
	ID          string         `json:"id"`
	RuleID      string         `json:"rule_id"`
	Source      string         `json:"source"`
	Severity    Severity       `json:"severity"`
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Location    *Location      `json:"location,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	FirstSeen   time.Time      `json:"first_seen"`
	LastSeen    time.Time      `json:"last_seen"`
	Status      FindingStatus  `json:"status"`
}

type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}
