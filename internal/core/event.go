package core

import "time"

type EventKind string

const (
	EventScanStarted   EventKind = "scan.started"
	EventScanCompleted EventKind = "scan.completed"
	EventFindingNew    EventKind = "finding.new"
	EventFindingFixed         EventKind = "finding.fixed"
	EventFindingNotReproduced EventKind = "finding.not_reproduced"
	EventFindingAbsent        EventKind = "finding.absent"
	EventArtifactAdded EventKind = "artifact.added"
	EventImport        EventKind = "import"
)

type Event struct {
	ID        string         `json:"id"`
	Kind      EventKind      `json:"kind"`
	Target    string         `json:"target"`
	Ref       string         `json:"ref,omitempty"`
	Module    string         `json:"module,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
	Data      map[string]any `json:"data,omitempty"`
}
