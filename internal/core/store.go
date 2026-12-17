package core

import (
	"context"
	"io"
)

type Store interface {
	WriteArtifact(ctx context.Context, meta Artifact, content io.Reader) (Artifact, error)
	ReadArtifact(ctx context.Context, id string) (io.ReadCloser, error)
	GetArtifact(ctx context.Context, id string) (Artifact, error)
	ListArtifacts(ctx context.Context, q ArtifactQuery) ([]Artifact, error)

	WriteFinding(ctx context.Context, f Finding) error
	ListFindings(ctx context.Context, q FindingQuery) ([]Finding, error)

	WriteEvent(ctx context.Context, e Event) error
	ListEvents(ctx context.Context, q EventQuery) ([]Event, error)

	WriteSnapshot(ctx context.Context, s Snapshot) error
	GetSnapshot(ctx context.Context, id string) (Snapshot, error)
	GetLatestSnapshot(ctx context.Context, target string) (Snapshot, error)
	ListSnapshots(ctx context.Context, q SnapshotQuery) ([]Snapshot, error)
	DeleteSnapshot(ctx context.Context, id string) error

	SetBaseline(ctx context.Context, target string, snapshotID string) error
	GetBaseline(ctx context.Context, target string) (string, error)
	ClearBaseline(ctx context.Context, target string) error
}

type ArtifactQuery struct {
	Target string
	Source string
	Kind   string
	Labels map[string]string
	Limit  int
}

type FindingQuery struct {
	Target       string
	Source       string
	Chunk        string
	Severity     Severity
	Status       FindingStatus
	ParentID     string
	TopLevel     bool
	RelatedTo    string
	RelationKind RelationKind
	Labels       map[string]string
	Tags         []string
	Limit        int
}

type EventQuery struct {
	Target string
	Kind   EventKind
	Limit  int
}

type SnapshotQuery struct {
	Target string
	Ref    string
	Module string
	Limit  int
}
