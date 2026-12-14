package fs

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func newTestStore(t *testing.T) *FSStore {
	t.Helper()
	dir := t.TempDir()
	store := New(dir)
	if err := store.Init("test-target"); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestWriteAndReadArtifact(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	meta := core.Artifact{
		Kind:   "text",
		Source: "test-module",
		Target: "test-target",
		Labels: map[string]string{"label": "test"},
	}
	content := "hello world"

	written, err := store.WriteArtifact(ctx, meta, strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}

	if written.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if written.Hash == "" {
		t.Fatal("expected non-empty Hash")
	}
	if written.Size != int64(len(content)) {
		t.Fatalf("expected size %d, got %d", len(content), written.Size)
	}

	// ReadArtifact
	rc, err := store.ReadArtifact(ctx, written.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != content {
		t.Fatalf("expected %q, got %q", content, string(data))
	}

	// GetArtifact
	got, err := store.GetArtifact(ctx, written.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != written.ID {
		t.Fatalf("expected ID %q, got %q", written.ID, got.ID)
	}
	if got.Hash != written.Hash {
		t.Fatalf("expected Hash %q, got %q", written.Hash, got.Hash)
	}
	if got.Source != "test-module" {
		t.Fatalf("expected Source %q, got %q", "test-module", got.Source)
	}
}

func TestListArtifacts(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	for _, src := range []string{"mod-a", "mod-b"} {
		_, err := store.WriteArtifact(ctx, core.Artifact{
			Kind:   "json",
			Source: src,
			Target: "test-target",
		}, strings.NewReader(`{"ok":true}`))
		if err != nil {
			t.Fatal(err)
		}
	}

	all, err := store.ListArtifacts(ctx, core.ArtifactQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	// Both artifacts have the same content so same hash/ID — only one file
	// will exist. That's correct content-addressed behavior.
	if len(all) < 1 {
		t.Fatal("expected at least 1 artifact")
	}

	filtered, err := store.ListArtifacts(ctx, core.ArtifactQuery{Target: "test-target", Source: "mod-a"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range filtered {
		if a.Source != "mod-a" {
			t.Fatalf("expected source mod-a, got %s", a.Source)
		}
	}
}

func TestWriteAndListFindings(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	findings := []core.Finding{
		{ID: "f1", RuleID: "rule-1", Source: "mod-a", Severity: core.SeverityHigh, Title: "High issue", Status: core.FindingOpen},
		{ID: "f2", RuleID: "rule-2", Source: "mod-a", Severity: core.SeverityLow, Title: "Low issue", Status: core.FindingOpen},
		{ID: "f3", RuleID: "rule-3", Source: "mod-b", Severity: core.SeverityHigh, Title: "Another high", Status: core.FindingSuppressed},
	}

	for _, f := range findings {
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	// List all
	all, err := store.ListFindings(ctx, core.FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(all))
	}

	// Filter by severity
	high, err := store.ListFindings(ctx, core.FindingQuery{Severity: core.SeverityHigh})
	if err != nil {
		t.Fatal(err)
	}
	if len(high) != 2 {
		t.Fatalf("expected 2 high findings, got %d", len(high))
	}

	// Filter by status
	suppressed, err := store.ListFindings(ctx, core.FindingQuery{Status: core.FindingSuppressed})
	if err != nil {
		t.Fatal(err)
	}
	if len(suppressed) != 1 {
		t.Fatalf("expected 1 suppressed finding, got %d", len(suppressed))
	}
}

func TestWriteAndListEvents(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	events := []core.Event{
		{ID: "e1", Kind: core.EventScanStarted, Target: "test-target", Timestamp: now},
		{ID: "e2", Kind: core.EventScanCompleted, Target: "test-target", Timestamp: now.Add(time.Second)},
	}

	for _, e := range events {
		if err := store.WriteEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	all, err := store.ListEvents(ctx, core.EventQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 events, got %d", len(all))
	}

	started, err := store.ListEvents(ctx, core.EventQuery{Target: "test-target", Kind: core.EventScanStarted})
	if err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 {
		t.Fatalf("expected 1 scan.started event, got %d", len(started))
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	snap := core.Snapshot{
		ID:            "snap-1",
		Target:        "test-target",
		Ref:           "main",
		TreeHash:      "treehash123",
		ChunkerConfig: "cfghash456",
		Chunks: map[string]core.ChunkState{
			"src/api": {ContentHash: "aaa", FileCount: 3},
			"src/lib": {ContentHash: "bbb", FileCount: 5},
		},
		Artifacts: map[string][]string{
			"src/api:semgrep": {"art-1"},
			"src/lib:semgrep": {"art-2"},
		},
		CreatedAt: time.Now().UTC(),
		Complete:  true,
	}

	if err := store.WriteSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}

	// GetSnapshot
	got, err := store.GetSnapshot(ctx, "snap-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "snap-1" {
		t.Fatalf("expected ID snap-1, got %s", got.ID)
	}
	if got.TreeHash != "treehash123" {
		t.Fatalf("expected TreeHash treehash123, got %s", got.TreeHash)
	}
	if len(got.Chunks) != 2 {
		t.Fatalf("expected 2 chunks, got %d", len(got.Chunks))
	}
}

func TestGetLatestSnapshot(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	for _, s := range []core.Snapshot{
		{ID: "old", Target: "test-target", CreatedAt: t1, Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
		{ID: "newest", Target: "test-target", CreatedAt: t2, Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
		{ID: "middle", Target: "test-target", CreatedAt: t3, Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
	} {
		if err := store.WriteSnapshot(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	latest, err := store.GetLatestSnapshot(ctx, "test-target")
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != "newest" {
		t.Fatalf("expected newest snapshot, got %s", latest.ID)
	}
}

func TestListSnapshots(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	for _, s := range []core.Snapshot{
		{ID: "s1", Target: "test-target", CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
		{ID: "s2", Target: "test-target", CreatedAt: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
		{ID: "s3", Target: "test-target", CreatedAt: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC), Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{}},
	} {
		if err := store.WriteSnapshot(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	all, err := store.ListSnapshots(ctx, core.SnapshotQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 snapshots, got %d", len(all))
	}
	// Should be sorted newest-first
	if all[0].ID != "s2" {
		t.Fatalf("expected first snapshot s2, got %s", all[0].ID)
	}

	limited, err := store.ListSnapshots(ctx, core.SnapshotQuery{Target: "test-target", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 {
		t.Fatalf("expected 2 snapshots, got %d", len(limited))
	}
}

func TestGetSnapshotNotFound(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	_, err := store.GetSnapshot(ctx, "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent snapshot")
	}
}

func TestGetLatestSnapshotEmpty(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	_, err := store.GetLatestSnapshot(ctx, "test-target")
	if err == nil {
		t.Fatal("expected error for target with no snapshots")
	}
}

func TestBaseline_SetShowClear(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	got, err := store.GetBaseline(ctx, "test-target")
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("expected empty baseline, got %q", got)
	}

	if err := store.SetBaseline(ctx, "test-target", "snap-abc123"); err != nil {
		t.Fatal(err)
	}

	got, err = store.GetBaseline(ctx, "test-target")
	if err != nil {
		t.Fatal(err)
	}
	if got != "snap-abc123" {
		t.Fatalf("expected snap-abc123, got %q", got)
	}

	if err := store.SetBaseline(ctx, "test-target", "snap-def456"); err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetBaseline(ctx, "test-target")
	if got != "snap-def456" {
		t.Fatalf("expected snap-def456 after overwrite, got %q", got)
	}

	if err := store.ClearBaseline(ctx, "test-target"); err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetBaseline(ctx, "test-target")
	if got != "" {
		t.Fatalf("expected empty after clear, got %q", got)
	}

	if err := store.ClearBaseline(ctx, "test-target"); err != nil {
		t.Fatal("clear on nonexistent should not error")
	}
}
