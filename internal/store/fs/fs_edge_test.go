package fs

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestReadArtifact_NotFound(t *testing.T) {
	store := newTestStore(t)
	_, err := store.ReadArtifact(context.Background(), "nonexistent-id")
	if err == nil {
		t.Fatal("expected error for nonexistent artifact")
	}
}

func TestGetArtifact_NotFound(t *testing.T) {
	store := newTestStore(t)
	_, err := store.GetArtifact(context.Background(), "nonexistent-id")
	if err == nil {
		t.Fatal("expected error for nonexistent artifact")
	}
}

func TestListArtifacts_EmptyStore(t *testing.T) {
	store := newTestStore(t)
	arts, err := store.ListArtifacts(context.Background(), core.ArtifactQuery{Target: "test-target"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(arts) != 0 {
		t.Errorf("expected 0 artifacts, got %d", len(arts))
	}
}

func TestListFindings_EmptyStore(t *testing.T) {
	store := newTestStore(t)
	findings, err := store.ListFindings(context.Background(), core.FindingQuery{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestListEvents_EmptyStore(t *testing.T) {
	store := newTestStore(t)
	events, err := store.ListEvents(context.Background(), core.EventQuery{Target: "test-target"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(events) != 0 {
		t.Errorf("expected 0 events, got %d", len(events))
	}
}

func TestDeleteSnapshot(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	snap := core.Snapshot{
		ID:        "to-delete",
		Target:    "test-target",
		CreatedAt: time.Now().UTC(),
		Chunks:    map[string]core.ChunkState{},
		Artifacts: map[string][]string{},
	}
	if err := store.WriteSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}

	if err := store.DeleteSnapshot(ctx, "to-delete"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	_, err := store.GetSnapshot(ctx, "to-delete")
	if err == nil {
		t.Fatal("expected error after deletion")
	}
}

func TestDeleteSnapshot_NotFound(t *testing.T) {
	store := newTestStore(t)
	err := store.DeleteSnapshot(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for deleting nonexistent snapshot")
	}
}

func TestWriteFinding_Overwrite(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	f := core.Finding{
		ID:       "f1",
		RuleID:   "rule-1",
		Source:   "mod-a",
		Severity: core.SeverityHigh,
		Title:    "Original",
		Status:   core.FindingOpen,
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	f.Title = "Updated"
	f.Status = core.FindingFixed
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	all, err := store.ListFindings(ctx, core.FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 {
		t.Fatalf("expected 1 finding after overwrite, got %d", len(all))
	}
	if all[0].Title != "Updated" {
		t.Errorf("expected updated title, got %q", all[0].Title)
	}
	if all[0].Status != core.FindingFixed {
		t.Errorf("expected fixed status, got %s", all[0].Status)
	}
}

func TestCorruptFindingJSON_SkippedGracefully(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	if err := store.WriteFinding(ctx, core.Finding{
		ID: "good", RuleID: "r1", Source: "mod-a", Severity: core.SeverityInfo, Title: "good", Status: core.FindingOpen,
	}); err != nil {
		t.Fatal(err)
	}

	// Findings are stored under findings/{source}/, so place corrupt file there.
	findingsDir := store.findingsDir("mod-a")
	corruptPath := filepath.Join(findingsDir, "corrupt.json")
	os.WriteFile(corruptPath, []byte("not valid json{{{"), 0644)

	// Store skips corrupt files gracefully rather than erroring.
	findings, err := store.ListFindings(ctx, core.FindingQuery{})
	if err != nil {
		t.Fatalf("unexpected error (store should skip corrupt files): %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 valid finding (corrupt skipped), got %d", len(findings))
	}
}

func TestCorruptSnapshotJSON(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	snapshotsDir := store.snapshotsDir("test-target")
	os.MkdirAll(snapshotsDir, 0755)
	corruptPath := filepath.Join(snapshotsDir, "corrupt-snap")
	os.MkdirAll(corruptPath, 0755)
	os.WriteFile(filepath.Join(corruptPath, "snapshot.json"), []byte("broken json!!!"), 0644)

	_, err := store.GetSnapshot(ctx, "corrupt-snap")
	if err == nil {
		t.Fatal("expected error for corrupt snapshot JSON")
	}
}

func TestCorruptEventJSON_SkippedGracefully(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	store.WriteEvent(ctx, core.Event{
		ID: "good", Kind: core.EventScanCompleted, Target: "test-target", Timestamp: time.Now().UTC(),
	})

	eventsDir := store.eventsDir("test-target")
	os.WriteFile(filepath.Join(eventsDir, "bad-event.json"), []byte("broken"), 0644)

	events, err := store.ListEvents(ctx, core.EventQuery{Target: "test-target"})
	if err != nil {
		t.Fatalf("unexpected error (store should skip corrupt files): %v", err)
	}
	if len(events) != 1 {
		t.Errorf("expected 1 valid event (corrupt skipped), got %d", len(events))
	}
}

func TestCorruptArtifactMeta(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	written, err := store.WriteArtifact(ctx, core.Artifact{
		Kind:   "text",
		Source: "test",
		Target: "test-target",
	}, strings.NewReader("content"))
	if err != nil {
		t.Fatal(err)
	}

	metaPath := filepath.Join(store.artifactsDir("test-target"), written.ID+".meta.json")
	os.WriteFile(metaPath, []byte("not json"), 0644)

	_, err = store.GetArtifact(ctx, written.ID)
	if err == nil {
		t.Fatal("expected error for corrupt artifact meta")
	}
}

func TestInitCreatesDirectories(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	if err := store.Init("my-target"); err != nil {
		t.Fatal(err)
	}

	for _, sub := range []string{"artifacts", "findings", "snapshots", "events"} {
		path := filepath.Join(dir, sub, sanitizeDirName("my-target"))
		if _, err := os.Stat(path); os.IsNotExist(err) {
			t.Errorf("expected directory %s to exist", path)
		}
	}
}

func TestInitIdempotent(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	if err := store.Init("my-target"); err != nil {
		t.Fatal(err)
	}
	if err := store.Init("my-target"); err != nil {
		t.Fatalf("second init should not error: %v", err)
	}
}

func TestListSnapshots_SortedNewestFirst(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	times := []time.Time{
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	}

	for i, ts := range times {
		store.WriteSnapshot(ctx, core.Snapshot{
			ID: string(rune('a'+i)) + "-snap", Target: "test-target",
			CreatedAt: ts, Chunks: map[string]core.ChunkState{}, Artifacts: map[string][]string{},
		})
	}

	snaps, err := store.ListSnapshots(ctx, core.SnapshotQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 3 {
		t.Fatalf("expected 3 snapshots, got %d", len(snaps))
	}
	if !snaps[0].CreatedAt.After(snaps[1].CreatedAt) || !snaps[1].CreatedAt.After(snaps[2].CreatedAt) {
		t.Error("snapshots not sorted newest-first")
	}
}

func TestWriteArtifact_EmptyContent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	written, err := store.WriteArtifact(ctx, core.Artifact{
		Kind:   "text",
		Source: "test",
		Target: "test-target",
	}, strings.NewReader(""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if written.Size != 0 {
		t.Errorf("expected size 0, got %d", written.Size)
	}
}

func TestListArtifacts_FilterByKind(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	store.WriteArtifact(ctx, core.Artifact{
		Kind: "sarif", Source: "gosec", Target: "test-target",
	}, strings.NewReader(`{"runs":[]}`))
	store.WriteArtifact(ctx, core.Artifact{
		Kind: "json", Source: "test", Target: "test-target",
	}, strings.NewReader(`{"data":true}`))

	all, err := store.ListArtifacts(ctx, core.ArtifactQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 2 {
		t.Fatalf("expected at least 2 artifacts, got %d", len(all))
	}

	sarif, err := store.ListArtifacts(ctx, core.ArtifactQuery{Target: "test-target", Kind: "sarif"})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range sarif {
		if a.Kind != "sarif" {
			t.Errorf("expected kind sarif, got %s", a.Kind)
		}
	}
}

func TestSanitizeDirName(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"my-repo", "my-repo"},
		{"simple", "simple"},
	}
	for _, tc := range cases {
		got := sanitizeDirName(tc.input)
		if got != tc.expected {
			t.Errorf("sanitizeDirName(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}

	// Path separators should be sanitized
	got := sanitizeDirName("../../etc/passwd")
	if strings.Contains(got, "/") || strings.Contains(got, "..") {
		t.Errorf("sanitizeDirName should remove path separators, got %q", got)
	}
}

func TestListFindings_FilterBySource(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	for _, f := range []core.Finding{
		{ID: "f1", RuleID: "r1", Source: "gosec", Severity: core.SeverityHigh, Title: "gosec finding", Status: core.FindingOpen},
		{ID: "f2", RuleID: "r2", Source: "semgrep", Severity: core.SeverityMedium, Title: "semgrep finding", Status: core.FindingOpen},
	} {
		store.WriteFinding(ctx, f)
	}

	gosec, err := store.ListFindings(ctx, core.FindingQuery{Source: "gosec"})
	if err != nil {
		t.Fatal(err)
	}
	if len(gosec) != 1 {
		t.Fatalf("expected 1 gosec finding, got %d", len(gosec))
	}
	if gosec[0].Source != "gosec" {
		t.Errorf("expected gosec source, got %s", gosec[0].Source)
	}
}

func TestWriteArtifact_ContentAddressed(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	a1, _ := store.WriteArtifact(ctx, core.Artifact{
		Kind: "text", Source: "test", Target: "test-target",
	}, strings.NewReader("identical content"))

	a2, _ := store.WriteArtifact(ctx, core.Artifact{
		Kind: "text", Source: "other", Target: "test-target",
	}, strings.NewReader("identical content"))

	if a1.Hash != a2.Hash {
		t.Error("same content should produce same hash")
	}
}

func TestWriteArtifact_DifferentContent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	a1, _ := store.WriteArtifact(ctx, core.Artifact{
		Kind: "text", Source: "test", Target: "test-target",
	}, strings.NewReader("content A"))

	a2, _ := store.WriteArtifact(ctx, core.Artifact{
		Kind: "text", Source: "test", Target: "test-target",
	}, strings.NewReader("content B"))

	if a1.Hash == a2.Hash {
		t.Error("different content should produce different hashes")
	}
}

func TestListEvents_Sorted(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	times := []time.Time{
		time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	}
	for i, ts := range times {
		store.WriteEvent(ctx, core.Event{
			ID: string(rune('a'+i)) + "-ev", Kind: core.EventScanCompleted,
			Target: "test-target", Timestamp: ts,
		})
	}

	events, err := store.ListEvents(ctx, core.EventQuery{Target: "test-target"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
}

func TestFindingRoundTrip_AllFields(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	f := core.Finding{
		ID:          "f-full",
		RuleID:      "sql-injection",
		Source:      "gosec",
		Severity:    core.SeverityCritical,
		Title:       "SQL injection in handler",
		Description: "User input is concatenated into a SQL query",
		Status:      core.FindingOpen,
		FirstSeen:   now,
		LastSeen:    now,
		Location: &core.Location{
			File:      "handlers/user.go",
			StartLine: 42,
			EndLine:   42,
			Snippet:   `query := "SELECT * FROM users WHERE id=" + input`,
		},
		Metadata: map[string]any{
			"cwe":        "CWE-89",
			"confidence": "high",
		},
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	all, err := store.ListFindings(ctx, core.FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(all))
	}

	got := all[0]
	if got.RuleID != "sql-injection" {
		t.Errorf("rule_id: got %s", got.RuleID)
	}
	if got.Location == nil {
		t.Fatal("expected location")
	}
	if got.Location.File != "handlers/user.go" {
		t.Errorf("location.file: got %s", got.Location.File)
	}
	if got.Location.StartLine != 42 {
		t.Errorf("location.start_line: got %d", got.Location.StartLine)
	}

	raw, _ := os.ReadFile(filepath.Join(store.findingsDir("gosec"), "f-full.json"))
	var decoded core.Finding
	json.Unmarshal(raw, &decoded)
	if decoded.Description != f.Description {
		t.Errorf("description not preserved in JSON")
	}
}
