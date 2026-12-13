package fs

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func TestWriteFinding_IDPathTraversal(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	store.Init("test-source")

	f := core.Finding{
		ID:       "../../evil",
		RuleID:   "test-rule",
		Source:   "test-source",
		Severity: core.SeverityHigh,
		Title:    "traversal test",
		Status:   core.FindingOpen,
	}

	err := store.WriteFinding(context.Background(), f)
	if err == nil {
		// Verify the file didn't escape the findings directory
		escaped := filepath.Join(dir, "evil.json")
		if _, statErr := os.Stat(escaped); statErr == nil {
			t.Fatal("WriteFinding allowed path traversal — file written outside findings dir")
		}
		t.Fatal("WriteFinding should reject IDs containing path traversal sequences")
	}
}

func TestWriteFinding_IDWithSlash(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	store.Init("test-source")

	f := core.Finding{
		ID:       "subdir/file",
		RuleID:   "test-rule",
		Source:   "test-source",
		Severity: core.SeverityHigh,
		Title:    "slash in ID",
		Status:   core.FindingOpen,
	}

	err := store.WriteFinding(context.Background(), f)
	if err == nil {
		t.Fatal("WriteFinding should reject IDs containing path separators")
	}
}

func TestWriteFinding_IDWithDotDot(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	store.Init("test-source")

	f := core.Finding{
		ID:       "..%2f..%2fetc%2fpasswd",
		RuleID:   "test-rule",
		Source:   "test-source",
		Severity: core.SeverityHigh,
		Title:    "encoded traversal",
		Status:   core.FindingOpen,
	}

	// Encoded sequences shouldn't matter since filepath.Join doesn't decode them,
	// but the ID should still be a clean filename component.
	err := store.WriteFinding(context.Background(), f)
	// This one may or may not error depending on approach — the key test
	// is that "../" literal sequences are rejected (covered above).
	_ = err
}

func TestWriteFinding_ValidHexID(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	store.Init("test-source")

	f := core.Finding{
		ID:       "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
		RuleID:   "test-rule",
		Source:   "test-source",
		Severity: core.SeverityMedium,
		Title:    "valid finding",
		Status:   core.FindingOpen,
	}

	err := store.WriteFinding(context.Background(), f)
	if err != nil {
		t.Fatalf("valid hex ID should be accepted: %v", err)
	}

	// Verify it was written in the correct location
	expected := filepath.Join(dir, "findings", "test-source", f.ID+".json")
	if _, err := os.Stat(expected); err != nil {
		t.Fatalf("finding file not at expected path: %v", err)
	}
}

func TestListFindings_FilterByTarget(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()

	// Write findings for two different targets under the same source
	store.Init("scanner")
	for _, target := range []string{"repo-a", "repo-b"} {
		f := core.Finding{
			ID:       target + "-finding-1",
			RuleID:   "rule-1",
			Source:   "scanner",
			Severity: core.SeverityHigh,
			Title:    "finding in " + target,
			Status:   core.FindingOpen,
			Metadata: map[string]any{"target": target},
		}
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatalf("write finding: %v", err)
		}
	}

	// Query with Target filter — should return only the matching target's findings
	results, err := store.ListFindings(ctx, core.FindingQuery{
		Source: "scanner",
		Target: "repo-a",
	})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}

	for _, f := range results {
		if target, ok := f.Metadata["target"].(string); ok && target != "repo-a" {
			t.Errorf("ListFindings returned finding for target %q when filtered to repo-a", target)
		}
	}

	if len(results) != 1 {
		t.Errorf("expected 1 finding for repo-a, got %d", len(results))
	}
}
