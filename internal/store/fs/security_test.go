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

func TestListFindings_FilterByParentID(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("analyzer")

	parent := core.Finding{
		ID: "parent-1", RuleID: "rule-1", Source: "analyzer",
		Severity: core.SeverityHigh, Title: "parent finding", Status: core.FindingOpen,
	}
	child1 := core.Finding{
		ID: "child-1", RuleID: "rule-1a", Source: "analyzer",
		Severity: core.SeverityMedium, Title: "aspect 1", Status: core.FindingOpen,
		ParentID: "parent-1",
	}
	child2 := core.Finding{
		ID: "child-2", RuleID: "rule-1b", Source: "analyzer",
		Severity: core.SeverityHigh, Title: "aspect 2", Status: core.FindingDismissed,
		ParentID: "parent-1",
		StatusDetail: &core.StatusDetail{Reason: "mitigated", Rationale: "caught by boundary check"},
	}
	unrelated := core.Finding{
		ID: "unrelated-1", RuleID: "rule-2", Source: "analyzer",
		Severity: core.SeverityLow, Title: "unrelated", Status: core.FindingOpen,
	}

	for _, f := range []core.Finding{parent, child1, child2, unrelated} {
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatalf("write finding %s: %v", f.ID, err)
		}
	}

	// Query children of parent-1
	children, err := store.ListFindings(ctx, core.FindingQuery{ParentID: "parent-1"})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(children) != 2 {
		t.Fatalf("expected 2 children, got %d", len(children))
	}
	for _, f := range children {
		if f.ParentID != "parent-1" {
			t.Errorf("child %s has wrong parent_id %q", f.ID, f.ParentID)
		}
	}

	// Query top-level only
	topLevel, err := store.ListFindings(ctx, core.FindingQuery{TopLevel: true})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	for _, f := range topLevel {
		if f.ParentID != "" {
			t.Errorf("top-level query returned child finding %s (parent_id=%s)", f.ID, f.ParentID)
		}
	}
	if len(topLevel) != 2 {
		t.Errorf("expected 2 top-level findings (parent + unrelated), got %d", len(topLevel))
	}
}

func TestListFindings_FilterByRelation(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("chain-analyzer")

	viable := true
	notViable := false

	findingA := core.Finding{
		ID: "finding-a", RuleID: "ssrf-01", Source: "chain-analyzer",
		Severity: core.SeverityHigh, Title: "SSRF bypass", Status: core.FindingOpen,
	}
	findingB := core.Finding{
		ID: "finding-b", RuleID: "traversal-01", Source: "chain-analyzer",
		Severity: core.SeverityMedium, Title: "path traversal", Status: core.FindingOpen,
	}
	chainFinding := core.Finding{
		ID: "chain-ab", RuleID: "chain-ssrf-traversal", Source: "chain-analyzer",
		Severity: core.SeverityHigh, Title: "SSRF + traversal chain",
		Status: core.FindingDismissed,
		StatusDetail: &core.StatusDetail{
			Reason:    "false-positive",
			Rationale: "chain blocked by .json extension constraint",
			Author:    "elasticloom",
		},
		Relations: []core.FindingRelation{
			{Kind: core.RelChain, FindingID: "finding-a", Label: "SSRF provides network access", Viable: &notViable},
			{Kind: core.RelChain, FindingID: "finding-b", Label: "traversal provides write", Viable: &notViable},
		},
	}
	dupFinding := core.Finding{
		ID: "dup-a", RuleID: "ssrf-01-dup", Source: "chain-analyzer",
		Severity: core.SeverityHigh, Title: "SSRF bypass (duplicate)",
		Status: core.FindingOpen,
		Relations: []core.FindingRelation{
			{Kind: core.RelDuplicate, FindingID: "finding-a", Viable: &viable},
		},
	}

	for _, f := range []core.Finding{findingA, findingB, chainFinding, dupFinding} {
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatalf("write finding %s: %v", f.ID, err)
		}
	}

	// Find all findings related to finding-a
	related, err := store.ListFindings(ctx, core.FindingQuery{RelatedTo: "finding-a"})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(related) != 2 {
		t.Fatalf("expected 2 findings related to finding-a (chain + dup), got %d", len(related))
	}

	// Find only chain findings
	chains, err := store.ListFindings(ctx, core.FindingQuery{RelationKind: core.RelChain})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain finding, got %d", len(chains))
	}
	if chains[0].ID != "chain-ab" {
		t.Errorf("expected chain-ab, got %s", chains[0].ID)
	}

	// Verify StatusDetail survived round-trip
	if chains[0].StatusDetail == nil {
		t.Fatal("StatusDetail lost on round-trip")
	}
	if chains[0].StatusDetail.Reason != "false-positive" {
		t.Errorf("expected reason false-positive, got %s", chains[0].StatusDetail.Reason)
	}
	if chains[0].StatusDetail.Author != "elasticloom" {
		t.Errorf("expected author elasticloom, got %s", chains[0].StatusDetail.Author)
	}

	// Verify Relations survived round-trip
	if len(chains[0].Relations) != 2 {
		t.Fatalf("expected 2 relations, got %d", len(chains[0].Relations))
	}
	if chains[0].Relations[0].Viable == nil || *chains[0].Relations[0].Viable != false {
		t.Error("expected viable=false on first relation")
	}
}
