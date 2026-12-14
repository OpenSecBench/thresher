package fs

import (
	"context"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestListFindings_CombinedParentIDAndStatus(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("analyzer")

	findings := []core.Finding{
		{ID: "parent-1", RuleID: "r1", Source: "analyzer", Severity: core.SeverityHigh, Title: "parent", Status: core.FindingOpen},
		{ID: "child-open", RuleID: "r1a", Source: "analyzer", Severity: core.SeverityMedium, Title: "child open", Status: core.FindingOpen, ParentID: "parent-1"},
		{ID: "child-dismissed", RuleID: "r1b", Source: "analyzer", Severity: core.SeverityMedium, Title: "child dismissed", Status: core.FindingDismissed, ParentID: "parent-1"},
		{ID: "child-custom", RuleID: "r1c", Source: "analyzer", Severity: core.SeverityLow, Title: "child custom", Status: "in-progress", ParentID: "parent-1"},
	}
	for _, f := range findings {
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatalf("write %s: %v", f.ID, err)
		}
	}

	// ParentID + Status: get only open children of parent-1
	results, err := store.ListFindings(ctx, core.FindingQuery{ParentID: "parent-1", Status: core.FindingOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 open child, got %d", len(results))
	}
	if results[0].ID != "child-open" {
		t.Errorf("expected child-open, got %s", results[0].ID)
	}

	// ParentID + Status custom string
	custom, err := store.ListFindings(ctx, core.FindingQuery{ParentID: "parent-1", Status: "in-progress"})
	if err != nil {
		t.Fatal(err)
	}
	if len(custom) != 1 || custom[0].ID != "child-custom" {
		t.Errorf("expected child-custom, got %v", custom)
	}
}

func TestListFindings_CombinedRelatedToAndKind(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("chain-tool")

	viable := true
	findings := []core.Finding{
		{
			ID: "f-chain", RuleID: "r1", Source: "chain-tool", Severity: core.SeverityHigh,
			Title: "chain finding", Status: core.FindingOpen,
			Relations: []core.FindingRelation{
				{Kind: core.RelChain, FindingID: "target-finding", Viable: &viable},
			},
		},
		{
			ID: "f-dup", RuleID: "r2", Source: "chain-tool", Severity: core.SeverityMedium,
			Title: "dup finding", Status: core.FindingOpen,
			Relations: []core.FindingRelation{
				{Kind: core.RelDuplicate, FindingID: "target-finding"},
			},
		},
		{
			ID: "f-both", RuleID: "r3", Source: "chain-tool", Severity: core.SeverityHigh,
			Title: "both kinds", Status: core.FindingOpen,
			Relations: []core.FindingRelation{
				{Kind: core.RelChain, FindingID: "target-finding"},
				{Kind: core.RelDuplicate, FindingID: "other-finding"},
			},
		},
	}
	for _, f := range findings {
		if err := store.WriteFinding(ctx, f); err != nil {
			t.Fatalf("write %s: %v", f.ID, err)
		}
	}

	// RelatedTo target-finding + RelationKind chain: f-chain and f-both
	results, err := store.ListFindings(ctx, core.FindingQuery{RelatedTo: "target-finding", RelationKind: core.RelChain})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 (chain + both), got %d", len(results))
	}
	ids := map[string]bool{}
	for _, f := range results {
		ids[f.ID] = true
	}
	if !ids["f-chain"] || !ids["f-both"] {
		t.Errorf("expected f-chain and f-both, got %v", ids)
	}

	// RelatedTo target-finding + RelationKind duplicate: f-dup AND f-both.
	// Filters are independent: f-both has a chain relation to target-finding (passes RelatedTo)
	// AND a duplicate relation to other-finding (passes RelationKind).
	dups, err := store.ListFindings(ctx, core.FindingQuery{RelatedTo: "target-finding", RelationKind: core.RelDuplicate})
	if err != nil {
		t.Fatal(err)
	}
	if len(dups) != 2 {
		t.Fatalf("expected f-dup + f-both, got %d", len(dups))
	}
	dupIDs := map[string]bool{}
	for _, f := range dups {
		dupIDs[f.ID] = true
	}
	if !dupIDs["f-dup"] || !dupIDs["f-both"] {
		t.Errorf("expected f-dup and f-both, got %v", dupIDs)
	}
}

func TestListFindings_EmptyRelationsSlice(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	f := core.Finding{
		ID: "empty-rels", RuleID: "r1", Source: "source",
		Severity: core.SeverityInfo, Title: "no relations",
		Status: core.FindingOpen, Relations: []core.FindingRelation{},
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	// Should not match RelatedTo queries
	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source", RelatedTo: "anything"})
	if len(results) != 0 {
		t.Errorf("empty relations should not match RelatedTo, got %d", len(results))
	}

	// Should not match RelationKind queries
	results, _ = store.ListFindings(ctx, core.FindingQuery{Source: "source", RelationKind: core.RelChain})
	if len(results) != 0 {
		t.Errorf("empty relations should not match RelationKind, got %d", len(results))
	}

	// Should match generic query
	results, _ = store.ListFindings(ctx, core.FindingQuery{Source: "source"})
	if len(results) != 1 {
		t.Errorf("expected 1 finding, got %d", len(results))
	}
}

func TestListFindings_NilViablePointer(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	viable := false
	f := core.Finding{
		ID: "mixed-viable", RuleID: "r1", Source: "source",
		Severity: core.SeverityHigh, Title: "mixed viable",
		Status: core.FindingOpen,
		Relations: []core.FindingRelation{
			{Kind: core.RelChain, FindingID: "f1", Viable: &viable},
			{Kind: core.RelChain, FindingID: "f2", Viable: nil},
			{Kind: core.RelChain, FindingID: "f3"},
		},
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source"})
	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(results))
	}

	rels := results[0].Relations
	if len(rels) != 3 {
		t.Fatalf("expected 3 relations, got %d", len(rels))
	}
	if rels[0].Viable == nil || *rels[0].Viable != false {
		t.Errorf("rel[0]: expected viable=false")
	}
	if rels[1].Viable != nil {
		t.Errorf("rel[1]: expected viable=nil, got %v", *rels[1].Viable)
	}
	if rels[2].Viable != nil {
		t.Errorf("rel[2]: expected viable=nil, got %v", *rels[2].Viable)
	}
}

func TestListFindings_ParentIDNonExistentParent(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	// Sub-finding whose parent doesn't exist in the store
	child := core.Finding{
		ID: "orphan-child", RuleID: "r1", Source: "source",
		Severity: core.SeverityMedium, Title: "orphaned sub-finding",
		Status: core.FindingOpen, ParentID: "nonexistent-parent-id",
	}
	if err := store.WriteFinding(ctx, child); err != nil {
		t.Fatal(err)
	}

	// Query by ParentID should still return it
	results, err := store.ListFindings(ctx, core.FindingQuery{ParentID: "nonexistent-parent-id"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1, got %d", len(results))
	}
	if results[0].ID != "orphan-child" {
		t.Errorf("expected orphan-child, got %s", results[0].ID)
	}

	// TopLevel should exclude it
	topLevel, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source", TopLevel: true})
	if len(topLevel) != 0 {
		t.Errorf("orphan child should be excluded from TopLevel, got %d", len(topLevel))
	}
}

func TestListFindings_CustomRelationKind(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	f := core.Finding{
		ID: "custom-rel", RuleID: "r1", Source: "source",
		Severity: core.SeverityHigh, Title: "custom relation kind",
		Status: core.FindingOpen,
		Relations: []core.FindingRelation{
			{Kind: "blocks", FindingID: "other-finding", Label: "this blocks deployment"},
		},
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	// Query with custom RelationKind
	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source", RelationKind: "blocks"})
	if len(results) != 1 {
		t.Fatalf("expected 1 finding with 'blocks' relation, got %d", len(results))
	}
	if results[0].Relations[0].Label != "this blocks deployment" {
		t.Errorf("label not preserved: %s", results[0].Relations[0].Label)
	}

	// Should not match well-known kinds
	chains, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source", RelationKind: core.RelChain})
	if len(chains) != 0 {
		t.Errorf("custom 'blocks' should not match chain query, got %d", len(chains))
	}
}

func TestListFindings_StatusDetailTimestamp(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	ts := time.Date(2026, 12, 1, 15, 30, 0, 0, time.UTC)
	f := core.Finding{
		ID: "ts-test", RuleID: "r1", Source: "source",
		Severity: core.SeverityMedium, Title: "timestamp test",
		Status:   core.FindingDismissed,
		StatusDetail: &core.StatusDetail{
			Reason:    "false-positive",
			Timestamp: ts,
		},
	}
	if err := store.WriteFinding(ctx, f); err != nil {
		t.Fatal(err)
	}

	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source"})
	if len(results) != 1 {
		t.Fatalf("expected 1, got %d", len(results))
	}
	if results[0].StatusDetail == nil {
		t.Fatal("StatusDetail nil after round-trip")
	}
	if !results[0].StatusDetail.Timestamp.Equal(ts) {
		t.Errorf("StatusDetail.Timestamp: got %v, want %v", results[0].StatusDetail.Timestamp, ts)
	}
}

func TestListFindings_TopLevelWithLimit(t *testing.T) {
	dir := t.TempDir()
	store := New(dir)
	ctx := context.Background()
	store.Init("source")

	for i := 0; i < 5; i++ {
		store.WriteFinding(ctx, core.Finding{
			ID: "top-" + string(rune('a'+i)), RuleID: "r1", Source: "source",
			Severity: core.SeverityInfo, Title: "top-level", Status: core.FindingOpen,
		})
	}
	for i := 0; i < 3; i++ {
		store.WriteFinding(ctx, core.Finding{
			ID: "child-" + string(rune('a'+i)), RuleID: "r2", Source: "source",
			Severity: core.SeverityInfo, Title: "child", Status: core.FindingOpen,
			ParentID: "top-a",
		})
	}

	// TopLevel with limit
	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "source", TopLevel: true, Limit: 3})
	if len(results) != 3 {
		t.Errorf("expected 3 (limited), got %d", len(results))
	}
	for _, f := range results {
		if f.ParentID != "" {
			t.Errorf("TopLevel+Limit returned child: %s", f.ID)
		}
	}
}
