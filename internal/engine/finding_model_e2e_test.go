package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/store/fs"
)

// TestE2E_FindingModel_ModuleEmitsRichFindings verifies that the full scan pipeline
// preserves StatusDetail, Relations, and ParentID on findings emitted by modules.
func TestE2E_FindingModel_ModuleEmitsRichFindings(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "chain-analyzer", `
cat > /dev/null
# Parent finding
echo '{"type":"finding","finding":{"rule_id":"ssrf-01","severity":"high","title":"SSRF bypass","location":{"file":"main.go","start_line":10}}}'
# Sub-finding with parent_id and dismissed status
echo '{"type":"finding","finding":{"rule_id":"ssrf-01-detail","severity":"medium","title":"SSRF via URL parameter","parent_id":"PARENT_PLACEHOLDER","status":"dismissed","status_detail":{"reason":"false-positive","rationale":"input is validated upstream","author":"chain-analyzer"},"location":{"file":"main.go","start_line":12}}}'
# Finding with relations
echo '{"type":"finding","finding":{"rule_id":"chain-ssrf-traversal","severity":"critical","title":"SSRF + path traversal chain","status":"needs-triage","relations":[{"kind":"chain","finding_id":"PARENT_PLACEHOLDER","label":"SSRF provides network access","viable":false},{"kind":"chain","finding_id":"other-finding","label":"traversal provides write"}],"location":{"file":"main.go","start_line":15}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "chain-analyzer",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	ctx := context.Background()

	result, err := eng.RunModule(ctx, "chain-analyzer")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(result.Findings))
	}

	byRule := make(map[string]core.Finding)
	for _, f := range result.Findings {
		byRule[f.RuleID] = f
	}

	// Verify parent finding got default open status
	parent := byRule["ssrf-01"]
	if parent.Status != core.FindingOpen {
		t.Errorf("ssrf-01: expected open, got %s", parent.Status)
	}

	// Verify sub-finding preserved dismissed status and status_detail
	detail := byRule["ssrf-01-detail"]
	if detail.Status != core.FindingDismissed {
		t.Errorf("ssrf-01-detail: expected dismissed, got %s", detail.Status)
	}
	if detail.StatusDetail == nil {
		t.Fatal("ssrf-01-detail: StatusDetail is nil")
	}
	if detail.StatusDetail.Reason != "false-positive" {
		t.Errorf("ssrf-01-detail: expected reason false-positive, got %s", detail.StatusDetail.Reason)
	}
	if detail.StatusDetail.Rationale != "input is validated upstream" {
		t.Errorf("ssrf-01-detail: rationale not preserved")
	}
	if detail.StatusDetail.Author != "chain-analyzer" {
		t.Errorf("ssrf-01-detail: author not preserved")
	}
	// ParentID is set by the module, but note the value was literal "PARENT_PLACEHOLDER"
	// (in real usage it'd be a real ID; here we just verify the field round-trips)
	if detail.ParentID != "PARENT_PLACEHOLDER" {
		t.Errorf("ssrf-01-detail: expected parent_id PARENT_PLACEHOLDER, got %s", detail.ParentID)
	}

	// Verify chain finding preserved custom status and relations
	chain := byRule["chain-ssrf-traversal"]
	if chain.Status != "needs-triage" {
		t.Errorf("chain: expected needs-triage, got %s", chain.Status)
	}
	if len(chain.Relations) != 2 {
		t.Fatalf("chain: expected 2 relations, got %d", len(chain.Relations))
	}
	if chain.Relations[0].Kind != core.RelChain {
		t.Errorf("chain rel[0]: expected kind chain, got %s", chain.Relations[0].Kind)
	}
	if chain.Relations[0].Label != "SSRF provides network access" {
		t.Errorf("chain rel[0]: label not preserved")
	}
	if chain.Relations[0].Viable == nil || *chain.Relations[0].Viable != false {
		t.Errorf("chain rel[0]: expected viable=false")
	}
	if chain.Relations[1].Viable != nil {
		t.Errorf("chain rel[1]: expected viable=nil (omitted), got %v", *chain.Relations[1].Viable)
	}

	// Now verify the store round-trip: query back from the store
	stored, err := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "chain-analyzer"})
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 {
		t.Fatalf("stored: expected 3, got %d", len(stored))
	}

	storedByRule := make(map[string]core.Finding)
	for _, f := range stored {
		storedByRule[f.RuleID] = f
	}

	// Store round-trip: status_detail
	storedDetail := storedByRule["ssrf-01-detail"]
	if storedDetail.StatusDetail == nil || storedDetail.StatusDetail.Reason != "false-positive" {
		t.Error("store round-trip: StatusDetail not preserved")
	}

	// Store round-trip: relations
	storedChain := storedByRule["chain-ssrf-traversal"]
	if len(storedChain.Relations) != 2 {
		t.Fatalf("store round-trip: expected 2 relations, got %d", len(storedChain.Relations))
	}
	if storedChain.Relations[0].Viable == nil || *storedChain.Relations[0].Viable != false {
		t.Error("store round-trip: viable pointer not preserved")
	}

	// Store round-trip: parent_id
	if storedDetail.ParentID != "PARENT_PLACEHOLDER" {
		t.Errorf("store round-trip: parent_id not preserved, got %s", storedDetail.ParentID)
	}
}

// TestE2E_FindingModel_ReconciliationPreservesCustomStatus verifies that
// reconciliation only auto-transitions findings with open or absent status.
// A finding with a custom status (e.g. "needs-triage") should NOT be marked
// fixed when the tool stops reporting it.
func TestE2E_FindingModel_ReconciliationPreservesCustomStatus(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	// First run: module emits 3 findings with different statuses
	mod1 := writeModule(t, "status-scanner", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"vuln-open","severity":"high","title":"open one","location":{"file":"main.go","start_line":1}}}'
echo '{"type":"finding","finding":{"rule_id":"vuln-triage","severity":"high","title":"needs triage","status":"needs-triage","location":{"file":"main.go","start_line":5}}}'
echo '{"type":"finding","finding":{"rule_id":"vuln-dismissed","severity":"medium","title":"dismissed","status":"dismissed","status_detail":{"reason":"false-positive"},"location":{"file":"main.go","start_line":10}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "status-scanner",
		Command: mod1,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.Force = true
	ctx := context.Background()

	r1, err := eng.RunModule(ctx, "status-scanner")
	if err != nil {
		t.Fatal(err)
	}
	if len(r1.Findings) != 3 {
		t.Fatalf("first run: expected 3 findings, got %d", len(r1.Findings))
	}

	// Second run: module now reports NONE of the findings (all gone)
	mod2 := writeModule(t, "status-scanner-empty", `cat > /dev/null`)
	eng.Config.Modules[0].Command = mod2

	// Force a file change so the coarse cache doesn't skip the run
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main // v2"), 0644)

	_, err = eng.RunModule(ctx, "status-scanner")
	if err != nil {
		t.Fatal(err)
	}

	// Check what happened to each finding
	all, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "status-scanner"})
	byRule := make(map[string]core.Finding)
	for _, f := range all {
		byRule[f.RuleID] = f
	}

	// Open finding should be marked fixed (reconciliation transitions open → fixed)
	if f := byRule["vuln-open"]; f.Status != core.FindingFixed {
		t.Errorf("vuln-open: expected fixed, got %s (reconciliation should auto-fix open findings)", f.Status)
	}

	// Custom "needs-triage" status should NOT be touched by reconciliation
	if f := byRule["vuln-triage"]; f.Status != "needs-triage" {
		t.Errorf("vuln-triage: expected needs-triage (preserved), got %s (reconciliation should skip custom statuses)", f.Status)
	}

	// Dismissed status should NOT be touched by reconciliation
	if f := byRule["vuln-dismissed"]; f.Status != core.FindingDismissed {
		t.Errorf("vuln-dismissed: expected dismissed (preserved), got %s", f.Status)
	}
	// And its status_detail should survive
	if f := byRule["vuln-dismissed"]; f.StatusDetail == nil || f.StatusDetail.Reason != "false-positive" {
		t.Error("vuln-dismissed: StatusDetail not preserved through reconciliation")
	}
}

// TestE2E_FindingModel_ImportPreservesRelationsAndParentID verifies that
// importing JSON findings with relations and parent_id preserves those fields.
func TestE2E_FindingModel_ImportPreservesRelationsAndParentID(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `[
  {"rule_id":"vuln-parent","severity":"high","title":"Root vulnerability","location":{"file":"main.go","start_line":1}},
  {"rule_id":"vuln-child","severity":"medium","title":"Sub-finding","parent_id":"vuln-parent","location":{"file":"main.go","start_line":5},"status_detail":{"reason":"decomposed","rationale":"isolated aspect of parent"}},
  {"rule_id":"vuln-chained","severity":"critical","title":"Chained exploit","location":{"file":"main.go","start_line":10},"relations":[{"kind":"chain","finding_id":"vuln-parent","label":"entry point","viable":true},{"kind":"variant","finding_id":"other-tool-finding","source":"external-scanner"}]}
]`
	jsonPath := filepath.Join(dir, "rich-findings.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	ctx := context.Background()

	result, err := eng.Import(ctx, []string{jsonPath}, "rich-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(result.Findings))
	}

	byRule := make(map[string]core.Finding)
	for _, f := range result.Findings {
		byRule[f.RuleID] = f
	}

	// Import always sets status to open (by design), but other fields survive
	child := byRule["vuln-child"]
	if child.ParentID != "vuln-parent" {
		t.Errorf("child: expected parent_id vuln-parent, got %q", child.ParentID)
	}
	if child.StatusDetail == nil {
		t.Fatal("child: StatusDetail lost on import")
	}
	if child.StatusDetail.Reason != "decomposed" {
		t.Errorf("child: expected reason decomposed, got %s", child.StatusDetail.Reason)
	}

	chained := byRule["vuln-chained"]
	if len(chained.Relations) != 2 {
		t.Fatalf("chained: expected 2 relations, got %d", len(chained.Relations))
	}
	if chained.Relations[0].Kind != core.RelChain {
		t.Errorf("chained rel[0]: expected chain, got %s", chained.Relations[0].Kind)
	}
	if chained.Relations[0].Viable == nil || *chained.Relations[0].Viable != true {
		t.Error("chained rel[0]: viable=true not preserved")
	}
	if chained.Relations[1].Kind != core.RelVariant {
		t.Errorf("chained rel[1]: expected variant, got %s", chained.Relations[1].Kind)
	}
	if chained.Relations[1].Source != "external-scanner" {
		t.Errorf("chained rel[1]: source not preserved, got %q", chained.Relations[1].Source)
	}

	// Verify store round-trip via query
	stored, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-tool", RelationKind: core.RelChain})
	if len(stored) != 1 {
		t.Fatalf("expected 1 finding with chain relation, got %d", len(stored))
	}
	if stored[0].RuleID != "vuln-chained" {
		t.Errorf("expected vuln-chained, got %s", stored[0].RuleID)
	}
}

// TestE2E_FindingModel_PipelineRelations verifies that in a pipeline,
// an upstream module's findings can be referenced by relations in downstream findings.
func TestE2E_FindingModel_PipelineRelations(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	// Upstream: emits a finding + an artifact
	upPath := writeModule(t, "sast", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"sqli-01","severity":"high","title":"SQL injection","location":{"file":"main.go","start_line":10}}}'
echo '{"type":"artifact","artifact":{"kind":"json","inline":true,"content":"{\"sast_findings\":[\"sqli-01\"]}"}}'
`)

	// Downstream: receives artifacts, emits finding with chain relation to upstream
	downPath := writeModule(t, "chain-eval", `
INPUT=$(cat)
NUM=$(echo "$INPUT" | jq '.input_artifacts | length')
if [ "$NUM" -gt 0 ]; then
  echo '{"type":"finding","finding":{"rule_id":"chain-sqli-rce","severity":"critical","title":"SQL injection to RCE chain","status":"needs-verification","relations":[{"kind":"chain","finding_id":"upstream-sqli","label":"SQLi provides query control","viable":true}],"location":{"file":"main.go","start_line":10}}}'
fi
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{
		{Name: "sast", Command: upPath, Timeout: 10 * time.Second, Scope: "target"},
		{Name: "chain-eval", Command: downPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"sast"}},
	})
	ctx := context.Background()

	results, err := eng.RunAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	// Upstream should produce finding + artifact
	if len(results[0].Findings) != 1 {
		t.Fatalf("sast: expected 1 finding, got %d", len(results[0].Findings))
	}
	if len(results[0].Artifacts) != 2 {
		t.Fatalf("sast: expected 2 artifacts (1 explicit + 1 findings digest), got %d", len(results[0].Artifacts))
	}

	// Downstream should produce finding with relations and custom status
	if len(results[1].Findings) != 1 {
		t.Fatalf("chain-eval: expected 1 finding, got %d", len(results[1].Findings))
	}
	chainFinding := results[1].Findings[0]
	if chainFinding.Status != "needs-verification" {
		t.Errorf("chain-eval: expected status needs-verification, got %s", chainFinding.Status)
	}
	if len(chainFinding.Relations) != 1 {
		t.Fatalf("chain-eval: expected 1 relation, got %d", len(chainFinding.Relations))
	}
	if chainFinding.Relations[0].Kind != core.RelChain {
		t.Errorf("chain-eval rel: expected chain, got %s", chainFinding.Relations[0].Kind)
	}
	if chainFinding.Relations[0].Viable == nil || *chainFinding.Relations[0].Viable != true {
		t.Error("chain-eval rel: viable not preserved")
	}

	// Verify both sources' findings are stored
	allFindings, _ := eng.Store.ListFindings(ctx, core.FindingQuery{})
	if len(allFindings) != 2 {
		t.Errorf("expected 2 total findings in store, got %d", len(allFindings))
	}
}

// TestE2E_FindingModel_DiffWithEnrichedFindings verifies that the diff mechanism
// correctly handles findings with the new model fields.
func TestE2E_FindingModel_DiffWithEnrichedFindings(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	// First run: emit a finding with relations
	mod1 := writeModule(t, "enriched-v1", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"old-vuln","severity":"high","title":"old finding","status":"needs-triage","relations":[{"kind":"duplicate","finding_id":"external-123"}],"location":{"file":"main.go","start_line":1}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "enriched",
		Command: mod1,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.Force = true
	ctx := context.Background()

	eng.RunModule(ctx, "enriched")

	// Second run: different finding with parent_id
	mod2 := writeModule(t, "enriched-v2", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"new-parent","severity":"critical","title":"new parent","location":{"file":"main.go","start_line":5}}}'
echo '{"type":"finding","finding":{"rule_id":"new-child","severity":"medium","title":"new child","parent_id":"new-parent-placeholder","location":{"file":"main.go","start_line":8}}}'
`)
	eng.Config.Modules[0].Command = mod2
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main // v2"), 0644)

	eng.RunModule(ctx, "enriched")

	diff, beforeID, afterID, err := eng.DiffLatest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if diff == nil {
		t.Fatal("expected diff, got nil")
	}
	if beforeID == "" || afterID == "" {
		t.Fatal("expected non-empty snapshot IDs")
	}

	// old-vuln had custom status "needs-triage" so reconciliation won't mark it fixed,
	// but it should still appear in the diff context
	if len(diff.New) == 0 {
		t.Error("expected at least one new finding (new-parent or new-child)")
	}
}

// TestE2E_FindingModel_QueryFiltersOnRichFindings exercises combined query filters
// on findings with the new model fields.
func TestE2E_FindingModel_QueryFiltersOnRichFindings(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "rich-emitter", `
cat > /dev/null
# Parent: open
echo '{"type":"finding","finding":{"rule_id":"parent-1","severity":"high","title":"parent","location":{"file":"main.go","start_line":1}}}'
# Child 1: dismissed, with relation
echo '{"type":"finding","finding":{"rule_id":"child-1","severity":"medium","title":"child dismissed","parent_id":"PARENT_1","status":"dismissed","status_detail":{"reason":"wontfix"},"relations":[{"kind":"mitigates","finding_id":"PARENT_1"}],"location":{"file":"main.go","start_line":2}}}'
# Child 2: open, with duplicate relation
echo '{"type":"finding","finding":{"rule_id":"child-2","severity":"low","title":"child open","parent_id":"PARENT_1","relations":[{"kind":"duplicate","finding_id":"external-dup"}],"location":{"file":"main.go","start_line":3}}}'
# Unrelated: has chain relation
echo '{"type":"finding","finding":{"rule_id":"unrelated","severity":"critical","title":"unrelated chain","relations":[{"kind":"chain","finding_id":"PARENT_1"},{"kind":"chain","finding_id":"other-finding"}],"location":{"file":"main.go","start_line":10}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "rich-emitter",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	ctx := context.Background()

	result, err := eng.RunModule(ctx, "rich-emitter")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(result.Findings))
	}

	// TopLevel: should exclude children (child-1 and child-2 have parent_id)
	topLevel, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-emitter", TopLevel: true})
	if len(topLevel) != 2 {
		t.Errorf("TopLevel: expected 2 (parent + unrelated), got %d", len(topLevel))
	}
	for _, f := range topLevel {
		if f.ParentID != "" {
			t.Errorf("TopLevel returned child with parent_id=%s", f.ParentID)
		}
	}

	// RelatedTo PARENT_1: child-1 (mitigates) and unrelated (chain) reference it in Relations.
	// child-2 has ParentID=PARENT_1 but its relation references "external-dup", not PARENT_1.
	relatedToParent, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-emitter", RelatedTo: "PARENT_1"})
	if len(relatedToParent) != 2 {
		t.Errorf("RelatedTo PARENT_1: expected 2 (child-1 + unrelated), got %d", len(relatedToParent))
	}

	// RelationKind chain: only unrelated has chain relations
	chains, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-emitter", RelationKind: core.RelChain})
	if len(chains) != 1 {
		t.Errorf("RelationKind chain: expected 1, got %d", len(chains))
	}
	if len(chains) > 0 && chains[0].RuleID != "unrelated" {
		t.Errorf("RelationKind chain: expected unrelated, got %s", chains[0].RuleID)
	}

	// RelationKind duplicate: only child-2
	dups, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-emitter", RelationKind: core.RelDuplicate})
	if len(dups) != 1 {
		t.Errorf("RelationKind duplicate: expected 1, got %d", len(dups))
	}
	if len(dups) > 0 && dups[0].RuleID != "child-2" {
		t.Errorf("RelationKind duplicate: expected child-2, got %s", dups[0].RuleID)
	}

	// Status filter: dismissed findings
	dismissed, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "rich-emitter", Status: core.FindingDismissed})
	if len(dismissed) != 1 {
		t.Errorf("Status dismissed: expected 1, got %d", len(dismissed))
	}
}

// TestE2E_FindingModel_ImportWrappedJSONWithRelations verifies the {"findings":[...]}
// wrapper format preserves the new fields.
func TestE2E_FindingModel_ImportWrappedJSONWithRelations(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `{"findings":[
  {"rule_id":"wrapped-vuln","severity":"high","title":"wrapped finding","location":{"file":"main.go","start_line":1},"status_detail":{"reason":"confirmed","author":"security-team"},"relations":[{"kind":"supersedes","finding_id":"old-vuln-123"}],"parent_id":"campaign-2024"}
]}`
	jsonPath := filepath.Join(dir, "wrapped.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{jsonPath}, "wrapped-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.ParentID != "campaign-2024" {
		t.Errorf("parent_id not preserved: %q", f.ParentID)
	}
	if f.StatusDetail == nil || f.StatusDetail.Author != "security-team" {
		t.Error("status_detail not preserved through wrapped JSON import")
	}
	if len(f.Relations) != 1 || f.Relations[0].Kind != core.RelSupersedes {
		t.Error("relations not preserved through wrapped JSON import")
	}
}

// TestE2E_FindingModel_ReconciliationTransitionsAbsentToFixed verifies that
// reconciliation handles the absent→fixed transition correctly, while leaving
// custom statuses alone.
func TestE2E_FindingModel_ReconciliationTransitionsAbsentToFixed(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init("reconcile-mod")
	ctx := context.Background()

	// Pre-seed findings with various statuses
	for _, f := range []core.Finding{
		{ID: "f-open", RuleID: "r1", Source: "reconcile-mod", Severity: core.SeverityHigh, Title: "open", Status: core.FindingOpen, Metadata: map[string]any{"target": filepath.Base(dir)}},
		{ID: "f-absent", RuleID: "r2", Source: "reconcile-mod", Severity: core.SeverityHigh, Title: "absent", Status: core.FindingAbsent, Metadata: map[string]any{"target": filepath.Base(dir)}},
		{ID: "f-suppressed", RuleID: "r3", Source: "reconcile-mod", Severity: core.SeverityHigh, Title: "suppressed", Status: core.FindingSuppressed, Metadata: map[string]any{"target": filepath.Base(dir)}},
		{ID: "f-custom", RuleID: "r4", Source: "reconcile-mod", Severity: core.SeverityHigh, Title: "custom", Status: "under-review", StatusDetail: &core.StatusDetail{Reason: "pending team decision"}, Metadata: map[string]any{"target": filepath.Base(dir)}},
	} {
		store.WriteFinding(ctx, f)
	}

	// Module emits nothing — all previous findings are "gone"
	modPath := writeModule(t, "reconcile-mod", `cat > /dev/null`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "reconcile-mod",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	eng.RunModule(ctx, "reconcile-mod")

	all, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "reconcile-mod"})
	byID := make(map[string]core.Finding)
	for _, f := range all {
		byID[f.ID] = f
	}

	// Open → Fixed
	if byID["f-open"].Status != core.FindingFixed {
		t.Errorf("f-open: expected fixed, got %s", byID["f-open"].Status)
	}
	// Absent → Fixed
	if byID["f-absent"].Status != core.FindingFixed {
		t.Errorf("f-absent: expected fixed, got %s", byID["f-absent"].Status)
	}
	// Suppressed → unchanged (reconciliation skips non-open/non-absent)
	if byID["f-suppressed"].Status != core.FindingSuppressed {
		t.Errorf("f-suppressed: expected suppressed (unchanged), got %s", byID["f-suppressed"].Status)
	}
	// Custom → unchanged
	if byID["f-custom"].Status != "under-review" {
		t.Errorf("f-custom: expected under-review (unchanged), got %s", byID["f-custom"].Status)
	}
	if byID["f-custom"].StatusDetail == nil || byID["f-custom"].StatusDetail.Reason != "pending team decision" {
		t.Error("f-custom: StatusDetail lost during reconciliation skip")
	}
}

// TestE2E_FindingModel_JSONRoundTrip verifies that all new fields serialize
// and deserialize correctly through the JSON store.
func TestE2E_FindingModel_JSONRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := fs.New(dir)
	store.Init("roundtrip-source")
	ctx := context.Background()

	viable := true
	ts := time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC)

	original := core.Finding{
		ID:       "roundtrip-test",
		RuleID:   "test-rule",
		Source:   "roundtrip-source",
		Severity: core.SeverityHigh,
		Title:    "round-trip test finding",
		Status:   "custom-status-value",
		StatusDetail: &core.StatusDetail{
			Reason:    "custom-reason",
			Rationale: "detailed explanation here",
			Author:    "test-author",
			Timestamp: ts,
		},
		Relations: []core.FindingRelation{
			{Kind: core.RelChain, FindingID: "other-1", Label: "step 1", Viable: &viable, Source: "tool-a"},
			{Kind: "custom-relation-kind", FindingID: "other-2"},
			{Kind: core.RelDuplicate, FindingID: "other-3", Viable: nil},
		},
		ParentID:  "parent-finding-id",
		FirstSeen: ts,
		LastSeen:  ts,
		Location:  &core.Location{File: "test.go", StartLine: 42},
	}

	if err := store.WriteFinding(ctx, original); err != nil {
		t.Fatalf("write: %v", err)
	}

	results, err := store.ListFindings(ctx, core.FindingQuery{Source: "roundtrip-source"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(results))
	}

	got := results[0]

	// Status: custom string preserved
	if got.Status != "custom-status-value" {
		t.Errorf("status: expected custom-status-value, got %s", got.Status)
	}

	// StatusDetail
	if got.StatusDetail == nil {
		t.Fatal("StatusDetail is nil after round-trip")
	}
	if got.StatusDetail.Reason != "custom-reason" {
		t.Errorf("StatusDetail.Reason: %s", got.StatusDetail.Reason)
	}
	if got.StatusDetail.Rationale != "detailed explanation here" {
		t.Errorf("StatusDetail.Rationale: %s", got.StatusDetail.Rationale)
	}
	if got.StatusDetail.Author != "test-author" {
		t.Errorf("StatusDetail.Author: %s", got.StatusDetail.Author)
	}
	if !got.StatusDetail.Timestamp.Equal(ts) {
		t.Errorf("StatusDetail.Timestamp: %v, want %v", got.StatusDetail.Timestamp, ts)
	}

	// Relations
	if len(got.Relations) != 3 {
		t.Fatalf("expected 3 relations, got %d", len(got.Relations))
	}
	// First: all fields populated
	r0 := got.Relations[0]
	if r0.Kind != core.RelChain || r0.FindingID != "other-1" || r0.Label != "step 1" || r0.Source != "tool-a" {
		t.Errorf("relation[0] fields: %+v", r0)
	}
	if r0.Viable == nil || *r0.Viable != true {
		t.Error("relation[0] viable should be true")
	}
	// Second: custom kind, minimal fields
	r1 := got.Relations[1]
	if r1.Kind != "custom-relation-kind" || r1.FindingID != "other-2" {
		t.Errorf("relation[1] fields: %+v", r1)
	}
	if r1.Label != "" || r1.Source != "" || r1.Viable != nil {
		t.Errorf("relation[1] should have empty optional fields: %+v", r1)
	}
	// Third: nil viable preserved as nil
	r2 := got.Relations[2]
	if r2.Viable != nil {
		t.Errorf("relation[2] viable should be nil, got %v", *r2.Viable)
	}

	// ParentID
	if got.ParentID != "parent-finding-id" {
		t.Errorf("ParentID: %s", got.ParentID)
	}

	// Verify JSON output includes the fields
	data, _ := json.Marshal(got)
	jsonStr := string(data)
	for _, expected := range []string{
		`"status_detail"`, `"custom-reason"`, `"custom-status-value"`,
		`"relations"`, `"custom-relation-kind"`, `"parent_id"`,
	} {
		if !strings.Contains(jsonStr, expected) {
			t.Errorf("JSON output missing %s", expected)
		}
	}
}
