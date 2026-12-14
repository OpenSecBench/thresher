package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/store/fs"
)

// scenarioEngine builds an engine with configurable ref, base ref, and modules.
// All modules share the same store so snapshots accumulate across calls.
type scenarioEngine struct {
	t        *testing.T
	targetDir string
	storeDir  string
	store     *fs.FSStore
	modules   []core.ModuleSpec
	pipelines []config.PipelineSpec
}

func newScenario(t *testing.T) *scenarioEngine {
	t.Helper()
	dir := setupTarget(t, map[string]string{
		"main.go":           "package main\nfunc main() {}",
		"auth/login.go":     "package auth\nfunc Login() {}",
		"db/queries.go":     "package db\nfunc Query(sql string) {}",
	})
	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))
	return &scenarioEngine{
		t:         t,
		targetDir: dir,
		storeDir:  storeDir,
		store:     store,
	}
}

func (s *scenarioEngine) engine(ref string, runCtx *core.RunContext) *Engine {
	s.t.Helper()
	cfg := &config.Config{
		Modules:   s.modules,
		Pipelines: s.pipelines,
	}
	cfg.Target.Path = s.targetDir
	cfg.Target.Name = filepath.Base(s.targetDir)
	cfg.Target.Ref = ref
	cfg.Store.Path = s.storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, s.store)
	eng.Registry = fs.NewFileRegistry(s.storeDir)
	eng.RunContext = runCtx
	return eng
}

func (s *scenarioEngine) writeModule(name, script string) string {
	s.t.Helper()
	modDir := filepath.Join(s.t.TempDir(), name)
	os.MkdirAll(modDir, 0o755)
	path := filepath.Join(modDir, name+".sh")
	full := "#!/bin/bash\nset -euo pipefail\ncat > /dev/null\n" + script
	if err := os.WriteFile(path, []byte(full), 0o755); err != nil {
		s.t.Fatal(err)
	}
	return path
}

// assertStatus checks a module result has the expected status.
func assertStatus(t *testing.T, label string, result *core.ModuleResult, want core.RunStatus) {
	t.Helper()
	if result.Status != want {
		t.Errorf("[%s] status: got %s, want %s", label, result.Status, want)
	}
}

func assertFindingCount(t *testing.T, label string, result *core.ModuleResult, want int) {
	t.Helper()
	if len(result.Findings) != want {
		t.Errorf("[%s] findings: got %d, want %d", label, len(result.Findings), want)
	}
}

// --- Scenario: Full branch lifecycle ---

func TestScenario_BranchLifecycle(t *testing.T) {
	sc := newScenario(t)

	// SCA module: always finds 2 vulns. cache:false so it re-runs every time.
	cacheOff := false
	scaPath := sc.writeModule("sca", `
echo '{"type":"finding","finding":{"rule_id":"CVE-2024-001","severity":"high","title":"Vuln A","location":{"file":"db/queries.go","start_line":2}}}'
echo '{"type":"finding","finding":{"rule_id":"CVE-2024-002","severity":"medium","title":"Vuln B","location":{"file":"auth/login.go","start_line":2}}}'
echo '{"type":"summary"}'
`)

	// SAST module: finds 1 issue. cacheable.
	sastPath := sc.writeModule("sast", `
echo '{"type":"finding","finding":{"rule_id":"sqli-001","severity":"high","title":"SQL injection","location":{"file":"db/queries.go","start_line":2}}}'
echo '{"type":"summary"}'
`)

	sc.modules = []core.ModuleSpec{
		{Name: "sca", Command: scaPath, Timeout: 5 * time.Second, Scope: "target", Cache: &cacheOff},
		{Name: "sast", Command: sastPath, Timeout: 5 * time.Second, Scope: "target"},
	}

	ctx := context.Background()

	// === Step 1: First scan on main ===
	t.Run("step1_first_scan_main", func(t *testing.T) {
		eng := sc.engine("main", nil)
		r1, err := eng.RunModule(ctx, "sca")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca", r1, core.StatusSuccess)
		assertFindingCount(t, "sca", r1, 2)

		r2, err := eng.RunModule(ctx, "sast")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sast", r2, core.StatusSuccess)
		assertFindingCount(t, "sast", r2, 1)
	})

	// === Step 2: Same scan on main, nothing changed ===
	t.Run("step2_cached_main", func(t *testing.T) {
		eng := sc.engine("main", nil)

		// SCA has cache:false → should run again
		r1, err := eng.RunModule(ctx, "sca")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca re-run", r1, core.StatusSuccess)
		assertFindingCount(t, "sca re-run", r1, 2)

		// SAST is cacheable, nothing changed → should skip
		r2, err := eng.RunModule(ctx, "sast")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sast cached", r2, core.StatusSkipped)
	})

	// === Step 3: Verify snapshots exist on main ===
	t.Run("step3_snapshots_exist", func(t *testing.T) {
		snaps, err := sc.store.ListSnapshots(ctx, core.SnapshotQuery{
			Target: filepath.Base(sc.targetDir),
			Ref:    "main",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(snaps) < 2 {
			t.Fatalf("expected at least 2 snapshots on main, got %d", len(snaps))
		}
		// Most recent should have sca with success
		latest := snaps[0]
		for name, prov := range latest.Provenance {
			if prov.Status != core.StatusSuccess && prov.Status != core.StatusSkipped {
				t.Errorf("snapshot module %s has unexpected status %s", name, prov.Status)
			}
		}
	})

	// === Step 4: New branch feature-x, base=main ===
	t.Run("step4_feature_branch", func(t *testing.T) {
		eng := sc.engine("feature-x", &core.RunContext{
			Mode:    core.ModeCI,
			Trigger: core.TriggerPullRequest,
			BaseRef: "main",
		})

		// SCA runs (cache:false)
		r1, err := eng.RunModule(ctx, "sca")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca on feature", r1, core.StatusSuccess)

		// SAST: code hasn't changed, but this is a new ref with no prior snapshot.
		// Registry tracks by ref, so first run on feature-x should execute.
		r2, err := eng.RunModule(ctx, "sast")
		if err != nil {
			t.Fatal(err)
		}
		// First run on this ref — should run (not cached)
		assertStatus(t, "sast on feature (first run)", r2, core.StatusSuccess)
	})

	// === Step 5: @base resolves to main's snapshot ===
	t.Run("step5_base_resolution", func(t *testing.T) {
		eng := sc.engine("feature-x", &core.RunContext{
			Mode:    core.ModeCI,
			Trigger: core.TriggerPullRequest,
			BaseRef: "main",
		})
		target := eng.Config.ResolveTarget()
		arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "main")
		if len(arts) == 0 {
			t.Fatal("@base should resolve sca artifacts from main")
		}
	})

	// === Step 6: @previous resolves to most recent successful ===
	t.Run("step6_previous_resolution", func(t *testing.T) {
		eng := sc.engine("feature-x", nil)
		target := eng.Config.ResolveTarget()

		arts := eng.resolveHistorical(ctx, target, "sca", "")
		if len(arts) == 0 {
			t.Fatal("@previous should find a successful sca snapshot")
		}
	})

	// === Step 7: Set baseline, verify @baseline ===
	t.Run("step7_baseline", func(t *testing.T) {
		targetName := filepath.Base(sc.targetDir)

		// Get the latest main snapshot
		snaps, err := sc.store.ListSnapshots(ctx, core.SnapshotQuery{
			Target: targetName, Ref: "main", Limit: 1,
		})
		if err != nil || len(snaps) == 0 {
			t.Fatal("no main snapshots to pin")
		}
		baselineSnap := snaps[0]

		// Pin it
		if err := sc.store.SetBaseline(ctx, targetName, baselineSnap.ID); err != nil {
			t.Fatal(err)
		}

		// Resolve @baseline
		eng := sc.engine("feature-x", nil)
		target := eng.Config.ResolveTarget()
		arts := eng.resolveBaseline(ctx, target, "sca")
		if len(arts) == 0 {
			t.Fatal("@baseline should resolve sca from pinned snapshot")
		}
		if arts[0].Labels["thresher.input.snapshot"] != baselineSnap.ID {
			t.Errorf("expected snapshot %s, got %s", baselineSnap.ID, arts[0].Labels["thresher.input.snapshot"])
		}
	})

	// === Step 8: @ref:main resolves explicitly ===
	t.Run("step8_ref_explicit", func(t *testing.T) {
		eng := sc.engine("feature-x", nil)
		target := eng.Config.ResolveTarget()

		arts := eng.resolveHistorical(ctx, target, "sca", "main")
		if len(arts) == 0 {
			t.Fatal("@ref:main should resolve sca artifacts from main")
		}

		arts = eng.resolveHistorical(ctx, target, "sca", "nonexistent-branch")
		if len(arts) != 0 {
			t.Fatalf("@ref:nonexistent should return 0 artifacts, got %d", len(arts))
		}
	})
}

// --- Scenario: Input invalidation when upstream changes ---

func TestScenario_InputInvalidation(t *testing.T) {
	sc := newScenario(t)
	ctx := context.Background()

	// SCA module: findings controlled by an env var file
	findingsFile := filepath.Join(sc.targetDir, ".sca-findings")
	os.WriteFile(findingsFile, []byte("2"), 0o644)

	cacheOff := false
	scaPath := sc.writeModule("sca", fmt.Sprintf(`
N=$(cat %q)
for i in $(seq 1 $N); do
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"CVE-$i\",\"severity\":\"high\",\"title\":\"Vuln $i\",\"location\":{\"file\":\"main.go\",\"start_line\":$i}}}"
done
echo '{"type":"summary"}'
`, findingsFile))

	// Downstream triage: takes sca as input, always produces 1 finding
	triagePath := sc.writeModule("triage", `
echo '{"type":"finding","finding":{"rule_id":"triage-1","severity":"medium","title":"Needs review","location":{"file":"main.go","start_line":1}}}'
echo '{"type":"summary"}'
`)

	sc.modules = []core.ModuleSpec{
		{Name: "sca", Command: scaPath, Timeout: 5 * time.Second, Scope: "target", Cache: &cacheOff},
		{Name: "triage", Command: triagePath, Timeout: 5 * time.Second, Scope: "target", Inputs: []string{"sca"}},
	}
	sc.pipelines = []config.PipelineSpec{
		{Name: "full", Modules: []string{"sca", "triage"}},
	}

	// === Step 1: First pipeline run ===
	t.Run("step1_first_run", func(t *testing.T) {
		eng := sc.engine("main", nil)
		results, err := eng.RunPipeline(ctx, "full")
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 2 {
			t.Fatalf("expected 2 results, got %d", len(results))
		}
		assertStatus(t, "sca", &results[0], core.StatusSuccess)
		assertFindingCount(t, "sca", &results[0], 2)
		assertStatus(t, "triage", &results[1], core.StatusSuccess)
		assertFindingCount(t, "triage", &results[1], 1)
	})

	// === Step 2: Same run, nothing changed ===
	t.Run("step2_cached", func(t *testing.T) {
		eng := sc.engine("main", nil)
		results, err := eng.RunPipeline(ctx, "full")
		if err != nil {
			t.Fatal(err)
		}
		// SCA: cache:false → runs again, but same findings
		assertStatus(t, "sca re-run", &results[0], core.StatusSuccess)
		assertFindingCount(t, "sca re-run", &results[0], 2)
		// Triage: code unchanged, inputs unchanged → should be skipped
		assertStatus(t, "triage cached", &results[1], core.StatusSkipped)
	})

	// === Step 3: SCA finds a new CVE (3 instead of 2) ===
	t.Run("step3_sca_changed", func(t *testing.T) {
		os.WriteFile(findingsFile, []byte("3"), 0o644)

		eng := sc.engine("main", nil)
		results, err := eng.RunPipeline(ctx, "full")
		if err != nil {
			t.Fatal(err)
		}
		// SCA runs (cache:false), now 3 findings
		assertStatus(t, "sca new CVE", &results[0], core.StatusSuccess)
		assertFindingCount(t, "sca new CVE", &results[0], 3)
		// Triage: code unchanged, but input hash changed → should re-run
		assertStatus(t, "triage invalidated", &results[1], core.StatusSuccess)
		assertFindingCount(t, "triage invalidated", &results[1], 1)
	})

	// === Step 4: Same again — SCA still 3, triage should cache ===
	t.Run("step4_stable_again", func(t *testing.T) {
		eng := sc.engine("main", nil)
		results, err := eng.RunPipeline(ctx, "full")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca stable", &results[0], core.StatusSuccess)
		assertFindingCount(t, "sca stable", &results[0], 3)
		assertStatus(t, "triage cached again", &results[1], core.StatusSkipped)
	})
}

// --- Scenario: Feature-to-feature ancestry walking ---

func TestScenario_AncestryWalking(t *testing.T) {
	sc := newScenario(t)
	ctx := context.Background()

	scaPath := sc.writeModule("sca", `
echo '{"type":"finding","finding":{"rule_id":"CVE-1","severity":"high","title":"Vuln","location":{"file":"main.go","start_line":1}}}'
echo '{"type":"summary"}'
`)

	cacheOff := false
	sc.modules = []core.ModuleSpec{
		{Name: "sca", Command: scaPath, Timeout: 5 * time.Second, Scope: "target", Cache: &cacheOff},
	}

	// Step 1: Scan on main
	t.Run("step1_scan_main", func(t *testing.T) {
		eng := sc.engine("main", nil)
		r, err := eng.RunModule(ctx, "sca")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca on main", r, core.StatusSuccess)
	})

	// Step 2: feature-a branches from main, runs a different module (not sca)
	t.Run("step2_feature_a", func(t *testing.T) {
		lintPath := sc.writeModule("lint", `
echo '{"type":"finding","finding":{"rule_id":"lint-1","severity":"low","title":"Style","location":{"file":"main.go","start_line":1}}}'
echo '{"type":"summary"}'
`)
		sc.modules = append(sc.modules, core.ModuleSpec{
			Name: "lint", Command: lintPath, Timeout: 5 * time.Second, Scope: "target", Cache: &cacheOff,
		})

		eng := sc.engine("feature-a", &core.RunContext{BaseRef: "main"})
		r, err := eng.RunModule(ctx, "lint")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "lint on feature-a", r, core.StatusSuccess)
	})

	// Step 3: feature-b branches from feature-a. @base should walk:
	// feature-a (no sca) → main (has sca)
	t.Run("step3_feature_b_ancestry", func(t *testing.T) {
		eng := sc.engine("feature-b", &core.RunContext{BaseRef: "feature-a"})
		target := eng.Config.ResolveTarget()

		arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "feature-a")
		if len(arts) == 0 {
			t.Fatal("ancestry walk should find sca on main via feature-a → main")
		}
		if arts[0].Labels["thresher.input.ref"] != "main" {
			t.Errorf("expected artifact from main, got ref=%s", arts[0].Labels["thresher.input.ref"])
		}
	})

	// Step 4: Now scan sca on feature-a
	t.Run("step4_sca_on_feature_a", func(t *testing.T) {
		eng := sc.engine("feature-a", &core.RunContext{BaseRef: "main"})
		r, err := eng.RunModule(ctx, "sca")
		if err != nil {
			t.Fatal(err)
		}
		assertStatus(t, "sca on feature-a", r, core.StatusSuccess)
	})

	// Step 5: Now @base from feature-b should find sca on feature-a (closer ancestor)
	t.Run("step5_closer_ancestor", func(t *testing.T) {
		eng := sc.engine("feature-b", &core.RunContext{BaseRef: "feature-a"})
		target := eng.Config.ResolveTarget()

		arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "feature-a")
		if len(arts) == 0 {
			t.Fatal("should now find sca directly on feature-a")
		}
		if arts[0].Labels["thresher.input.ref"] != "feature-a" {
			t.Errorf("expected artifact from feature-a, got ref=%s", arts[0].Labels["thresher.input.ref"])
		}
	})
}
