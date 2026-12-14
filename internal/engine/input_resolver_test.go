package engine

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func newResolverEngine(t *testing.T) (*Engine, *fs.FSStore) {
	t.Helper()
	dir := t.TempDir()
	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init("myapp")

	cfg := &config.Config{}
	cfg.Target.Path = dir
	cfg.Target.Name = "myapp"
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)
	return eng, store
}

func writeTestSnapshot(t *testing.T, store *fs.FSStore, id, target, ref, baseRef string, modules map[string]core.ModuleProvenance, artifactIDs map[string][]string) {
	t.Helper()
	ctx := context.Background()
	snap := core.Snapshot{
		ID:         id,
		Target:     target,
		Ref:        ref,
		BaseRef:    baseRef,
		TreeHash:   "abc",
		CreatedAt:  time.Now(),
		Complete:   true,
		Provenance: modules,
		Artifacts:  artifactIDs,
	}
	if err := store.WriteSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
}

func writeTestArtifact(t *testing.T, store *fs.FSStore, source string) string {
	t.Helper()
	ctx := context.Background()
	art := core.Artifact{
		Kind:      "findings",
		Source:    core.FormatSource(core.SourceModule, source),
		Target:    "myapp",
		CreatedAt: time.Now(),
	}
	stored, err := store.WriteArtifact(ctx, art, io.NopCloser(strings.NewReader(`{"findings":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	return stored.ID
}

func TestResolveHistorical_Previous(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artID := writeTestArtifact(t, store, "sca")
	writeTestSnapshot(t, store, "snap1", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 3},
	}, map[string][]string{
		"myapp:sca": {artID},
	})

	target := eng.Config.ResolveTarget()
	arts := eng.resolveHistorical(ctx, target, "sca", "")
	if len(arts) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(arts))
	}
	if arts[0].Labels["thresher.input.ref"] != "main" {
		t.Errorf("expected ref label 'main', got %q", arts[0].Labels["thresher.input.ref"])
	}
}

func TestResolveHistorical_SkipsFailure(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artOK := writeTestArtifact(t, store, "sca")
	artFail := writeTestArtifact(t, store, "sca")

	writeTestSnapshot(t, store, "snap-old", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 2, Timestamp: time.Now().Add(-time.Hour)},
	}, map[string][]string{
		"myapp:sca": {artOK},
	})
	time.Sleep(time.Millisecond)
	writeTestSnapshot(t, store, "snap-new", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusError, Timestamp: time.Now()},
	}, map[string][]string{
		"myapp:sca": {artFail},
	})

	target := eng.Config.ResolveTarget()
	arts := eng.resolveHistorical(ctx, target, "sca", "")
	if len(arts) != 1 {
		t.Fatalf("expected 1 artifact (from successful snap), got %d", len(arts))
	}
	if arts[0].ID != artOK {
		t.Errorf("expected artifact %s, got %s", artOK, arts[0].ID)
	}
}

func TestResolveBaseWithAncestry(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artID := writeTestArtifact(t, store, "sca")

	// main has a successful scan
	writeTestSnapshot(t, store, "snap-main", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 5},
	}, map[string][]string{
		"myapp:sca": {artID},
	})

	// feature-a branches from main (but has no scan of its own)
	// feature-b branches from feature-a, also no scan
	// We write a snapshot for feature-a that records its base as main
	writeTestSnapshot(t, store, "snap-fa", "myapp", "feature-a", "main", map[string]core.ModuleProvenance{
		"lint": {Status: core.StatusSuccess},
	}, nil)

	eng.RunContext = &core.RunContext{BaseRef: "feature-a"}
	target := eng.Config.ResolveTarget()

	// @base from feature-b's perspective: base is feature-a, which has no sca.
	// Ancestry walks: feature-a → main (via BaseRef on snap-fa). Main has sca.
	arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "feature-a")
	if len(arts) != 1 {
		t.Fatalf("expected 1 artifact via ancestry walk, got %d", len(arts))
	}
	if arts[0].ID != artID {
		t.Errorf("expected artifact %s from main, got %s", artID, arts[0].ID)
	}
}

func TestResolveBaseWithAncestry_DirectHit(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artID := writeTestArtifact(t, store, "sca")
	writeTestSnapshot(t, store, "snap-main", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess},
	}, map[string][]string{
		"myapp:sca": {artID},
	})

	target := eng.Config.ResolveTarget()
	arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "main")
	if len(arts) != 1 {
		t.Fatalf("expected direct hit on main, got %d", len(arts))
	}
}

func TestResolveBaseWithAncestry_CycleProtection(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	// Create a cycle: a → b → a
	writeTestSnapshot(t, store, "snap-a", "myapp", "branch-a", "branch-b", map[string]core.ModuleProvenance{
		"lint": {Status: core.StatusSuccess},
	}, nil)
	writeTestSnapshot(t, store, "snap-b", "myapp", "branch-b", "branch-a", map[string]core.ModuleProvenance{
		"lint": {Status: core.StatusSuccess},
	}, nil)

	target := eng.Config.ResolveTarget()
	arts := eng.resolveBaseWithAncestry(ctx, target, "sca", "branch-a")
	if len(arts) != 0 {
		t.Fatalf("expected 0 artifacts (cycle), got %d", len(arts))
	}
}

func TestResolveBaseline(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artID := writeTestArtifact(t, store, "sca")
	writeTestSnapshot(t, store, "snap-baseline", "myapp", "v1.0", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 10},
	}, map[string][]string{
		"myapp:sca": {artID},
	})

	store.SetBaseline(ctx, "myapp", "snap-baseline")

	target := eng.Config.ResolveTarget()
	arts := eng.resolveBaseline(ctx, target, "sca")
	if len(arts) != 1 {
		t.Fatalf("expected 1 artifact from baseline, got %d", len(arts))
	}
	if arts[0].ID != artID {
		t.Errorf("expected artifact %s, got %s", artID, arts[0].ID)
	}
}

func TestResolveBaseline_NoBaselineSet(t *testing.T) {
	eng, _ := newResolverEngine(t)
	ctx := context.Background()
	_ = ctx

	target := eng.Config.ResolveTarget()
	arts := eng.resolveBaseline(ctx, target, "sca")
	if len(arts) != 0 {
		t.Fatalf("expected 0 artifacts when no baseline set, got %d", len(arts))
	}
}

func TestResolveRef_SpecificBranch(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	artMain := writeTestArtifact(t, store, "sca")
	artDev := writeTestArtifact(t, store, "sca")

	writeTestSnapshot(t, store, "snap-main", "myapp", "main", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 3},
	}, map[string][]string{
		"myapp:sca": {artMain},
	})
	writeTestSnapshot(t, store, "snap-dev", "myapp", "develop", "", map[string]core.ModuleProvenance{
		"sca": {Status: core.StatusSuccess, FindingsCount: 7},
	}, map[string][]string{
		"myapp:sca": {artDev},
	})

	target := eng.Config.ResolveTarget()

	// @ref:main should get main's artifact, not develop's
	arts := eng.resolveHistorical(ctx, target, "sca", "main")
	if len(arts) != 1 || arts[0].ID != artMain {
		t.Fatalf("expected main artifact %s, got %v", artMain, arts)
	}

	// @ref:develop should get develop's artifact
	arts = eng.resolveHistorical(ctx, target, "sca", "develop")
	if len(arts) != 1 || arts[0].ID != artDev {
		t.Fatalf("expected develop artifact %s, got %v", artDev, arts)
	}

	// @ref:nonexistent should get nothing
	arts = eng.resolveHistorical(ctx, target, "sca", "nonexistent")
	if len(arts) != 0 {
		t.Fatalf("expected 0 artifacts for nonexistent ref, got %d", len(arts))
	}
}

func TestResolveBaseline_ModuleNotInSnapshot(t *testing.T) {
	eng, store := newResolverEngine(t)
	ctx := context.Background()

	writeTestSnapshot(t, store, "snap-bl", "myapp", "v1.0", "", map[string]core.ModuleProvenance{
		"lint": {Status: core.StatusSuccess},
	}, nil)

	store.SetBaseline(ctx, "myapp", "snap-bl")

	target := eng.Config.ResolveTarget()
	arts := eng.resolveBaseline(ctx, target, "sca")
	if len(arts) != 0 {
		t.Fatalf("expected 0 artifacts (module not in baseline snapshot), got %d", len(arts))
	}
}
