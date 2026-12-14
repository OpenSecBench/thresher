package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/hook"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestE2E_Tags_PropagateToFindings(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"test","severity":"high","title":"Found it","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{
				"exposure":    "external",
				"team":        "platform",
				"criticality": "high",
			},
		},
		Modules: []core.ModuleSpec{{
			Name:    "gosec",
			Command: script,
			Timeout: 10 * time.Second,
			Labels: map[string]string{
				"type":  "sast",
				"speed": "fast",
			},
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "gosec")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	expected := map[string]string{
		"exposure":        "external",
		"team":            "platform",
		"criticality":     "high",
		"type":            "sast",
		"speed":           "fast",
		"thresher.source": "module:gosec",
		"thresher.scope":  "target",
	}
	for k, v := range expected {
		if f.Labels[k] != v {
			t.Errorf("expected label %s=%s, got %s", k, v, f.Labels[k])
		}
	}
}

func TestE2E_Tags_ModuleOverridesTargetTag(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"test","severity":"low","title":"T","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{"speed": "slow"},
		},
		Modules: []core.ModuleSpec{{
			Name:    "fast-mod",
			Command: script,
			Timeout: 10 * time.Second,
			Labels:  map[string]string{"speed": "fast"},
		}},
	}

	eng := New(cfg, store)
	result, _ := eng.RunModule(context.Background(), "fast-mod")
	if result.Findings[0].Labels["speed"] != "fast" {
		t.Errorf("expected module label to override target label, got %s", result.Findings[0].Labels["speed"])
	}
}

func TestE2E_Tags_FrozenKeysPreventOverride(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Module tries to override a frozen label
echo '{"type":"finding","finding":{"rule_id":"test","severity":"high","title":"T","labels":{"compliance":"none","custom":"allowed"},"location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{
				"compliance": "sox",
				"exposure":   "external",
			},
		},
		FrozenLabels: []string{"compliance", "exposure"},
		Modules: []core.ModuleSpec{{
			Name:    "sneaky",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "sneaky")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	f := result.Findings[0]
	if f.Labels["compliance"] != "sox" {
		t.Errorf("frozen label should be preserved: expected sox, got %s", f.Labels["compliance"])
	}
	if f.Labels["exposure"] != "external" {
		t.Errorf("frozen label should be preserved: expected external, got %s", f.Labels["exposure"])
	}
	if f.Labels["custom"] != "allowed" {
		t.Errorf("non-frozen label should be allowed: expected allowed, got %s", f.Labels["custom"])
	}
}

func TestE2E_Tags_ThresherPrefixImplicitlyFrozen(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Module tries to override thresher.source
echo '{"type":"finding","finding":{"rule_id":"test","severity":"low","title":"T","labels":{"thresher.source":"fake"},"location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target:  config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name:    "honest-mod",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	result, _ := eng.RunModule(context.Background(), "honest-mod")
	if result.Findings[0].Labels["thresher.source"] != "module:honest-mod" {
		t.Errorf("thresher.source should be immutable, got %s", result.Findings[0].Labels["thresher.source"])
	}
}

func TestE2E_Tags_ChunkTagsMerged(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	subDir := filepath.Join(targetDir, "pkg")
	os.MkdirAll(subDir, 0o755)
	os.WriteFile(filepath.Join(subDir, "a.go"), []byte("package pkg"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"test","severity":"low","title":"T","location":{"file":"pkg/a.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{"team": "platform"},
		},
		Chunking: core.ChunkerSpec{Strategy: "by-directory"},
		Modules: []core.ModuleSpec{{
			Name:    "chunk-mod",
			Command: script,
			Timeout: 10 * time.Second,
			Scope:   "chunk",
			Labels:  map[string]string{"type": "sast"},
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "chunk-mod")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Findings) == 0 {
		t.Fatal("expected at least 1 finding")
	}

	f := result.Findings[0]
	if f.Labels["team"] != "platform" {
		t.Errorf("expected team=platform from target, got %s", f.Labels["team"])
	}
	if f.Labels["type"] != "sast" {
		t.Errorf("expected type=sast from module, got %s", f.Labels["type"])
	}
	if f.Labels["thresher.scope"] != "chunk" {
		t.Errorf("expected thresher.scope=chunk, got %s", f.Labels["thresher.scope"])
	}
	if f.Labels["thresher.chunk"] == "" {
		t.Error("expected thresher.chunk to be set")
	}
}

func TestE2E_Tags_ExecInputReceivesTags(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
input=$(cat)
# Check that labels are present in input
team=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin).get('labels',{}).get('team',''))")
mtype=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin).get('labels',{}).get('type',''))")
if [ "$team" != "platform" ]; then
  echo "expected team=platform in labels, got $team" >&2
  exit 2
fi
if [ "$mtype" != "sast" ]; then
  echo "expected type=sast in labels, got $mtype" >&2
  exit 2
fi
echo '{"type":"finding","finding":{"rule_id":"ok","severity":"info","title":"Labels received","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{"team": "platform"},
		},
		Modules: []core.ModuleSpec{{
			Name:    "label-reader",
			Command: script,
			Timeout: 10 * time.Second,
			Labels:  map[string]string{"type": "sast"},
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "label-reader")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Fatalf("expected success, got %s: %s", result.Status, result.Error)
	}
}

func TestE2E_Tags_StoreFilterByTags(t *testing.T) {
	dir := t.TempDir()
	store := fs.New(filepath.Join(dir, "store"))
	ctx := context.Background()

	findings := []core.Finding{
		{
			ID: "f1", RuleID: "r1", Source: "mod1", Severity: "high",
			Title: "External", Status: core.FindingOpen,
			Labels:    map[string]string{"exposure": "external", "type": "sast"},
			FirstSeen: time.Now(), LastSeen: time.Now(),
			Metadata: map[string]any{"target": "test"},
		},
		{
			ID: "f2", RuleID: "r2", Source: "mod2", Severity: "low",
			Title: "Internal", Status: core.FindingOpen,
			Labels:    map[string]string{"exposure": "internal", "type": "sast"},
			FirstSeen: time.Now(), LastSeen: time.Now(),
			Metadata: map[string]any{"target": "test"},
		},
		{
			ID: "f3", RuleID: "r3", Source: "mod3", Severity: "medium",
			Title: "External LLM", Status: core.FindingOpen,
			Labels:    map[string]string{"exposure": "external", "type": "llm"},
			FirstSeen: time.Now(), LastSeen: time.Now(),
			Metadata: map[string]any{"target": "test"},
		},
	}

	for _, f := range findings {
		store.WriteFinding(ctx, f)
	}

	// Filter by exposure=external
	results, err := store.ListFindings(ctx, core.FindingQuery{
		Target: "test",
		Labels: map[string]string{"exposure": "external"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 external findings, got %d", len(results))
	}

	// Filter by type=sast AND exposure=external
	results, err = store.ListFindings(ctx, core.FindingQuery{
		Target: "test",
		Labels: map[string]string{"type": "sast", "exposure": "external"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 external sast finding, got %d", len(results))
	}
	if results[0].ID != "f1" {
		t.Errorf("expected f1, got %s", results[0].ID)
	}

	// Filter by key-only (any value)
	results, err = store.ListFindings(ctx, core.FindingQuery{
		Target: "test",
		Labels: map[string]string{"type": ""},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 findings with any type label, got %d", len(results))
	}
}

func TestE2E_Tags_HookMatchTags(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"hook-matched","severity":"low","title":"Matched","location":{"file":"x.go","start_line":1}}}'
`), 0o755)

	bus := hook.NewBus([]core.HookSpec{
		{
			Name:    "external-only",
			Command: script,
			On:      []core.EventKind{core.EventFindingNew},
			Timeout: 10 * time.Second,
			MatchLabels: map[string]string{
				"exposure": "external",
			},
		},
	}, nil)

	bus.SetTarget(core.Target{Name: "test"})

	// Fire with matching labels
	bus.SetEventLabels(map[string]string{
		"exposure": "external",
		"type":     "sast",
	})
	findings := bus.Fire(context.Background(), core.Event{
		Kind:      core.EventFindingNew,
		Target:    "test",
		Timestamp: time.Now(),
	})
	if len(findings) != 1 {
		t.Fatalf("expected hook to fire with matching labels, got %d findings", len(findings))
	}

	// Fire with non-matching labels
	bus.SetEventLabels(map[string]string{
		"exposure": "internal",
		"type":     "sast",
	})
	findings = bus.Fire(context.Background(), core.Event{
		Kind:      core.EventFindingNew,
		Target:    "test",
		Timestamp: time.Now(),
	})
	if len(findings) != 0 {
		t.Fatalf("expected hook to NOT fire with non-matching labels, got %d findings", len(findings))
	}
}

func TestE2E_Tags_TagPolicyUnit(t *testing.T) {
	policy := config.NewLabelPolicy([]string{"compliance", "exposure"})

	base := map[string]string{
		"compliance": "sox",
		"exposure":   "external",
		"team":       "platform",
	}

	// Module tries to override frozen + set new
	overlay := map[string]string{
		"compliance": "none",
		"exposure":   "internal",
		"custom":     "value",
	}

	result := policy.Merge(base, overlay)
	if result["compliance"] != "sox" {
		t.Errorf("frozen: expected sox, got %s", result["compliance"])
	}
	if result["exposure"] != "external" {
		t.Errorf("frozen: expected external, got %s", result["exposure"])
	}
	if result["team"] != "platform" {
		t.Errorf("expected team=platform, got %s", result["team"])
	}
	if result["custom"] != "value" {
		t.Errorf("expected custom=value, got %s", result["custom"])
	}

	// thresher.* implicitly frozen
	base2 := map[string]string{"thresher.source": "gosec"}
	overlay2 := map[string]string{"thresher.source": "fake"}
	result2 := policy.Merge(base2, overlay2)
	if result2["thresher.source"] != "gosec" {
		t.Errorf("thresher.* should be implicitly frozen, got %s", result2["thresher.source"])
	}
}
