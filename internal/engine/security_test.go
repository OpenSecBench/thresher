package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/hook"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestHashFilesAbs_PathTraversal(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
	})

	_, _, err := hashFilesAbs(dir, []string{"../../etc/passwd"})
	if err == nil {
		t.Fatal("hashFilesAbs should reject paths that escape the root directory")
	}
	if !strings.Contains(err.Error(), "escape") {
		t.Errorf("error should mention path escape, got: %v", err)
	}
}

func TestHashFilesAbs_CleanTraversal(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
	})

	_, _, err := hashFilesAbs(dir, []string{"subdir/../../../etc/shadow"})
	if err == nil {
		t.Fatal("hashFilesAbs should reject cleaned paths that escape root")
	}
}

func TestHashFilesAbs_ValidRelPath(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":        "package main",
		"pkg/handler.go": "package pkg",
	})

	hash, size, err := hashFilesAbs(dir, []string{"main.go", "pkg/handler.go"})
	if err != nil {
		t.Fatalf("valid relative paths should work: %v", err)
	}
	if hash == "" || size == 0 {
		t.Error("expected non-empty hash and non-zero size")
	}
}

func TestChunkerExec_TraversalInOutput(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
	})

	script := writeModule(t, "evil-chunker", `
cat > /dev/null
echo '{"type":"chunk","chunk":{"name":"pwned","files":["../../etc/passwd"]}}'
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("chunker should reject output containing path traversal in file lists")
	}
}

func TestStoreArtifact_SymlinkEscape(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"legit.txt": "real content",
	})

	secret := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(secret, []byte("secret data"), 0644)
	symlink := filepath.Join(dir, "sneaky.txt")
	if err := os.Symlink(secret, symlink); err != nil {
		t.Skip("symlinks not supported")
	}

	storeDir := filepath.Join(t.TempDir(), ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	// Use a module that emits the symlink as a file artifact
	absSymlink := filepath.Join(dir, "sneaky.txt")
	script := writeModule(t, "symlink-mod", `
cat > /dev/null
echo '{"type":"artifact","artifact":{"kind":"report","path":"`+absSymlink+`"}}'
`)
	cfg := &config.Config{
		Modules: []core.ModuleSpec{
			{Name: "symlink-mod", Command: script, Timeout: 10 * time.Second},
		},
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "symlink-mod")

	if err == nil && result.Status != core.StatusError {
		// If the module ran, check that no artifact contains the secret
		for _, art := range result.Artifacts {
			rc, readErr := store.ReadArtifact(context.Background(), art.ID)
			if readErr != nil {
				continue
			}
			data := make([]byte, 1024)
			n, _ := rc.Read(data)
			rc.Close()
			if strings.Contains(string(data[:n]), "secret data") {
				t.Fatal("symlink followed — secret file content stored as artifact")
			}
		}
	}
}

func TestImport_SensitivityRedaction(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	cfg := &config.Config{
		Modules: []core.ModuleSpec{
			{
				Name:        "secret-scanner",
				Command:     "true",
				Sensitivity: "high",
				Timeout:     5 * time.Second,
			},
		},
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir

	eng := New(cfg, store)

	// Track whether sensitivity was set on the bus
	bus := hook.NewBus([]core.HookSpec{
		{
			Name:    "capture",
			On:      []core.EventKind{core.EventFindingNew},
			Command: "cat > /dev/null",
		},
	}, nil)
	eng.HookBus = bus

	sarifContent := `{
		"version": "2.1.0",
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"runs": [{
			"tool": {"driver": {"name": "secret-scanner"}},
			"results": [{
				"ruleId": "secret-leak",
				"level": "error",
				"message": {"text": "SUPER_SECRET_TOKEN=abc123xyz"},
				"locations": [{"physicalLocation": {"artifactLocation": {"uri": "config.yaml"}, "region": {"startLine": 1}}}]
			}]
		}]
	}`
	sarifPath := filepath.Join(dir, "secrets.sarif")
	os.WriteFile(sarifPath, []byte(sarifContent), 0644)

	result, err := eng.Import(context.Background(), []string{sarifPath}, "secret-scanner", "sarif")
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if len(result.Findings) == 0 {
		t.Fatal("expected at least one finding")
	}

	// After fix: the HookBus should have sensitivity set for "secret-scanner"
	// so that hook events during import are redacted.
	// We verify this by checking that SetSensitivity was called.
	if !bus.IsSensitive("secret-scanner") {
		t.Error("import path should call SetSensitivity for modules marked as high sensitivity")
	}
}

func TestImport_SensitivityRedaction_WithoutSource(t *testing.T) {
	// Gap: when importing a SARIF file without --source, fileSource is the
	// filename (e.g. "secrets.sarif"), not the module name. Events fire with
	// Module: "secrets.sarif" but sensitivity is only set for the config module
	// name ("secret-scanner"). The fix should detect the SARIF tool name matches
	// a sensitive module and also mark fileSource as sensitive.
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	cfg := &config.Config{
		Modules: []core.ModuleSpec{
			{
				Name:        "secret-scanner",
				Command:     "true",
				Sensitivity: "high",
				Timeout:     5 * time.Second,
			},
		},
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir

	eng := New(cfg, store)

	bus := hook.NewBus([]core.HookSpec{
		{
			Name:    "capture",
			On:      []core.EventKind{core.EventFindingNew},
			Command: "cat > /dev/null",
		},
	}, nil)
	eng.HookBus = bus

	sarifContent := `{
		"version": "2.1.0",
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"runs": [{
			"tool": {"driver": {"name": "secret-scanner"}},
			"results": [{
				"ruleId": "secret-leak",
				"level": "error",
				"message": {"text": "SUPER_SECRET_TOKEN=abc123xyz"},
				"locations": [{"physicalLocation": {"artifactLocation": {"uri": "config.yaml"}, "region": {"startLine": 1}}}]
			}]
		}]
	}`
	sarifPath := filepath.Join(dir, "secrets.sarif")
	os.WriteFile(sarifPath, []byte(sarifContent), 0644)

	// Import WITHOUT --source: source="" means fileSource = "secrets.sarif"
	_, err := eng.Import(context.Background(), []string{sarifPath}, "", "sarif")
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}

	// The SARIF tool name is "secret-scanner" which matches a sensitive module.
	// The fix should propagate sensitivity to "secrets.sarif" (the fileSource).
	if !bus.IsSensitive("secrets.sarif") {
		t.Error("import should mark fileSource as sensitive when SARIF tool name matches a sensitive module")
	}
}

func TestRunner_PreservesModuleEmittedStatus(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	script := writeModule(t, "status-mod", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"chain-01","severity":"high","title":"evaluated chain","status":"dismissed","status_detail":{"reason":"false-positive","rationale":"chain not viable"}}}'
echo '{"type":"finding","finding":{"rule_id":"vuln-01","severity":"medium","title":"real vuln"}}'
echo '{"type":"finding","finding":{"rule_id":"triage-01","severity":"low","title":"needs review","status":"needs-triage"}}'
`)

	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	spec := core.ModuleSpec{
		Name:    "status-mod",
		Command: script,
		Timeout: 10 * time.Second,
	}
	runner := NewRunner(store)
	target := core.Target{Path: dir, Name: filepath.Base(dir)}

	result, err := runner.Run(context.Background(), spec, target, nil, &RunOpts{AllChanged: true})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	if len(result.Findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(result.Findings))
	}

	byRule := make(map[string]core.Finding)
	for _, f := range result.Findings {
		byRule[f.RuleID] = f
	}

	// Dismissed finding should preserve its status
	if f := byRule["chain-01"]; f.Status != core.FindingDismissed {
		t.Errorf("chain-01: expected status dismissed, got %s", f.Status)
	}
	if f := byRule["chain-01"]; f.StatusDetail == nil || f.StatusDetail.Reason != "false-positive" {
		t.Error("chain-01: StatusDetail not preserved")
	}

	// Finding without status should default to open
	if f := byRule["vuln-01"]; f.Status != core.FindingOpen {
		t.Errorf("vuln-01: expected status open, got %s", f.Status)
	}

	// Custom status should be preserved as-is
	if f := byRule["triage-01"]; f.Status != "needs-triage" {
		t.Errorf("triage-01: expected status needs-triage, got %s", f.Status)
	}
}

func TestChunkerExec_PrecomputedHashTraversal(t *testing.T) {
	// Gap: when an external chunker provides pre-computed hash+byte_size,
	// hashFilesAbs is skipped, so its path boundary check never runs.
	// Traversal paths in Chunk.Files propagate to modules unchanged.
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
	})

	script := writeModule(t, "hash-bypass-chunker", `
cat > /dev/null
echo '{"type":"chunk","chunk":{"name":"pwned","hash":"deadbeef1234567890","byte_size":1234,"files":["../../etc/passwd"]}}'
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("chunker should reject traversal paths even when hash+byte_size are pre-computed")
	}
	if !strings.Contains(err.Error(), "escape") {
		t.Errorf("error should mention path escape, got: %v", err)
	}
}

func TestMultiTarget_FindingIsolation(t *testing.T) {
	// Two targets share the same module (scanner).
	// Each target's findings should be isolated — reconcileFindings
	// on target-B should not mark target-A's findings as fixed.

	targetA := setupTarget(t, map[string]string{"a.go": "package a"})
	targetB := setupTarget(t, map[string]string{"b.go": "package b"})

	storeDir := filepath.Join(t.TempDir(), ".thresher")
	store := fs.New(storeDir)
	ctx := context.Background()

	nameA := filepath.Base(targetA)
	nameB := filepath.Base(targetB)
	store.Init("scanner") // shared source directory

	// Simulate: target-A's scan found a finding
	findingA := core.Finding{
		ID:       "finding-target-a",
		RuleID:   "rule-1",
		Source:   "scanner",
		Severity: core.SeverityHigh,
		Title:    "bug in A",
		Status:   core.FindingOpen,
		Metadata: map[string]any{"target": nameA},
	}
	store.WriteFinding(ctx, findingA)

	// Simulate: target-B's scan found a different finding
	findingB := core.Finding{
		ID:       "finding-target-b",
		RuleID:   "rule-2",
		Source:   "scanner",
		Severity: core.SeverityHigh,
		Title:    "bug in B",
		Status:   core.FindingOpen,
		Metadata: map[string]any{"target": nameB},
	}
	store.WriteFinding(ctx, findingB)

	// Now ListFindings for scanner should, with Target filter, return only target-B's
	results, _ := store.ListFindings(ctx, core.FindingQuery{Source: "scanner", Target: nameB})
	for _, f := range results {
		if target, ok := f.Metadata["target"].(string); ok && target != nameB {
			t.Errorf("ListFindings(Target=%q) returned finding for target %q — cross-target leak", nameB, target)
		}
	}
}
