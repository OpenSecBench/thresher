package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestRunnerCollectsFindings(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "test-module.sh")
	script := `#!/bin/bash
cat <<'EOJSON'
{"type":"status","message":"starting"}
{"type":"finding","finding":{"rule_id":"test-rule","severity":"high","title":"Test finding","location":{"file":"main.go","start_line":10}}}
{"type":"finding","finding":{"rule_id":"test-rule-2","severity":"low","title":"Another finding","location":{"file":"util.go","start_line":5}}}
{"type":"summary","total_findings":2}
EOJSON
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(nil)

	spec := core.ModuleSpec{
		Name:    "test-mod",
		Command: scriptPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}

	target := core.Target{
		Kind: core.TargetDirectory,
		Name: "test-target",
		Path: dir,
	}

	result, err := runner.Run(context.Background(), spec, target, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.Status != core.StatusSuccess {
		t.Errorf("expected status success, got %s (error: %s)", result.Status, result.Error)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.RuleID != "test-rule" {
		t.Errorf("expected rule_id test-rule, got %s", f.RuleID)
	}
	if f.Source != "module:test-mod" {
		t.Errorf("expected source module:test-mod, got %s", f.Source)
	}
	if f.Status != core.FindingOpen {
		t.Errorf("expected status open, got %s", f.Status)
	}
	if f.ID == "" {
		t.Error("expected non-empty finding ID")
	}
	if f.Location == nil || f.Location.File != "main.go" {
		t.Error("expected location with file main.go")
	}
}

func TestRunnerExitCode1MeansFailure(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "fail-module.sh")
	script := `#!/bin/bash
echo '{"type":"finding","finding":{"rule_id":"vuln","severity":"critical","title":"Critical vuln"}}'
exit 1
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(nil)
	spec := core.ModuleSpec{
		Name:    "fail-mod",
		Command: scriptPath,
		Timeout: 10 * time.Second,
	}
	target := core.Target{Kind: core.TargetDirectory, Name: "t", Path: dir}

	result, err := runner.Run(context.Background(), spec, target, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusFailure {
		t.Errorf("expected failure status, got %s", result.Status)
	}
	if len(result.Findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(result.Findings))
	}
}

func TestRunnerExitCode2MeansError(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "err-module.sh")
	script := `#!/bin/bash
echo "something went wrong" >&2
exit 2
`
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	runner := NewRunner(nil)
	spec := core.ModuleSpec{
		Name:    "err-mod",
		Command: scriptPath,
		Timeout: 10 * time.Second,
	}
	target := core.Target{Kind: core.TargetDirectory, Name: "t", Path: dir}

	result, err := runner.Run(context.Background(), spec, target, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected error status, got %s", result.Status)
	}
	if result.Log == "" {
		t.Error("expected stderr captured in log")
	}
}

func TestChunkerWhole(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a"), 0644)
	os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b"), 0644)

	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})
	target := core.Target{Kind: core.TargetDirectory, Name: "test", Path: dir}

	chunks, err := chunker.Chunk(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	if len(chunks[0].Files) != 2 {
		t.Errorf("expected 2 files, got %d", len(chunks[0].Files))
	}
	if chunks[0].Hash == "" {
		t.Error("expected non-empty hash")
	}
}

func TestChunkerByDirectory(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "root.txt"), []byte("root"), 0644)
	os.MkdirAll(filepath.Join(dir, "sub1"), 0755)
	os.WriteFile(filepath.Join(dir, "sub1", "a.go"), []byte("a"), 0644)
	os.MkdirAll(filepath.Join(dir, "sub2"), 0755)
	os.WriteFile(filepath.Join(dir, "sub2", "b.go"), []byte("b"), 0644)

	chunker := NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	target := core.Target{Kind: core.TargetDirectory, Name: "test", Path: dir}

	chunks, err := chunker.Chunk(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	// Expect 3 chunks: ".", "sub1", "sub2"
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks, got %d: %v", len(chunks), chunks)
	}

	names := make(map[string]bool)
	for _, ch := range chunks {
		names[ch.Name] = true
		if ch.Hash == "" {
			t.Errorf("chunk %s has empty hash", ch.Name)
		}
	}
	for _, want := range []string{".", "sub1", "sub2"} {
		if !names[want] {
			t.Errorf("missing expected chunk %q", want)
		}
	}
}

func TestFindingIDDeterministic(t *testing.T) {
	f := core.Finding{
		RuleID: "test-rule",
		Location: &core.Location{
			File:      "main.go",
			StartLine: 10,
		},
	}
	id1 := findingID(f, "my-target")
	id2 := findingID(f, "my-target")
	if id1 != id2 {
		t.Errorf("expected deterministic IDs, got %s and %s", id1, id2)
	}

	f2 := f
	f2.RuleID = "other-rule"
	id3 := findingID(f2, "my-target")
	if id1 == id3 {
		t.Error("expected different IDs for different rules")
	}
}
