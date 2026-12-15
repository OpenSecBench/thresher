package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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

func writeModule(t *testing.T, name, script string) string {
	t.Helper()
	modDir := t.TempDir()
	path := filepath.Join(modDir, name+".sh")
	if err := os.WriteFile(path, []byte("#!/bin/bash\nset -euo pipefail\n"+script), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

func setupTarget(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		full := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(full), 0755)
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newTestEngine(t *testing.T, dir string, modules []core.ModuleSpec) *Engine {
	t.Helper()
	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	cfg := &config.Config{
		Modules: modules,
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)
	eng.Registry = fs.NewFileRegistry(storeDir)
	return eng
}

func TestE2E_ChunkCaching(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"auth/login.go":  "package auth",
		"api/handler.go": "package api",
	})

	modPath := writeModule(t, "echo", `
INPUT=$(cat)
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"seen\",\"severity\":\"info\",\"title\":\"seen $file\",\"location\":{\"file\":\"$file\",\"start_line\":1}}}"
done
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "echo",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	ctx := context.Background()

	// First run: all chunks execute
	r1, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Usage.ChunksRun != 2 {
		t.Errorf("first run: expected 2 chunks run, got %d", r1.Usage.ChunksRun)
	}
	if r1.Usage.ChunksSkipped != 0 {
		t.Errorf("first run: expected 0 chunks skipped, got %d", r1.Usage.ChunksSkipped)
	}

	// Second run: all cached
	r2, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Usage.ChunksSkipped != 2 {
		t.Errorf("second run: expected 2 chunks skipped, got %d", r2.Usage.ChunksSkipped)
	}
	if r2.Usage.ChunksRun != 0 {
		t.Errorf("second run: expected 0 chunks run, got %d", r2.Usage.ChunksRun)
	}
	if len(r2.Findings) != len(r1.Findings) {
		t.Errorf("expected same findings count after cache hit, got %d vs %d", len(r2.Findings), len(r1.Findings))
	}

	// Modify one file, third run: one chunk re-runs
	os.WriteFile(filepath.Join(dir, "auth/login.go"), []byte("package auth // changed"), 0644)
	r3, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	if r3.Usage.ChunksRun != 1 {
		t.Errorf("third run: expected 1 chunk run, got %d", r3.Usage.ChunksRun)
	}
	if r3.Usage.ChunksSkipped != 1 {
		t.Errorf("third run: expected 1 chunk skipped, got %d", r3.Usage.ChunksSkipped)
	}
}

func TestE2E_ChunkCaching_ByteTracking(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"a.go": "package a",
		"b.go": "package b // longer content here",
	})

	modPath := writeModule(t, "noop", `cat > /dev/null`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "noop",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	ctx := context.Background()

	r1, err := eng.RunModule(ctx, "noop")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Usage.BytesIn == 0 {
		t.Error("expected non-zero BytesIn on first run")
	}
	totalBytes := r1.Usage.BytesIn

	r2, err := eng.RunModule(ctx, "noop")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Usage.BytesSkipped != totalBytes {
		t.Errorf("expected %d bytes skipped on cached run, got %d", totalBytes, r2.Usage.BytesSkipped)
	}
	if r2.Usage.BytesIn != 0 {
		t.Errorf("expected 0 bytes in on cached run, got %d", r2.Usage.BytesIn)
	}
}

func TestE2E_Pipeline_ArtifactPassing(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
	})

	genPath := writeModule(t, "gen", `
echo '{"type":"artifact","artifact":{"kind":"json","inline":true,"content":"{\"generated\":true}"}}'
`)

	checkPath := writeModule(t, "check", `
INPUT=$(cat)
NUM=$(echo "$INPUT" | jq '.input_artifacts | length')
if [ "$NUM" -eq 0 ]; then
  echo '{"type":"finding","finding":{"rule_id":"no-input","severity":"high","title":"No input artifacts"}}'
  exit 1
fi
echo '{"type":"finding","finding":{"rule_id":"got-input","severity":"info","title":"Received input artifacts"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{
		{Name: "gen", Command: genPath, Timeout: 10 * time.Second, Scope: "target"},
		{Name: "check", Command: checkPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"gen"}},
	})
	ctx := context.Background()

	results, err := eng.RunAll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	genResult := results[0]
	if genResult.ModuleName != "gen" {
		t.Errorf("expected first module to be gen, got %s", genResult.ModuleName)
	}
	if len(genResult.Artifacts) != 1 {
		t.Errorf("expected gen to produce 1 artifact, got %d", len(genResult.Artifacts))
	}

	checkResult := results[1]
	if checkResult.ModuleName != "check" {
		t.Errorf("expected second module to be check, got %s", checkResult.ModuleName)
	}
	if checkResult.Status != core.StatusSuccess {
		t.Errorf("check module should have succeeded (got input), got %s: %s", checkResult.Status, checkResult.Error)
	}
	if len(checkResult.Findings) != 1 || checkResult.Findings[0].RuleID != "got-input" {
		t.Errorf("expected 'got-input' finding, got %v", checkResult.Findings)
	}
}

func TestE2E_UsageMessageParsing(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "llm-sim", `
echo '{"type":"usage","usage":{"input_tokens":1500,"output_tokens":300,"total_tokens":1800,"cost":0.005,"model":"test-model"}}'
echo '{"type":"usage","usage":{"input_tokens":500,"output_tokens":100,"total_tokens":600,"cost":0.002}}'
echo '{"type":"finding","finding":{"rule_id":"test","severity":"info","title":"test"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "llm-sim",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	result, err := eng.RunModule(context.Background(), "llm-sim")
	if err != nil {
		t.Fatal(err)
	}

	if result.Usage.InputTokens != 2000 {
		t.Errorf("expected 2000 input tokens, got %d", result.Usage.InputTokens)
	}
	if result.Usage.OutputTokens != 400 {
		t.Errorf("expected 400 output tokens, got %d", result.Usage.OutputTokens)
	}
	if result.Usage.TotalTokens != 2400 {
		t.Errorf("expected 2400 total tokens, got %d", result.Usage.TotalTokens)
	}
	if result.Usage.Cost != 0.007 {
		t.Errorf("expected cost 0.007, got %f", result.Usage.Cost)
	}
	if result.Usage.Model != "test-model" {
		t.Errorf("expected model test-model, got %s", result.Usage.Model)
	}
}

func TestE2E_FindingReconciliation(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"auth/login.go":  "package auth",
		"api/handler.go": "package api",
	})

	modPath := writeModule(t, "echo", `
INPUT=$(cat)
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"seen\",\"severity\":\"info\",\"title\":\"seen $file\",\"location\":{\"file\":\"$file\",\"start_line\":1}}}"
done
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "echo",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	ctx := context.Background()

	// First run: by-directory produces 2 chunks (auth, api), each with 1 file → 2 findings
	_, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

	allFindings, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "echo"})
	openCount := 0
	for _, f := range allFindings {
		if f.Status == core.FindingOpen {
			openCount++
		}
	}
	if openCount != 2 {
		t.Fatalf("expected 2 open findings after first run, got %d", openCount)
	}

	// Delete auth directory (remove a chunk)
	os.RemoveAll(filepath.Join(dir, "auth"))

	// Second run: auth chunk is gone, its findings should be reconciled to fixed
	_, err = eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

	allFindings, _ = eng.Store.ListFindings(ctx, core.FindingQuery{Source: "echo"})
	open, fixed := 0, 0
	for _, f := range allFindings {
		switch f.Status {
		case core.FindingOpen:
			open++
		case core.FindingFixed:
			fixed++
		}
	}
	if open != 1 {
		t.Errorf("expected 1 open finding after removing auth chunk, got %d", open)
	}
	if fixed != 1 {
		t.Errorf("expected 1 fixed finding after removing auth chunk, got %d", fixed)
	}
}

func TestE2E_CoarseCache(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "simple", `
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"found"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "simple",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	ctx := context.Background()

	r1, err := eng.RunModule(ctx, "simple")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Status != core.StatusSuccess {
		t.Fatalf("expected success, got %s", r1.Status)
	}

	// Second run: coarse cache should skip
	r2, err := eng.RunModule(ctx, "simple")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Status != core.StatusSkipped {
		t.Errorf("expected skipped on cache hit, got %s", r2.Status)
	}

	// Modify file, third run should re-execute
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main // v2"), 0644)
	r3, err := eng.RunModule(ctx, "simple")
	if err != nil {
		t.Fatal(err)
	}
	if r3.Status != core.StatusSuccess {
		t.Errorf("expected success after file change, got %s", r3.Status)
	}
}

func TestE2E_Import_SARIF(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	sarif := `{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "test-tool", "rules": [
      {"id": "rule-1", "shortDescription": {"text": "Test rule"}, "defaultConfiguration": {"level": "error"}}
    ]}},
    "results": [{
      "ruleId": "rule-1",
      "level": "error",
      "message": {"text": "Bad thing found"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.go"}, "region": {"startLine": 5}}}]
    }]
  }]
}`
	sarifPath := filepath.Join(dir, "results.sarif")
	os.WriteFile(sarifPath, []byte(sarif), 0644)

	eng := newTestEngine(t, dir, nil)
	ctx := context.Background()

	result, err := eng.Import(ctx, []string{sarifPath}, "test-tool", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Artifacts) != 1 {
		t.Errorf("expected 1 artifact, got %d", len(result.Artifacts))
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "rule-1" {
		t.Errorf("expected rule-1, got %s", result.Findings[0].RuleID)
	}
	if result.Findings[0].Severity != core.SeverityHigh {
		t.Errorf("expected high severity, got %s", result.Findings[0].Severity)
	}
}

func TestE2E_Import_JSON_Array(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `[
  {"rule_id":"sql-inj","severity":"high","title":"SQL injection","location":{"file":"db.go","start_line":10}},
  {"rule_id":"xss","severity":"medium","title":"XSS vulnerability","location":{"file":"web.go","start_line":25}}
]`
	jsonPath := filepath.Join(dir, "findings.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	ctx := context.Background()

	result, err := eng.Import(ctx, []string{jsonPath}, "external-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Artifacts) != 1 {
		t.Errorf("expected 1 artifact, got %d", len(result.Artifacts))
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "sql-inj" {
		t.Errorf("expected sql-inj, got %s", result.Findings[0].RuleID)
	}
	if result.Findings[1].Severity != core.SeverityMedium {
		t.Errorf("expected medium severity, got %s", result.Findings[1].Severity)
	}
}

func TestE2E_Import_JSON_Wrapped(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `{"findings":[
  {"rule_id":"leak","severity":"critical","title":"Secret leak","location":{"file":"config.go","start_line":3}}
]}`
	jsonPath := filepath.Join(dir, "report.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	ctx := context.Background()

	result, err := eng.Import(ctx, []string{jsonPath}, "secret-scanner", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "leak" {
		t.Errorf("expected leak, got %s", result.Findings[0].RuleID)
	}
	if result.Findings[0].Severity != core.SeverityCritical {
		t.Errorf("expected critical, got %s", result.Findings[0].Severity)
	}
}

func TestE2E_Import_Continuous(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	v1 := `[
  {"rule_id":"sql-inj","severity":"high","title":"SQL injection","location":{"file":"db.go","start_line":10}},
  {"rule_id":"xss","severity":"medium","title":"XSS vulnerability","location":{"file":"web.go","start_line":25}}
]`
	jsonPath := filepath.Join(dir, "findings.json")
	os.WriteFile(jsonPath, []byte(v1), 0644)

	eng := newTestEngine(t, dir, nil)
	ctx := context.Background()

	r1, err := eng.Import(ctx, []string{jsonPath}, "sast-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if r1.NewFindings != 2 {
		t.Errorf("first import: expected 2 new findings, got %d", r1.NewFindings)
	}
	if r1.AbsentFindings != 0 {
		t.Errorf("first import: expected 0 absent, got %d", r1.AbsentFindings)
	}
	origFirstSeen := r1.Findings[0].FirstSeen

	time.Sleep(10 * time.Millisecond)

	r2, err := eng.Import(ctx, []string{jsonPath}, "sast-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Unchanged {
		t.Errorf("re-import of same file should be unchanged (new=%d, absent=%d)", r2.NewFindings, r2.AbsentFindings)
	}
	if !r2.Findings[0].FirstSeen.Equal(origFirstSeen) {
		t.Errorf("FirstSeen should be preserved: got %v, want %v", r2.Findings[0].FirstSeen, origFirstSeen)
	}

	v2 := `[
  {"rule_id":"sql-inj","severity":"high","title":"SQL injection","location":{"file":"db.go","start_line":10}},
  {"rule_id":"ssrf","severity":"high","title":"SSRF","location":{"file":"fetch.go","start_line":5}}
]`
	os.WriteFile(jsonPath, []byte(v2), 0644)

	r3, err := eng.Import(ctx, []string{jsonPath}, "sast-tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	if r3.NewFindings != 1 {
		t.Errorf("updated import: expected 1 new finding (ssrf), got %d", r3.NewFindings)
	}
	if r3.AbsentFindings != 1 {
		t.Errorf("updated import: expected 1 absent finding (xss), got %d", r3.AbsentFindings)
	}
	if !r3.Findings[0].FirstSeen.Equal(origFirstSeen) {
		t.Errorf("sql-inj FirstSeen should still be preserved")
	}

	stored, _ := eng.Store.ListFindings(ctx, core.FindingQuery{Source: "sast-tool", Status: core.FindingAbsent})
	if len(stored) != 1 {
		t.Fatalf("expected 1 absent finding in store, got %d", len(stored))
	}
	if stored[0].RuleID != "xss" {
		t.Errorf("expected xss to be absent, got %s", stored[0].RuleID)
	}
}

func TestE2E_MultiTarget(t *testing.T) {
	base := t.TempDir()

	for _, name := range []string{"repo-a", "repo-b", "repo-c"} {
		os.MkdirAll(filepath.Join(base, name), 0755)
		os.WriteFile(filepath.Join(base, name, "main.go"), []byte("package "+name), 0644)
	}

	modPath := writeModule(t, "echo", `
INPUT=$(cat)
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"seen\",\"severity\":\"info\",\"title\":\"seen $file\",\"location\":{\"file\":\"$file\",\"start_line\":1}}}"
done
`)

	storeDir := filepath.Join(base, ".thresher")
	store := fs.New(storeDir)

	cfg := &config.Config{
		Modules: []core.ModuleSpec{{
			Name:    "echo",
			Command: modPath,
			Timeout: 10 * time.Second,
			Scope:   "chunk",
		}},
	}
	cfg.Target.Path = base
	cfg.Target.Name = "multi"
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)

	targets := []core.Target{
		{Kind: core.TargetDirectory, Name: "repo-a", Path: filepath.Join(base, "repo-a")},
		{Kind: core.TargetDirectory, Name: "repo-b", Path: filepath.Join(base, "repo-b")},
		{Kind: core.TargetDirectory, Name: "repo-c", Path: filepath.Join(base, "repo-c")},
	}

	results := eng.RunMulti(context.Background(), targets, 2, "")
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	report := Aggregate(results)
	if report.TotalTargets != 3 {
		t.Errorf("expected 3 total targets, got %d", report.TotalTargets)
	}
	if report.Succeeded != 3 {
		t.Errorf("expected 3 succeeded, got %d", report.Succeeded)
	}
	if report.TotalFindings != 3 {
		t.Errorf("expected 3 total findings (1 per repo), got %d", report.TotalFindings)
	}
}

func TestE2E_MultiTarget_PartialFailure(t *testing.T) {
	base := t.TempDir()

	os.MkdirAll(filepath.Join(base, "repo-ok"), 0755)
	os.WriteFile(filepath.Join(base, "repo-ok", "main.go"), []byte("package ok"), 0644)

	modPath := writeModule(t, "echo", `cat > /dev/null`)

	storeDir := filepath.Join(base, ".thresher")
	store := fs.New(storeDir)

	cfg := &config.Config{
		Modules: []core.ModuleSpec{{
			Name:    "echo",
			Command: modPath,
			Timeout: 10 * time.Second,
			Scope:   "chunk",
		}},
	}
	cfg.Target.Path = base
	cfg.Target.Name = "multi"
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)

	targets := []core.Target{
		{Kind: core.TargetDirectory, Name: "repo-ok", Path: filepath.Join(base, "repo-ok")},
		{Kind: core.TargetDirectory, Name: "repo-missing", Path: filepath.Join(base, "does-not-exist")},
	}

	results := eng.RunMulti(context.Background(), targets, 2, "")
	report := Aggregate(results)

	if report.Succeeded != 1 {
		t.Errorf("expected 1 succeeded, got %d", report.Succeeded)
	}
	if report.Failed != 1 {
		t.Errorf("expected 1 failed, got %d", report.Failed)
	}
}

func TestE2E_GC_SnapshotRetention(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "simple", `
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"found"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "simple",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	eng.Force = true
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main // v"+string(rune('0'+i))), 0644)
		_, err := eng.RunModule(ctx, "simple")
		if err != nil {
			t.Fatal(err)
		}
	}

	snaps, _ := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: filepath.Base(dir)})
	if len(snaps) != 5 {
		t.Fatalf("expected 5 snapshots, got %d", len(snaps))
	}

	// Delete oldest 3 (keep 2)
	for i := 2; i < 5; i++ {
		eng.Store.DeleteSnapshot(ctx, snaps[i].ID)
	}

	remaining, _ := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: filepath.Base(dir)})
	if len(remaining) != 2 {
		t.Errorf("expected 2 snapshots after GC, got %d", len(remaining))
	}
}

func TestE2E_Manifest(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"a.go": "package a",
		"b.go": "package b",
	})

	modPath := writeModule(t, "simple", `
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"high","title":"found"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "simple",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	ctx := context.Background()

	_, err := eng.RunModule(ctx, "simple")
	if err != nil {
		t.Fatal(err)
	}

	snap, err := eng.Store.GetLatestSnapshot(ctx, filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	if snap.ID == "" {
		t.Fatal("expected non-empty snapshot ID")
	}
	if !snap.Complete {
		t.Error("expected snapshot to be complete")
	}
	if len(snap.Chunks) != 1 {
		t.Errorf("expected 1 chunk in snapshot, got %d", len(snap.Chunks))
	}

	// Verify snapshot serializes properly
	data, _ := json.Marshal(snap)
	if !strings.Contains(string(data), "byte_size") {
		t.Error("expected byte_size in serialized snapshot")
	}
}

func TestE2E_FindingDiff(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"auth/login.go":  "package auth",
		"api/handler.go": "package api",
	})

	modPath := writeModule(t, "echo", `
INPUT=$(cat)
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"seen\",\"severity\":\"info\",\"title\":\"seen $file\",\"location\":{\"file\":\"$file\",\"start_line\":1}}}"
done
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "echo",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	eng.Force = true
	ctx := context.Background()

	// First run: 2 findings
	_, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

	// Add a new file, remove one
	os.WriteFile(filepath.Join(dir, "api/new.go"), []byte("package api"), 0644)
	os.Remove(filepath.Join(dir, "auth/login.go"))

	// Second run: api chunk changes (2 files now), auth chunk disappears
	_, err = eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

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
	if len(diff.New) == 0 {
		t.Error("expected at least one new finding (api/new.go)")
	}
}

func TestE2E_FindingFixedHook(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"auth/login.go":  "package auth",
		"api/handler.go": "package api",
	})

	hookLog := filepath.Join(t.TempDir(), "hook.log")

	modPath := writeModule(t, "echo", `
INPUT=$(cat)
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"seen\",\"severity\":\"info\",\"title\":\"seen $file\",\"location\":{\"file\":\"$file\",\"start_line\":1}}}"
done
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "echo",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "chunk",
	}})
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-fixed",
		On:      []core.EventKind{core.EventFindingFixed},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	// First run
	_, err := eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

	// Remove auth dir to trigger finding.fixed
	os.RemoveAll(filepath.Join(dir, "auth"))

	// Second run: auth finding should be fixed, hook should fire
	_, err = eng.RunModule(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	if !strings.Contains(string(data), "finding.fixed") {
		t.Errorf("expected finding.fixed event in hook log, got: %s", string(data))
	}
	if !strings.Contains(string(data), "auth/login.go") || !strings.Contains(string(data), "seen") {
		t.Errorf("expected finding details in hook log, got: %s", string(data))
	}
}

func TestE2E_AutoResume(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	successMod := writeModule(t, "pass", `
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"pass finding"}}'
`)
	failMod := writeModule(t, "fail", `
echo "boom" >&2
exit 2
`)
	fixedFailMod := writeModule(t, "fixed-fail", `
echo '{"type":"finding","finding":{"rule_id":"r2","severity":"info","title":"fixed finding"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{
		{Name: "pass", Command: successMod, Timeout: 10 * time.Second, Scope: "target"},
		{Name: "fail", Command: failMod, Timeout: 10 * time.Second, Scope: "target"},
	})
	ctx := context.Background()

	// First run: pass succeeds, fail errors out (but RunAll returns both results)
	results, err := eng.RunAll(ctx)
	if err != nil {
		t.Fatalf("unexpected Go error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Status != core.StatusSuccess {
		t.Errorf("expected pass module success, got %s", results[0].Status)
	}
	if results[1].Status != core.StatusError {
		t.Errorf("expected fail module error, got %s", results[1].Status)
	}

	// At least one snapshot should be incomplete since fail module errored.
	// Module execution order is non-deterministic (DAG executor with map
	// iteration), so GetLatestSnapshot may return either module's snapshot.
	snaps, _ := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: filepath.Base(dir)})
	hasIncomplete := false
	for _, s := range snaps {
		if !s.Complete {
			hasIncomplete = true
			break
		}
	}
	if !hasIncomplete {
		t.Error("expected at least one incomplete snapshot after module error")
	}

	// Now fix the failing module and re-run
	eng.Config.Modules[1].Command = fixedFailMod
	results, err = eng.RunAll(ctx)
	if err != nil {
		t.Fatalf("expected success on resume, got: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results on resume, got %d", len(results))
	}
	// First module should be skipped (already completed in incomplete snapshot)
	if results[0].Status != core.StatusSkipped {
		t.Errorf("expected pass module skipped on resume, got %s", results[0].Status)
	}
	// Second module should run successfully now
	if results[1].Status != core.StatusSuccess {
		t.Errorf("expected fixed-fail module to succeed, got %s", results[1].Status)
	}
}
