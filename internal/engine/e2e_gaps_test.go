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

// --- DryRun ---

func TestE2E_DryRun(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "noop", `
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"high","title":"should not appear"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "noop",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.DryRun = true

	result, err := eng.RunModule(context.Background(), "noop")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusSkipped {
		t.Errorf("expected skipped in dry-run, got %s", result.Status)
	}
	if !strings.Contains(result.Log, "dry-run") {
		t.Errorf("expected dry-run in log, got %q", result.Log)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings in dry-run, got %d", len(result.Findings))
	}
}

func TestE2E_DryRun_RunAll(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "boom", `exit 2`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "boom",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.DryRun = true

	results, err := eng.RunAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != core.StatusSkipped {
		t.Errorf("expected skipped, got %s", results[0].Status)
	}
}

// --- RunPipeline ---

func TestE2E_RunPipeline(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	genPath := writeModule(t, "gen", `
echo '{"type":"artifact","artifact":{"kind":"json","inline":true,"content":"{\"report\":true}"}}'
echo '{"type":"finding","finding":{"rule_id":"gen-r1","severity":"info","title":"gen found something"}}'
`)
	checkPath := writeModule(t, "check", `
INPUT=$(cat)
NUM=$(echo "$INPUT" | jq '.input_artifacts | length')
echo "{\"type\":\"finding\",\"finding\":{\"rule_id\":\"check-r1\",\"severity\":\"info\",\"title\":\"check got $NUM artifacts\"}}"
`)

	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	cfg := &config.Config{
		Modules: []core.ModuleSpec{
			{Name: "gen", Command: genPath, Timeout: 10 * time.Second, Scope: "target"},
			{Name: "check", Command: checkPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"gen"}},
		},
		Pipelines: []config.PipelineSpec{
			{Name: "full-scan", Modules: []string{"gen", "check"}},
		},
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)
	eng.Registry = fs.NewFileRegistry(storeDir)

	results, err := eng.RunPipeline(context.Background(), "full-scan")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].ModuleName != "gen" {
		t.Errorf("expected gen first, got %s", results[0].ModuleName)
	}
	if results[1].ModuleName != "check" {
		t.Errorf("expected check second, got %s", results[1].ModuleName)
	}
	if len(results[0].Artifacts) != 2 {
		t.Errorf("gen should produce 2 artifacts (1 explicit + 1 findings digest), got %d", len(results[0].Artifacts))
	}
	found := false
	for _, f := range results[1].Findings {
		if strings.Contains(f.Title, "2 artifacts") {
			found = true
		}
	}
	if !found {
		t.Errorf("check should have received 2 artifacts (1 explicit + 1 findings digest), findings: %v", results[1].Findings)
	}
}

func TestE2E_RunPipeline_UnknownPipeline(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	eng := newTestEngine(t, dir, nil)

	_, err := eng.RunPipeline(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown pipeline")
	}
	if !strings.Contains(err.Error(), "unknown pipeline") {
		t.Errorf("expected 'unknown pipeline' error, got: %v", err)
	}
}

func TestE2E_RunPipeline_UnknownModule(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	storeDir := filepath.Join(dir, ".thresher")
	store := fs.New(storeDir)
	store.Init(filepath.Base(dir))

	cfg := &config.Config{
		Modules: []core.ModuleSpec{},
		Pipelines: []config.PipelineSpec{
			{Name: "bad", Modules: []string{"does-not-exist"}},
		},
	}
	cfg.Target.Path = dir
	cfg.Target.Name = filepath.Base(dir)
	cfg.Store.Path = storeDir

	eng := New(cfg, store)
	_, err := eng.RunPipeline(context.Background(), "bad")
	if err == nil {
		t.Fatal("expected error for pipeline referencing unknown module")
	}
}

// --- Circular dependency ---

func TestE2E_CircularDependency(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "noop", `cat > /dev/null`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{
		{Name: "a", Command: modPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"b"}},
		{Name: "b", Command: modPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"a"}},
	})

	_, err := eng.RunAll(context.Background())
	if err == nil {
		t.Fatal("expected error for circular dependency")
	}
	if !strings.Contains(err.Error(), "circular") {
		t.Errorf("expected circular dependency error, got: %v", err)
	}
}

func TestE2E_SelfDependency(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "noop", `cat > /dev/null`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{
		{Name: "self", Command: modPath, Timeout: 10 * time.Second, Scope: "target", Inputs: []string{"self"}},
	})

	_, err := eng.RunAll(context.Background())
	if err == nil {
		t.Fatal("expected error for self-dependency")
	}
}

// --- Module environment variables ---

func TestE2E_ModuleEnvVars(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "env-check", `
cat > /dev/null
if [ "$THRESHER_CUSTOM_VAR" = "hello-world" ] && [ "$ANOTHER_VAR" = "42" ]; then
  echo '{"type":"finding","finding":{"rule_id":"env-ok","severity":"info","title":"env vars received"}}'
else
  echo '{"type":"finding","finding":{"rule_id":"env-fail","severity":"high","title":"env vars missing"}}'
  exit 1
fi
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "env-check",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
		Env: map[string]string{
			"THRESHER_CUSTOM_VAR": "hello-world",
			"ANOTHER_VAR":        "42",
		},
	}})

	result, err := eng.RunModule(context.Background(), "env-check")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected success, got %s: %s", result.Status, result.Error)
	}
	if len(result.Findings) != 1 || result.Findings[0].RuleID != "env-ok" {
		t.Errorf("expected env-ok finding, got %v", result.Findings)
	}
}

// --- Artifact path escape ---

func TestE2E_ArtifactPathEscape(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "escape", `
cat > /dev/null
echo '{"type":"artifact","artifact":{"kind":"text","path":"/etc/passwd"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "escape",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	result, err := eng.RunModule(context.Background(), "escape")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected error for path escape, got %s", result.Status)
	}
	if !strings.Contains(result.Error, "escapes") {
		t.Errorf("expected 'escapes' in error, got: %s", result.Error)
	}
}

func TestE2E_ArtifactPathTraversal(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "traverse", `
cat > /dev/null
echo '{"type":"artifact","artifact":{"kind":"text","path":"../../etc/passwd"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "traverse",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	result, err := eng.RunModule(context.Background(), "traverse")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected error for path traversal, got %s", result.Status)
	}
}

// --- File-based artifacts ---

func TestE2E_FileArtifact(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":     "package main",
		"report.json": `{"result":"important"}`,
	})
	absReport, _ := filepath.Abs(filepath.Join(dir, "report.json"))

	modPath := writeModule(t, "file-art", fmt.Sprintf(`
cat > /dev/null
echo '{"type":"artifact","artifact":{"kind":"json","path":"%s"}}'
`, absReport))

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "file-art",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	result, err := eng.RunModule(context.Background(), "file-art")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected success, got %s: %s", result.Status, result.Error)
	}
	if len(result.Artifacts) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(result.Artifacts))
	}
	art := result.Artifacts[0]
	if art.Kind != "json" {
		t.Errorf("expected json kind, got %s", art.Kind)
	}
	if art.Size == 0 {
		t.Error("expected non-zero artifact size")
	}

	rc, err := eng.Store.ReadArtifact(context.Background(), art.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	data, _ := io.ReadAll(rc)
	if !strings.Contains(string(data), "important") {
		t.Errorf("artifact content should contain 'important', got: %s", string(data))
	}
}

func TestE2E_FileArtifact_NotFound(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "missing-file", `
cat > /dev/null
echo '{"type":"artifact","artifact":{"kind":"text","path":"nonexistent.txt"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "missing-file",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})

	result, err := eng.RunModule(context.Background(), "missing-file")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected error for missing artifact file, got %s", result.Status)
	}
}

// --- CheckCoverage ---

func TestE2E_CheckCoverage_Whole(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":          "package main",
		"api/handler.go":   "package api",
		"store/store.go":   "package store",
	})

	eng := newTestEngine(t, dir, nil)
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "whole"})

	cov, err := eng.CheckCoverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.AllFiles) != 3 {
		t.Errorf("expected 3 files, got %d", len(cov.AllFiles))
	}
	if len(cov.Covered) != 3 {
		t.Errorf("whole strategy should cover all files, got %d covered", len(cov.Covered))
	}
	if len(cov.Uncovered) != 0 {
		t.Errorf("expected 0 uncovered, got %d", len(cov.Uncovered))
	}
}

func TestE2E_CheckCoverage_ByDirectory(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":          "package main",
		"api/handler.go":   "package api",
		"store/store.go":   "package store",
	})

	eng := newTestEngine(t, dir, nil)
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "by-directory"})

	cov, err := eng.CheckCoverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Chunks) != 3 {
		t.Errorf("expected 3 chunks (root + api + store), got %d", len(cov.Chunks))
	}
	if len(cov.Overlaps) != 0 {
		t.Errorf("by-directory shouldn't have overlaps, got %v", cov.Overlaps)
	}
}

func TestE2E_CheckCoverage_IgnoredDirs(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":                     "package main",
		"vendor/dep/dep.go":           "package dep",
		"node_modules/pkg/index.js":   "module.exports = {}",
	})

	eng := newTestEngine(t, dir, nil)
	eng.Chunker = NewChunker(core.ChunkerSpec{Strategy: "whole"})

	cov, err := eng.CheckCoverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.AllFiles) != 1 {
		t.Errorf("expected 1 file (vendor/node_modules ignored), got %d: %v", len(cov.AllFiles), cov.AllFiles)
	}
}

// --- Sensitivity filtering ---

func TestE2E_SensitivityFiltering(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	hookLog := filepath.Join(t.TempDir(), "sens.log")

	modPath := writeModule(t, "secret-scanner", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"secret-1","severity":"critical","title":"hardcoded password"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:        "secret-scanner",
		Command:     modPath,
		Timeout:     10 * time.Second,
		Scope:       "target",
		Sensitivity: "high",
	}})
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-all",
		On:      []core.EventKind{core.EventScanCompleted},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := eng.RunModule(context.Background(), "secret-scanner")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	logStr := string(data)

	if !strings.Contains(logStr, "_redacted") {
		t.Error("expected hook data to be redacted for sensitive module")
	}
	if strings.Contains(logStr, "hardcoded password") {
		t.Error("sensitive finding details should not appear in hook event")
	}
}

func TestE2E_NonSensitiveModuleNotRedacted(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	hookLog := filepath.Join(t.TempDir(), "normal.log")

	modPath := writeModule(t, "normal", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"normal finding"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "normal",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-all",
		On:      []core.EventKind{core.EventScanCompleted},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := eng.RunModule(context.Background(), "normal")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	logStr := string(data)

	if strings.Contains(logStr, "_redacted") {
		t.Error("non-sensitive module should not be redacted")
	}
	if !strings.Contains(logStr, "findings") {
		t.Error("expected findings count in hook data for non-sensitive module")
	}
}

// --- Import kind auto-detection ---

func TestE2E_Import_AutoDetectSARIF(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"auto"}},"results":[{"ruleId":"r1","level":"error","message":{"text":"auto-detected"}}]}]}`
	sarifPath := filepath.Join(dir, "results.sarif")
	os.WriteFile(sarifPath, []byte(sarif), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{sarifPath}, "auto-tool", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding from auto-detected SARIF, got %d", len(result.Findings))
	}
}

func TestE2E_Import_AutoDetectSARIFJSON(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"auto"}},"results":[{"ruleId":"r1","level":"warning","message":{"text":"auto"}}]}]}`
	sarifPath := filepath.Join(dir, "output.sarif.json")
	os.WriteFile(sarifPath, []byte(sarif), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{sarifPath}, "tool", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding from .sarif.json, got %d", len(result.Findings))
	}
}

func TestE2E_Import_AutoDetectJSON(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `[{"rule_id":"auto-r1","severity":"high","title":"auto json","location":{"file":"a.go","start_line":1}}]`
	jsonPath := filepath.Join(dir, "findings.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{jsonPath}, "auto-tool", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding from auto-detected JSON, got %d", len(result.Findings))
	}
}

func TestE2E_Import_AutoDetectText(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	txtPath := filepath.Join(dir, "log.txt")
	os.WriteFile(txtPath, []byte("some plain text output"), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{txtPath}, "tool", "")
	if err != nil {
		t.Fatal(err)
	}
	// text files get stored as artifacts but no findings are parsed
	if len(result.Artifacts) != 1 {
		t.Errorf("expected 1 artifact, got %d", len(result.Artifacts))
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings from text file, got %d", len(result.Findings))
	}
}

func TestE2E_Import_EmptySource(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	jsonData := `[{"rule_id":"r1","severity":"high","title":"test","location":{"file":"a.go","start_line":1}}]`
	jsonPath := filepath.Join(dir, "scan-output.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{jsonPath}, "", "json")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	// When source is empty, it defaults to import:filename
	if result.Findings[0].Source != "import:scan-output.json" {
		t.Errorf("expected source to default to import:filename, got %q", result.Findings[0].Source)
	}
}

func TestE2E_Import_UnparseableJSON(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	// Valid JSON but not in a parseable findings format
	jsonPath := filepath.Join(dir, "weird.json")
	os.WriteFile(jsonPath, []byte(`{"something":"else","not":"findings"}`), 0644)

	eng := newTestEngine(t, dir, nil)
	result, err := eng.Import(context.Background(), []string{jsonPath}, "tool", "json")
	if err != nil {
		t.Fatal(err)
	}
	// Should store artifact but not error — unparseable JSON findings are nil
	if len(result.Artifacts) != 1 {
		t.Errorf("expected 1 artifact, got %d", len(result.Artifacts))
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for non-findings JSON, got %d", len(result.Findings))
	}
}

// --- Import hooks ---

func TestE2E_Import_FiresNewFindingHook(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	hookLog := filepath.Join(t.TempDir(), "import-hook.log")

	jsonData := `[{"rule_id":"new-vuln","severity":"critical","title":"brand new","location":{"file":"a.go","start_line":1}}]`
	jsonPath := filepath.Join(dir, "findings.json")
	os.WriteFile(jsonPath, []byte(jsonData), 0644)

	eng := newTestEngine(t, dir, nil)
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-new",
		On:      []core.EventKind{core.EventFindingNew},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := eng.Import(context.Background(), []string{jsonPath}, "scanner", "json")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	if !strings.Contains(string(data), "finding.new") {
		t.Errorf("expected finding.new event, got: %s", string(data))
	}
	if !strings.Contains(string(data), "brand new") {
		t.Errorf("expected finding title in hook data, got: %s", string(data))
	}
}

func TestE2E_Import_FiresAbsentFindingHook(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	hookLog := filepath.Join(t.TempDir(), "absent-hook.log")

	v1 := `[{"rule_id":"old-vuln","severity":"high","title":"will disappear","location":{"file":"a.go","start_line":1}}]`
	jsonPath := filepath.Join(dir, "findings.json")
	os.WriteFile(jsonPath, []byte(v1), 0644)

	eng := newTestEngine(t, dir, nil)
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-absent",
		On:      []core.EventKind{core.EventFindingAbsent},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// First import
	_, err := eng.Import(context.Background(), []string{jsonPath}, "scanner", "json")
	if err != nil {
		t.Fatal(err)
	}

	// Second import with the finding gone
	v2 := `[{"rule_id":"new-vuln","severity":"info","title":"different","location":{"file":"b.go","start_line":5}}]`
	os.WriteFile(jsonPath, []byte(v2), 0644)

	_, err = eng.Import(context.Background(), []string{jsonPath}, "scanner", "json")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	if !strings.Contains(string(data), "finding.absent") {
		t.Errorf("expected finding.absent event, got: %s", string(data))
	}
}

// --- DiffSnapshots and DiffLatest edge cases ---

func TestE2E_DiffLatest_NoSnapshots(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	eng := newTestEngine(t, dir, nil)

	diff, beforeID, afterID, err := eng.DiffLatest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil {
		t.Error("expected nil diff with no snapshots")
	}
	if beforeID != "" || afterID != "" {
		t.Error("expected empty snapshot IDs")
	}
}

func TestE2E_DiffLatest_OneSnapshot(t *testing.T) {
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

	eng.RunModule(context.Background(), "simple")

	diff, _, _, err := eng.DiffLatest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if diff != nil {
		t.Error("expected nil diff with only 1 snapshot")
	}
}

func TestE2E_DiffSnapshots_Explicit(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "counter", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"always here","location":{"file":"main.go","start_line":1}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "counter",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.Force = true
	ctx := context.Background()

	// Run 1: produces r1
	eng.RunModule(ctx, "counter")
	snaps1, _ := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: filepath.Base(dir)})

	// Change the module to produce a different finding
	modPath2 := writeModule(t, "counter2", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"r2","severity":"high","title":"new one","location":{"file":"new.go","start_line":5}}}'
`)
	eng.Config.Modules[0].Command = modPath2
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main // v2"), 0644)
	eng.RunModule(ctx, "counter")
	snaps2, _ := eng.Store.ListSnapshots(ctx, core.SnapshotQuery{Target: filepath.Base(dir)})

	diff, err := eng.DiffSnapshots(ctx, snaps1[0].ID, snaps2[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.New) == 0 {
		t.Error("expected at least 1 new finding")
	}
	if len(diff.Fixed) == 0 {
		t.Error("expected at least 1 fixed finding")
	}
}

// --- FormatAggregate ---

func TestE2E_FormatAggregate(t *testing.T) {
	report := AggregateReport{
		TotalTargets:  3,
		Succeeded:     2,
		Failed:        1,
		TotalFindings: 5,
		BySeverity:    map[string]int{"high": 3, "info": 2},
		ByTarget: []TargetSummary{
			{Name: "repo-a", Status: "success", Findings: 3, Artifacts: 1},
			{Name: "repo-b", Status: "success", Findings: 2, Artifacts: 0},
			{Name: "repo-c", Status: "error", Findings: 0, Artifacts: 0, Error: "boom"},
		},
	}

	out := FormatAggregate(report)
	if !strings.Contains(out, "3 (2 succeeded, 1 failed)") {
		t.Errorf("expected target summary, got: %s", out)
	}
	if !strings.Contains(out, "Total findings: 5") {
		t.Errorf("expected total findings, got: %s", out)
	}
	if !strings.Contains(out, "repo-a") || !strings.Contains(out, "repo-c") {
		t.Errorf("expected target names, got: %s", out)
	}
	if !strings.Contains(out, "boom") {
		t.Errorf("expected error message, got: %s", out)
	}
}

// --- RunMulti edge cases ---

func TestE2E_RunMulti_ZeroConcurrency(t *testing.T) {
	base := t.TempDir()

	os.MkdirAll(filepath.Join(base, "repo-a"), 0755)
	os.WriteFile(filepath.Join(base, "repo-a", "main.go"), []byte("package a"), 0644)

	modPath := writeModule(t, "noop", `cat > /dev/null`)

	storeDir := filepath.Join(base, ".thresher")
	store := fs.New(storeDir)

	cfg := &config.Config{
		Modules: []core.ModuleSpec{{
			Name: "noop", Command: modPath, Timeout: 10 * time.Second, Scope: "target",
		}},
	}
	cfg.Target.Path = base
	cfg.Target.Name = "multi"
	cfg.Store.Path = storeDir
	cfg.Chunking.Strategy = "whole"

	eng := New(cfg, store)

	targets := []core.Target{
		{Kind: core.TargetDirectory, Name: "repo-a", Path: filepath.Join(base, "repo-a")},
	}

	// concurrency 0 should default to 4 and not panic
	results := eng.RunMulti(context.Background(), targets, 0, "")
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

// --- Scan fires finding.new hook ---

func TestE2E_ScanFiresNewFindingHook(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	hookLog := filepath.Join(t.TempDir(), "new.log")

	modPath := writeModule(t, "scanner", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"vuln-1","severity":"high","title":"new vulnerability"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "scanner",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.HookBus = hook.NewBus([]core.HookSpec{{
		Name:    "log-new",
		On:      []core.EventKind{core.EventFindingNew},
		Command: fmt.Sprintf("cat >> %s", hookLog),
	}}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_, err := eng.RunModule(context.Background(), "scanner")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(hookLog)
	if err != nil {
		t.Fatalf("hook log not written: %v", err)
	}
	if !strings.Contains(string(data), "finding.new") {
		t.Errorf("expected finding.new event, got: %s", string(data))
	}
}

// --- Module config passthrough ---

func TestE2E_ModuleConfigPassthrough(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "config-check", `
INPUT=$(cat)
LANG=$(echo "$INPUT" | jq -r '.config.language // empty')
if [ "$LANG" = "go" ]; then
  echo '{"type":"finding","finding":{"rule_id":"config-ok","severity":"info","title":"config received"}}'
else
  echo '{"type":"finding","finding":{"rule_id":"config-fail","severity":"high","title":"config missing"}}'
  exit 1
fi
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "config-check",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
		Config:  map[string]any{"language": "go"},
	}})

	result, err := eng.RunModule(context.Background(), "config-check")
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected success, got %s: %s", result.Status, result.Error)
	}
	if len(result.Findings) != 1 || result.Findings[0].RuleID != "config-ok" {
		t.Errorf("expected config-ok finding, got %v", result.Findings)
	}
}

// --- Finding ID determinism ---

func TestE2E_FindingID_StableAcrossRuns(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "stable", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"vuln-1","severity":"high","title":"always the same","location":{"file":"main.go","start_line":5}}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "stable",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	eng.Force = true

	r1, _ := eng.RunModule(context.Background(), "stable")
	r2, _ := eng.RunModule(context.Background(), "stable")

	if len(r1.Findings) != 1 || len(r2.Findings) != 1 {
		t.Fatalf("expected 1 finding per run, got %d and %d", len(r1.Findings), len(r2.Findings))
	}
	if r1.Findings[0].ID != r2.Findings[0].ID {
		t.Errorf("finding ID should be deterministic: %s != %s", r1.Findings[0].ID, r2.Findings[0].ID)
	}
}

// --- detectKind ---

func TestDetectKind(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"output.sarif", "sarif"},
		{"output.SARIF", "sarif"},
		{"output.sarif.json", "sarif"},
		{"output.json", "json"},
		{"output.csv", "csv"},
		{"output.txt", "text"},
		{"output.xml", "text"},
		{"noext", "text"},
	}
	for _, tc := range cases {
		got := detectKind(tc.path)
		if got != tc.want {
			t.Errorf("detectKind(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// --- Snapshot provenance ---

func TestE2E_SnapshotProvenance(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "prov", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"found"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "prov",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	ctx := context.Background()

	eng.RunModule(ctx, "prov")

	snap, err := eng.Store.GetLatestSnapshot(ctx, filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Provenance["prov"]; !ok {
		t.Error("expected provenance entry for 'prov' module")
	}
	if snap.Provenance["prov"].Timestamp.IsZero() {
		t.Error("expected non-zero provenance timestamp")
	}
}

// --- Scan event stored ---

func TestE2E_ScanEventStored(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})

	modPath := writeModule(t, "evmod", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"r1","severity":"info","title":"found"}}'
`)

	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "evmod",
		Command: modPath,
		Timeout: 10 * time.Second,
		Scope:   "target",
	}})
	ctx := context.Background()

	eng.RunModule(ctx, "evmod")

	events, err := eng.Store.ListEvents(ctx, core.EventQuery{Target: filepath.Base(dir)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Kind == core.EventScanCompleted && ev.Module == "evmod" {
			found = true
			if ev.Data["findings"] != float64(1) {
				data, _ := json.Marshal(ev.Data)
				t.Errorf("expected findings:1 in event data, got: %s", string(data))
			}
		}
	}
	if !found {
		t.Error("expected scan.completed event to be stored")
	}
}
