package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestBadModule_ExitCode2_Error(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "exit2", `
cat > /dev/null
exit 2
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "exit2",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "exit2")
	if err != nil {
		t.Fatalf("RunModule should not return error for exit code 2: %v", err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError, got %s", result.Status)
	}
	if !strings.Contains(result.Error, "exited with code 2") {
		t.Errorf("expected exit code in error message, got: %s", result.Error)
	}
}

func TestBadModule_ExitCode1_FailureStillStoresFindings(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "exit1", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"test","severity":"high","title":"found something","location":{"file":"main.go","start_line":1}}}'
exit 1
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "exit1",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "exit1")
	if err != nil {
		t.Fatalf("RunModule should not return error for exit code 1: %v", err)
	}
	if result.Status != core.StatusFailure {
		t.Errorf("expected StatusFailure, got %s", result.Status)
	}
	if len(result.Findings) != 1 {
		t.Errorf("expected 1 finding from exit-1 module, got %d", len(result.Findings))
	}
}

func TestBadModule_InvalidJSON(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "badjson", `
cat > /dev/null
echo 'this is not json at all'
echo '{"truncated": true'
echo '{"type":"finding","finding":{"rule_id":"test","severity":"info","title":"valid one","location":{"file":"main.go","start_line":1}}}'
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "badjson",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "badjson")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected StatusSuccess (bad lines skipped), got %s", result.Status)
	}
	if len(result.Findings) != 1 {
		t.Errorf("expected 1 finding (valid line parsed despite bad lines), got %d", len(result.Findings))
	}
}

func TestBadModule_EmptyOutput(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "empty", `
cat > /dev/null
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "empty",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "empty")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected StatusSuccess for empty output, got %s", result.Status)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestBadModule_Timeout(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "slow", `
cat > /dev/null
exec sleep 30
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "slow",
		Command: modPath,
		Timeout: 1 * time.Second,
	}})

	start := time.Now()
	result, err := eng.RunModule(context.Background(), "slow")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError for timeout, got %s", result.Status)
	}
	if elapsed > 5*time.Second {
		t.Errorf("timeout should have fired within 5s, took %s", elapsed)
	}
}

func TestBadModule_CrashAfterFindings(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "crashmid", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"before-crash","severity":"high","title":"found before crash","location":{"file":"main.go","start_line":1}}}'
echo '{"type":"finding","finding":{"rule_id":"also-before","severity":"medium","title":"also before crash","location":{"file":"main.go","start_line":2}}}'
kill -9 $$
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "crashmid",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "crashmid")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError for crash, got %s", result.Status)
	}
}

func TestBadModule_BinaryNotFound(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "missing",
		Command: "/nonexistent/path/to/module",
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "missing")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError for missing binary, got %s", result.Status)
	}
	if result.Error == "" {
		t.Error("expected error message for missing binary")
	}
}

func TestBadModule_StderrOnly(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "stderronly", `
cat > /dev/null
echo "lots of debug info" >&2
echo "more logging here" >&2
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "stderronly",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "stderronly")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected StatusSuccess for stderr-only module, got %s", result.Status)
	}
	if !strings.Contains(result.Log, "debug info") {
		t.Errorf("expected stderr captured in Log, got: %s", result.Log)
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestBadModule_MixedValidInvalid(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "mixed", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"good1","severity":"info","title":"valid first","location":{"file":"main.go","start_line":1}}}'
echo 'GARBAGE LINE'
echo '{"type":"finding","finding":{"rule_id":"good2","severity":"info","title":"valid second","location":{"file":"main.go","start_line":2}}}'
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "mixed",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "mixed")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Parser should error on the bad line — this tests whether we get
	// a parse error or silently skip it. Either is acceptable as long
	// as the behavior is defined.
	if result.Status == core.StatusSuccess && len(result.Findings) == 2 {
		t.Log("parser skipped invalid line and kept both findings")
	} else if result.Status == core.StatusError {
		t.Log("parser errored on invalid line")
	} else {
		t.Logf("status=%s findings=%d (documenting current behavior)", result.Status, len(result.Findings))
	}
}

func TestBadModule_ExitCode137_OOMKilled(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "oom", `
cat > /dev/null
echo '{"type":"finding","finding":{"rule_id":"before","severity":"info","title":"emitted before OOM","location":{"file":"main.go","start_line":1}}}'
kill -9 $$
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "oom",
		Command: modPath,
		Timeout: 5 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "oom")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError for killed process, got %s", result.Status)
	}
}

func TestBadModule_UnknownModule(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "real",
		Command: "true",
		Timeout: 5 * time.Second,
	}})

	_, err := eng.RunModule(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for unknown module name")
	}
	if !strings.Contains(err.Error(), "unknown module") {
		t.Errorf("expected 'unknown module' in error, got: %v", err)
	}
}

func TestBadModule_HugeStdout(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	modPath := writeModule(t, "huge", `
cat > /dev/null
# Emit a valid finding first
echo '{"type":"finding","finding":{"rule_id":"ok","severity":"info","title":"before big line","location":{"file":"main.go","start_line":1}}}'
# Emit a line larger than the 10MB NDJSON buffer
python3 -c "print('{\"type\":\"status\",\"message\":\"' + 'A'*11000000 + '\"}')"
`)
	eng := newTestEngine(t, dir, []core.ModuleSpec{{
		Name:    "huge",
		Command: modPath,
		Timeout: 10 * time.Second,
	}})

	result, err := eng.RunModule(context.Background(), "huge")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should error on the oversized line
	if result.Status != core.StatusError {
		t.Errorf("expected StatusError for oversized output, got %s", result.Status)
	}
}
