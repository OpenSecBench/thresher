package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestE2E_RunContext_PassedToModule(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
input=$(cat)
mode=$(echo "$input" | python3 -c "import sys,json; rc=json.load(sys.stdin).get('run_context',{}); print(rc.get('mode',''))")
trigger=$(echo "$input" | python3 -c "import sys,json; rc=json.load(sys.stdin).get('run_context',{}); print(rc.get('trigger',''))")
provider=$(echo "$input" | python3 -c "import sys,json; rc=json.load(sys.stdin).get('run_context',{}); print(rc.get('provider',''))")
base_ref=$(echo "$input" | python3 -c "import sys,json; rc=json.load(sys.stdin).get('run_context',{}); print(rc.get('base_ref',''))")
if [ "$mode" != "ci" ]; then
  echo "expected mode=ci, got $mode" >&2
  exit 2
fi
if [ "$trigger" != "pull_request" ]; then
  echo "expected trigger=pull_request, got $trigger" >&2
  exit 2
fi
if [ "$provider" != "github" ]; then
  echo "expected provider=github, got $provider" >&2
  exit 2
fi
if [ "$base_ref" != "main" ]; then
  echo "expected base_ref=main, got $base_ref" >&2
  exit 2
fi
echo '{"type":"finding","finding":{"rule_id":"ok","severity":"info","title":"Context received","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target:  config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name:    "ctx-reader",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	eng.RunContext = &core.RunContext{
		Mode:     core.ModeCI,
		Trigger:  core.TriggerPullRequest,
		Provider: "github",
		BaseRef:  "main",
		RunID:    "12345",
		Metadata: map[string]string{"repository": "org/repo"},
	}

	result, err := eng.RunModule(context.Background(), "ctx-reader")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Fatalf("expected success, got %s: %s", result.Status, result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
}

func TestE2E_RunContext_NilWhenLocal(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
input=$(cat)
has_rc=$(echo "$input" | python3 -c "import sys,json; d=json.load(sys.stdin); print('yes' if d.get('run_context') else 'no')")
if [ "$has_rc" != "no" ]; then
  echo "expected no run_context when nil, got one" >&2
  exit 2
fi
echo '{"type":"finding","finding":{"rule_id":"ok","severity":"info","title":"No context","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target:  config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name:    "no-ctx",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	// RunContext left nil — should be omitted from JSON

	result, err := eng.RunModule(context.Background(), "no-ctx")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Fatalf("expected success, got %s: %s", result.Status, result.Error)
	}
}
