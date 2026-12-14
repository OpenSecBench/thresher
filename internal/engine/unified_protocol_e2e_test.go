package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/hook"
	"github.com/opensecbench/thresher/internal/protocol"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestE2E_UnifiedProtocol_ModuleReceivesExecInput(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	storeDir := filepath.Join(dir, "store")
	store := fs.New(storeDir)

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
# Validate that stdin is an ExecInput with context="module"
input=$(cat)
ctx=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin)['context'])")
ver=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin)['version'])")
if [ "$ctx" != "module" ]; then
  echo "expected context=module, got $ctx" >&2
  exit 2
fi
if [ "$ver" != "1" ]; then
  echo "expected version=1, got $ver" >&2
  exit 2
fi
echo '{"type":"finding","finding":{"rule_id":"input-check","severity":"info","title":"ExecInput validated","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name:    "input-validator",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "input-validator")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Fatalf("expected success, got %s: %s", result.Status, result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "input-check" {
		t.Errorf("expected rule_id input-check, got %s", result.Findings[0].RuleID)
	}
}

func TestE2E_UnifiedProtocol_ModuleDropsChunkMessages(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	storeDir := filepath.Join(dir, "store")
	store := fs.New(storeDir)

	script := filepath.Join(dir, "module.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Module tries to emit a chunk message (should be dropped by capability filter)
echo '{"type":"chunk","chunk":{"name":"sneaky","files":["file.go"]}}'
# Also emit a valid finding
echo '{"type":"finding","finding":{"rule_id":"legit","severity":"low","title":"Real finding","location":{"file":"file.go","start_line":1}}}'
`), 0o755)

	cfg := &config.Config{
		Target: config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name:    "chunk-emitter",
			Command: script,
			Timeout: 10 * time.Second,
		}},
	}

	eng := New(cfg, store)
	result, err := eng.RunModule(context.Background(), "chunk-emitter")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding (chunk dropped), got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "legit" {
		t.Errorf("expected rule_id legit, got %s", result.Findings[0].RuleID)
	}
}

func TestE2E_UnifiedProtocol_ChunkerReceivesExecInput(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "a.go"), []byte("package a"), 0o644)

	script := filepath.Join(dir, "chunker.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
input=$(cat)
ctx=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin)['context'])")
if [ "$ctx" != "chunker" ]; then
  echo "expected context=chunker, got $ctx" >&2
  exit 2
fi
echo '{"type":"chunk","chunk":{"name":"all","files":["a.go"]}}'
`), 0o755)

	chunker := &Chunker{
		Spec: core.ChunkerSpec{Command: script},
	}
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: targetDir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	if chunks[0].Name != "all" {
		t.Errorf("expected chunk name 'all', got %s", chunks[0].Name)
	}
}

func TestE2E_UnifiedProtocol_ChunkerDropsFindingMessages(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "a.go"), []byte("package a"), 0o644)

	script := filepath.Join(dir, "chunker.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Chunker tries to emit a finding (should be dropped)
echo '{"type":"finding","finding":{"rule_id":"sneaky","severity":"critical","title":"Injected finding","location":{"file":"a.go","start_line":1}}}'
# Also emit a valid chunk
echo '{"type":"chunk","chunk":{"name":"legit","files":["a.go"]}}'
`), 0o755)

	chunker := &Chunker{
		Spec: core.ChunkerSpec{Command: script},
	}
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: targetDir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk (finding dropped), got %d", len(chunks))
	}
	if chunks[0].Name != "legit" {
		t.Errorf("expected chunk name 'legit', got %s", chunks[0].Name)
	}
}

func TestE2E_UnifiedProtocol_ChunkerReportsUsage(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "a.go"), []byte("package a"), 0o644)

	script := filepath.Join(dir, "chunker.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"usage","usage":{"input_tokens":100,"output_tokens":50,"total_tokens":150,"cost":0.001,"model":"claude-sonnet-5-5"}}'
echo '{"type":"chunk","chunk":{"name":"all","files":["a.go"]}}'
echo '{"type":"usage","usage":{"input_tokens":200,"output_tokens":100,"total_tokens":300,"cost":0.002}}'
`), 0o755)

	chunker := &Chunker{
		Spec: core.ChunkerSpec{Command: script},
	}
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: targetDir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	if chunker.LastUsage.InputTokens != 300 {
		t.Errorf("expected 300 input tokens, got %d", chunker.LastUsage.InputTokens)
	}
	if chunker.LastUsage.OutputTokens != 150 {
		t.Errorf("expected 150 output tokens, got %d", chunker.LastUsage.OutputTokens)
	}
	if chunker.LastUsage.TotalTokens != 450 {
		t.Errorf("expected 450 total tokens, got %d", chunker.LastUsage.TotalTokens)
	}
	if chunker.LastUsage.Model != "claude-sonnet-5-5" {
		t.Errorf("expected model claude-sonnet-5-5, got %s", chunker.LastUsage.Model)
	}
}

func TestE2E_UnifiedProtocol_HookEmitsFindings(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "file.go"), []byte("package main"), 0o644)

	storeDir := filepath.Join(dir, "store")
	store := fs.New(storeDir)

	script := filepath.Join(dir, "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"hook-check","severity":"medium","title":"Hook finding","location":{"file":"file.go","start_line":5}}}'
echo '{"type":"usage","usage":{"input_tokens":50,"output_tokens":25,"total_tokens":75,"cost":0.0005}}'
`), 0o755)

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Module:    "some-module",
		Timestamp: time.Now(),
	}

	result, err := hook.Run(context.Background(), core.HookSpec{
		Name:    "finding-hook",
		Command: script,
		Timeout: 10 * time.Second,
	}, event, core.Target{Path: targetDir, Name: "test"}, nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success, got error: %s", result.Error)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.Source != "hook:finding-hook" {
		t.Errorf("expected source 'hook:finding-hook', got %s", f.Source)
	}
	if f.RuleID != "hook-check" {
		t.Errorf("expected rule_id 'hook-check', got %s", f.RuleID)
	}
	if f.Metadata["hook"] != "finding-hook" {
		t.Errorf("expected metadata hook='finding-hook', got %v", f.Metadata["hook"])
	}
	if f.Metadata["trigger_event"] != string(core.EventScanCompleted) {
		t.Errorf("expected trigger_event, got %v", f.Metadata["trigger_event"])
	}
	if result.Usage.InputTokens != 50 {
		t.Errorf("expected 50 input tokens, got %d", result.Usage.InputTokens)
	}

	// Verify findings can be persisted through the store
	f.ID = "hook-finding-1"
	if err := store.WriteFinding(context.Background(), f); err != nil {
		t.Fatalf("store finding: %v", err)
	}
	findings, err := store.ListFindings(context.Background(), core.FindingQuery{Source: "hook:finding-hook"})
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 stored finding, got %d", len(findings))
	}
}

func TestE2E_UnifiedProtocol_HookDropsArtifactMessages(t *testing.T) {
	script := filepath.Join(t.TempDir(), "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Hook tries to emit an artifact (should be dropped)
echo '{"type":"artifact","artifact":{"kind":"report","inline":true,"content":"sneaky data"}}'
# Also emit a valid finding
echo '{"type":"finding","finding":{"rule_id":"legit-hook","severity":"low","title":"Real hook finding","location":{"file":"x.go","start_line":1}}}'
`), 0o755)

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	}

	result, err := hook.Run(context.Background(), core.HookSpec{
		Name:    "artifact-hook",
		Command: script,
		Timeout: 10 * time.Second,
	}, event, core.Target{Name: "test"}, nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding (artifact dropped), got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "legit-hook" {
		t.Errorf("expected rule_id legit-hook, got %s", result.Findings[0].RuleID)
	}
}

func TestE2E_UnifiedProtocol_HookSensitivityInherited(t *testing.T) {
	script := filepath.Join(t.TempDir(), "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"sens-check","severity":"high","title":"Sensitive finding","location":{"file":"secret.go","start_line":1}}}'
`), 0o755)

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Module:    "secret-scanner",
		Timestamp: time.Now(),
	}

	sensitive := map[string]bool{"secret-scanner": true}
	result, err := hook.Run(context.Background(), core.HookSpec{
		Name:    "sens-hook",
		Command: script,
		Timeout: 10 * time.Second,
	}, event, core.Target{Name: "test"}, sensitive)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Metadata["sensitivity"] != "high" {
		t.Errorf("expected sensitivity=high metadata, got %v", result.Findings[0].Metadata["sensitivity"])
	}
}

func TestE2E_UnifiedProtocol_HookReceivesExecInput(t *testing.T) {
	script := filepath.Join(t.TempDir(), "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
# Validate that stdin is an ExecInput with context="hook" and has event
input=$(cat)
ctx=$(echo "$input" | python3 -c "import sys,json; print(json.load(sys.stdin)['context'])")
has_event=$(echo "$input" | python3 -c "import sys,json; d=json.load(sys.stdin); print('yes' if 'event' in d and d['event'] is not None else 'no')")
if [ "$ctx" != "hook" ]; then
  echo "expected context=hook, got $ctx" >&2
  exit 2
fi
if [ "$has_event" != "yes" ]; then
  echo "expected event in input" >&2
  exit 2
fi
`), 0o755)

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
		Data:      map[string]any{"findings": 5},
	}

	result, err := hook.Run(context.Background(), core.HookSpec{
		Name:    "input-check-hook",
		Command: script,
		Timeout: 10 * time.Second,
	}, event, core.Target{Name: "test"}, nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success, got: %s", result.Error)
	}
}

func TestE2E_UnifiedProtocol_HookExitCodeDiscards(t *testing.T) {
	script := filepath.Join(t.TempDir(), "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
# Emit findings then exit with code 2 — findings should be discarded
echo '{"type":"finding","finding":{"rule_id":"discarded","severity":"high","title":"Should be dropped","location":{"file":"x.go","start_line":1}}}'
exit 2
`), 0o755)

	event := core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	}

	result, err := hook.Run(context.Background(), core.HookSpec{
		Name:    "exit2-hook",
		Command: script,
		Timeout: 10 * time.Second,
	}, event, core.Target{Name: "test"}, nil)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Success {
		t.Fatal("expected failure for exit code 2")
	}
	if len(result.Findings) != 0 {
		t.Fatalf("expected 0 findings (exit ≥2 discards), got %d", len(result.Findings))
	}
}

func TestE2E_UnifiedProtocol_ExecInputJSONShape(t *testing.T) {
	input := protocol.ExecInput{
		Version: "1",
		Context: protocol.ContextModule,
		Target:  core.Target{Kind: "repo", Name: "test", Path: "/tmp/test"},
		Config:  map[string]any{"key": "value"},
		Cache:   &protocol.CacheInfo{AllChanged: true},
	}

	data, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var raw map[string]any
	json.Unmarshal(data, &raw)

	if raw["version"] != "1" {
		t.Errorf("expected version '1', got %v", raw["version"])
	}
	if raw["context"] != "module" {
		t.Errorf("expected context 'module', got %v", raw["context"])
	}
	if raw["event"] != nil {
		t.Error("event should be omitted for module context")
	}

	target := raw["target"].(map[string]any)
	if target["name"] != "test" {
		t.Errorf("expected target.name 'test', got %v", target["name"])
	}

	hookInput := protocol.ExecInput{
		Version: "1",
		Context: protocol.ContextHook,
		Target:  core.Target{Name: "test"},
		Event:   &core.Event{Kind: core.EventScanCompleted, Target: "test"},
	}

	data2, _ := json.Marshal(hookInput)
	var raw2 map[string]any
	json.Unmarshal(data2, &raw2)

	if raw2["context"] != "hook" {
		t.Errorf("expected context 'hook', got %v", raw2["context"])
	}
	if raw2["event"] == nil {
		t.Error("event should be present for hook context")
	}
}

func TestE2E_UnifiedProtocol_FilteredHandlerAllowlist(t *testing.T) {
	tests := []struct {
		name    string
		ctx     protocol.ExecContext
		msgType protocol.MessageType
		allowed bool
	}{
		{"module-finding", protocol.ContextModule, protocol.MsgFinding, true},
		{"module-artifact", protocol.ContextModule, protocol.MsgArtifact, true},
		{"module-chunk", protocol.ContextModule, protocol.MsgChunk, false},
		{"module-usage", protocol.ContextModule, protocol.MsgUsage, true},
		{"chunker-chunk", protocol.ContextChunker, protocol.MsgChunk, true},
		{"chunker-finding", protocol.ContextChunker, protocol.MsgFinding, false},
		{"chunker-artifact", protocol.ContextChunker, protocol.MsgArtifact, false},
		{"chunker-usage", protocol.ContextChunker, protocol.MsgUsage, true},
		{"hook-finding", protocol.ContextHook, protocol.MsgFinding, true},
		{"hook-artifact", protocol.ContextHook, protocol.MsgArtifact, false},
		{"hook-chunk", protocol.ContextHook, protocol.MsgChunk, false},
		{"hook-usage", protocol.ContextHook, protocol.MsgUsage, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var received bool
			handler := protocol.FilteredHandler(tt.ctx, func(msg protocol.OutputMessage) error {
				received = true
				return nil
			})

			handler(protocol.OutputMessage{Type: tt.msgType})

			if received != tt.allowed {
				t.Errorf("context=%s type=%s: expected allowed=%v, got received=%v",
					tt.ctx, tt.msgType, tt.allowed, received)
			}
		})
	}
}

func TestE2E_UnifiedProtocol_BusReturnsHookFindings(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "hook.sh")
	os.WriteFile(script, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"bus-find","severity":"medium","title":"Bus finding","location":{"file":"x.go","start_line":1}}}'
`), 0o755)

	bus := hook.NewBus([]core.HookSpec{{
		Name:    "bus-hook",
		Command: script,
		On:      []core.EventKind{core.EventScanCompleted},
		Timeout: 10 * time.Second,
	}}, nil)

	bus.SetTarget(core.Target{Name: "test"})

	findings := bus.Fire(context.Background(), core.Event{
		Kind:      core.EventScanCompleted,
		Target:    "test",
		Timestamp: time.Now(),
	})

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding from bus, got %d", len(findings))
	}
	if findings[0].Source != "hook:bus-hook" {
		t.Errorf("expected source 'hook:bus-hook', got %s", findings[0].Source)
	}

	results := bus.Results()
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !results[0].Success {
		t.Errorf("expected success, got error: %s", results[0].Error)
	}
}
