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
	"github.com/opensecbench/thresher/internal/llm"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestE2E_Pipeline_SASTPlusLLMConsolidation(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "handlers.go"), []byte(`package main
import "fmt"
func handleUser(input string) {
	query := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", input)
	_ = query
}
`), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	// Stage 1: SAST module emits 3 findings (2 real, 1 false positive)
	sastScript := filepath.Join(dir, "sast.sh")
	os.WriteFile(sastScript, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"sqli-sprintf","severity":"high","title":"SQL injection via Sprintf","location":{"file":"handlers.go","start_line":4}}}'
echo '{"type":"finding","finding":{"rule_id":"insecure-http","severity":"medium","title":"HTTP without TLS","location":{"file":"main.go","start_line":10}}}'
echo '{"type":"finding","finding":{"rule_id":"error-unchecked","severity":"low","title":"Error return not checked","location":{"file":"handlers.go","start_line":5}}}'
echo '{"type":"summary"}'
`), 0o755)

	// Stage 2: LLM consolidation confirms 1, drops 2
	// The mock LLM receives all 3 SAST findings and returns only the real one
	consolidateResponse := json.RawMessage(`{
		"findings": [
			{
				"rule_id": "sql-injection",
				"severity": "high",
				"title": "SQL injection in handleUser",
				"file": "handlers.go",
				"start_line": 4,
				"description": "User input interpolated directly into SQL query via fmt.Sprintf. Source: input parameter. Sink: query variable used in db operation. No parameterized query.",
				"confidence": "high",
				"tags": ["reachable", "network-accessible"]
			}
		]
	}`)

	provider := &mockProvider{
		responses: []*llm.ChatResponse{
			{
				Content: []llm.ContentBlock{{
					Type:       llm.ContentToolUse,
					ToolCallID: "call_1",
					ToolName:   "report_findings",
					Input:      consolidateResponse,
				}},
				StopReason: llm.StopEndTurn,
				Usage:      llm.TokenUsage{InputTokens: 500, OutputTokens: 100},
			},
		},
	}

	registry := llm.NewRegistry()
	registry.Register("test-llm", provider)

	cfg := &config.Config{
		Target: config.TargetConfig{
			Path: targetDir,
			Name: "test",
			Labels: map[string]string{
				"exposure": "external",
			},
		},
		Modules: []core.ModuleSpec{
			{
				Name:    "sast",
				Command: sastScript,
				Timeout: 10 * time.Second,
				Labels:  map[string]string{"type": "sast"},
			},
			{
				Name:     "consolidate",
				Type:     "llm",
				Provider: "test-llm",
				Inputs:   []string{"sast"},
				Prompt: &core.ModulePrompt{
					System: "Consolidate findings. Drop false positives.",
				},
				Timeout: 30 * time.Second,
				Labels:  map[string]string{"type": "consolidation"},
			},
		},
		Pipelines: []config.PipelineSpec{
			{Name: "full", Modules: []string{"sast", "consolidate"}},
		},
		Store: config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.Registry = fs.NewFileRegistry(filepath.Join(dir, "store"))
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)

	results, err := eng.RunPipeline(context.Background(), "full")
	if err != nil {
		t.Fatalf("pipeline error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 module results, got %d", len(results))
	}

	// SAST should produce 3 findings
	sastResult := results[0]
	if len(sastResult.Findings) != 3 {
		t.Fatalf("expected 3 SAST findings, got %d", len(sastResult.Findings))
	}

	// Consolidation should produce 1 (dropped the false positive and noise)
	consolidateResult := results[1]
	if len(consolidateResult.Findings) != 1 {
		t.Fatalf("expected 1 consolidated finding, got %d", len(consolidateResult.Findings))
	}

	f := consolidateResult.Findings[0]
	if f.RuleID != "sql-injection" {
		t.Errorf("expected sql-injection, got %s", f.RuleID)
	}
	if f.Severity != core.SeverityHigh {
		t.Errorf("expected high severity, got %s", f.Severity)
	}

	// Verify LLM-produced tags survived
	if len(f.Tags) != 2 {
		t.Fatalf("expected 2 tags, got %d: %v", len(f.Tags), f.Tags)
	}
	hasReachable := false
	hasNetwork := false
	for _, tag := range f.Tags {
		if tag == "reachable" {
			hasReachable = true
		}
		if tag == "network-accessible" {
			hasNetwork = true
		}
	}
	if !hasReachable || !hasNetwork {
		t.Errorf("expected tags [reachable, network-accessible], got %v", f.Tags)
	}

	// Verify labels were propagated (from target + module)
	if f.Labels["exposure"] != "external" {
		t.Errorf("expected exposure=external label, got %s", f.Labels["exposure"])
	}
	if f.Labels["type"] != "consolidation" {
		t.Errorf("expected type=consolidation label, got %s", f.Labels["type"])
	}
	if f.Labels["thresher.source"] != "module:consolidate" {
		t.Errorf("expected thresher.source=module:consolidate, got %s", f.Labels["thresher.source"])
	}
}

func TestE2E_Pipeline_UpstreamFindingsPassedToLLM(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "app.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	sastScript := filepath.Join(dir, "sast.sh")
	os.WriteFile(sastScript, []byte(`#!/bin/sh
cat >/dev/null
echo '{"type":"finding","finding":{"rule_id":"cmdi","severity":"high","title":"Command injection","location":{"file":"app.go","start_line":5}}}'
echo '{"type":"summary"}'
`), 0o755)

	var capturedRequest *llm.ChatRequest
	provider := &capturingProvider{
		inner: &mockProvider{
			responses: []*llm.ChatResponse{{
				Content: []llm.ContentBlock{{
					Type:       llm.ContentToolUse,
					ToolCallID: "c1",
					ToolName:   "report_findings",
					Input:      json.RawMessage(`{"findings":[]}`),
				}},
				StopReason: llm.StopEndTurn,
				Usage:      llm.TokenUsage{InputTokens: 100, OutputTokens: 20},
			}},
		},
		onChat: func(req *llm.ChatRequest) { capturedRequest = req },
	}

	registry := llm.NewRegistry()
	registry.Register("test-llm", provider)

	cfg := &config.Config{
		Target: config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{
			{Name: "sast", Command: sastScript, Timeout: 10 * time.Second},
			{
				Name: "review", Type: "llm", Provider: "test-llm",
				Inputs:  []string{"sast"},
				Prompt:  &core.ModulePrompt{System: "Review. {{if .Findings}}Has {{len .Findings}} upstream.{{end}}"},
				Timeout: 30 * time.Second,
			},
		},
		Pipelines: []config.PipelineSpec{{Name: "p", Modules: []string{"sast", "review"}}},
		Store:     config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.Registry = fs.NewFileRegistry(filepath.Join(dir, "store"))
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)

	_, err := eng.RunPipeline(context.Background(), "p")
	if err != nil {
		t.Fatalf("pipeline error: %v", err)
	}

	if capturedRequest == nil {
		t.Fatal("LLM provider was not called")
	}

	if capturedRequest.System == "" {
		t.Fatal("expected non-empty system prompt")
	}

	// The template says "Has 1 upstream" when findings exist
	if !containsAny(capturedRequest.System, "1 upstream", "Command injection") {
		truncated := capturedRequest.System
		if len(truncated) > 200 {
			truncated = truncated[:200]
		}
		t.Errorf("expected upstream findings in system prompt, got: %s", truncated)
	}
}

func TestE2E_Pipeline_TagFilterAfterLLM(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "app.go"), []byte("package main"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	// LLM returns findings with different reachability tags
	findingsJSON := json.RawMessage(`{
		"findings": [
			{
				"rule_id": "sqli", "severity": "high", "title": "Reachable SQLi",
				"file": "app.go", "start_line": 1, "description": "real", "confidence": "high",
				"tags": ["reachable", "network-accessible"]
			},
			{
				"rule_id": "dead-code", "severity": "medium", "title": "Unreachable issue",
				"file": "app.go", "start_line": 10, "description": "dead code", "confidence": "low",
				"tags": ["unreachable"]
			}
		]
	}`)

	provider := &mockProvider{
		responses: []*llm.ChatResponse{{
			Content: []llm.ContentBlock{{
				Type: llm.ContentToolUse, ToolCallID: "c1",
				ToolName: "report_findings", Input: findingsJSON,
			}},
			StopReason: llm.StopEndTurn,
			Usage:      llm.TokenUsage{InputTokens: 200, OutputTokens: 80},
		}},
	}

	registry := llm.NewRegistry()
	registry.Register("test-llm", provider)

	cfg := &config.Config{
		Target: config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name: "review", Type: "llm", Provider: "test-llm",
			Prompt:  &core.ModulePrompt{System: "Review code."},
			Timeout: 30 * time.Second,
		}},
		Store: config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.Registry = fs.NewFileRegistry(filepath.Join(dir, "store"))
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)

	_, err := eng.RunModule(context.Background(), "review")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Query all findings
	all, err := store.ListFindings(context.Background(), core.FindingQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 findings stored, got %d", len(all))
	}

	// Filter by reachable tag
	reachable, err := store.ListFindings(context.Background(), core.FindingQuery{
		Tags: []string{"reachable"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(reachable) != 1 {
		t.Fatalf("expected 1 reachable finding, got %d", len(reachable))
	}
	if reachable[0].RuleID != "sqli" {
		t.Errorf("expected sqli, got %s", reachable[0].RuleID)
	}

	// Filter by unreachable tag
	unreachable, err := store.ListFindings(context.Background(), core.FindingQuery{
		Tags: []string{"unreachable"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(unreachable) != 1 {
		t.Fatalf("expected 1 unreachable finding, got %d", len(unreachable))
	}

	// Filter by network-accessible tag
	networkAccessible, err := store.ListFindings(context.Background(), core.FindingQuery{
		Tags: []string{"network-accessible"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(networkAccessible) != 1 {
		t.Fatalf("expected 1 network-accessible finding, got %d", len(networkAccessible))
	}

	// Filter by multiple tags (AND)
	both, err := store.ListFindings(context.Background(), core.FindingQuery{
		Tags: []string{"reachable", "network-accessible"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(both) != 1 {
		t.Fatalf("expected 1 finding matching both tags, got %d", len(both))
	}

	// Filter by tag that doesn't exist
	none, err := store.ListFindings(context.Background(), core.FindingQuery{
		Tags: []string{"nonexistent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(none) != 0 {
		t.Fatalf("expected 0 findings for nonexistent tag, got %d", len(none))
	}
}

// capturingProvider wraps a provider and captures the first request
type capturingProvider struct {
	inner  llm.Provider
	onChat func(req *llm.ChatRequest)
}

func (p *capturingProvider) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatResponse, error) {
	if p.onChat != nil {
		p.onChat(req)
	}
	return p.inner.Chat(ctx, req)
}

func (p *capturingProvider) Name() string       { return p.inner.Name() }
func (p *capturingProvider) SupportsTools() bool { return p.inner.SupportsTools() }

func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if len(s) > 0 && len(sub) > 0 {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
