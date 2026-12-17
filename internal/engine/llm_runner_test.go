package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
)

type mockProvider struct {
	responses []*llm.ChatResponse
	calls     int
}

func (m *mockProvider) Chat(_ context.Context, req *llm.ChatRequest) (*llm.ChatResponse, error) {
	idx := m.calls
	if idx >= len(m.responses) {
		idx = len(m.responses) - 1
	}
	m.calls++
	return m.responses[idx], nil
}

func (m *mockProvider) Name() string        { return "mock" }
func (m *mockProvider) SupportsTools() bool  { return true }

type mockRegistry struct {
	provider llm.Provider
}

func (r *mockRegistry) Get(name string) (llm.Provider, error) {
	return r.provider, nil
}

func TestLLMRunnerSimpleMode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}"), 0644)

	findingsJSON := json.RawMessage(`{"findings":[{"rule_id":"test-vuln","severity":"high","title":"Test Vulnerability","file":"main.go","start_line":1,"description":"Test finding","confidence":"high"}]}`)

	provider := &mockProvider{
		responses: []*llm.ChatResponse{
			{
				Content: []llm.ContentBlock{
					{
						Type:       llm.ContentToolUse,
						ToolCallID: "call_1",
						ToolName:   "report_findings",
						Input:      findingsJSON,
					},
				},
				StopReason: llm.StopEndTurn,
				Usage:      llm.TokenUsage{InputTokens: 100, OutputTokens: 50},
			},
		},
	}

	registry := llm.NewRegistry()
	registry.Register("test-provider", provider)

	runner := NewLLMRunner(nil, registry, dir)

	spec := core.ModuleSpec{
		Name:     "test-module",
		Type:     "llm",
		Provider: "test-provider",
		Prompt: &core.ModulePrompt{
			System: "You are a security reviewer.",
		},
		Timeout: 30 * time.Second,
	}

	target := core.Target{
		Name: "test-target",
		Path: dir,
	}

	chunk := &core.Chunk{
		Name:  "chunk-1",
		Files: []string{"main.go"},
	}

	result, err := runner.Run(context.Background(), spec, target, chunk, &RunOpts{
		EffectiveLabels: map[string]string{"env": "test"},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected success, got %v", result.Status)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "test-vuln" {
		t.Errorf("expected test-vuln, got %q", result.Findings[0].RuleID)
	}
	if result.Findings[0].Source != "module:test-module" {
		t.Errorf("expected module:test-module source, got %q", result.Findings[0].Source)
	}
	if result.Usage.InputTokens != 100 {
		t.Errorf("expected 100 input tokens, got %d", result.Usage.InputTokens)
	}
}

func TestLLMRunnerAgentMode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.py"), []byte("import os\nos.system(input())"), 0644)

	readFileInput := json.RawMessage(`{"path":"app.py"}`)
	findingsJSON := json.RawMessage(`{"findings":[{"rule_id":"cmd-injection","severity":"critical","title":"Command Injection","file":"app.py","start_line":2,"description":"os.system with user input","confidence":"high"}]}`)

	provider := &mockProvider{
		responses: []*llm.ChatResponse{
			{
				Content: []llm.ContentBlock{
					{
						Type:       llm.ContentToolUse,
						ToolCallID: "call_1",
						ToolName:   "read_file",
						Input:      readFileInput,
					},
				},
				StopReason: llm.StopToolUse,
				Usage:      llm.TokenUsage{InputTokens: 150, OutputTokens: 30},
			},
			{
				Content: []llm.ContentBlock{
					{
						Type:       llm.ContentToolUse,
						ToolCallID: "call_2",
						ToolName:   "report_findings",
						Input:      findingsJSON,
					},
				},
				StopReason: llm.StopToolUse,
				Usage:      llm.TokenUsage{InputTokens: 200, OutputTokens: 60},
			},
			{
				Content: []llm.ContentBlock{
					{Type: llm.ContentText, Text: "Analysis complete."},
				},
				StopReason: llm.StopEndTurn,
				Usage:      llm.TokenUsage{InputTokens: 220, OutputTokens: 10},
			},
		},
	}

	registry := llm.NewRegistry()
	registry.Register("agent-provider", provider)

	runner := NewLLMRunner(nil, registry, dir)

	spec := core.ModuleSpec{
		Name:     "deep-review",
		Type:     "llm",
		Provider: "agent-provider",
		Prompt: &core.ModulePrompt{
			System: "Security code reviewer.",
		},
		Tools: &core.ModuleTools{
			Builtins: []string{"read_file"},
		},
		Agent: &core.ModuleAgent{
			MaxTurns: 5,
		},
		Timeout: 30 * time.Second,
	}

	target := core.Target{
		Name: "test-target",
		Path: dir,
	}

	chunk := &core.Chunk{
		Name:  "chunk-1",
		Files: []string{"app.py"},
	}

	result, err := runner.Run(context.Background(), spec, target, chunk, &RunOpts{
		EffectiveLabels: map[string]string{},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusSuccess {
		t.Errorf("expected success, got %v", result.Status)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].RuleID != "cmd-injection" {
		t.Errorf("expected cmd-injection, got %q", result.Findings[0].RuleID)
	}
	if provider.calls != 3 {
		t.Errorf("expected 3 provider calls (read_file + report_findings + end), got %d", provider.calls)
	}
	if result.Usage.InputTokens != 570 {
		t.Errorf("expected 570 total input tokens, got %d", result.Usage.InputTokens)
	}
}

func TestLLMRunnerBudgetEnforcement(t *testing.T) {
	provider := &mockProvider{
		responses: []*llm.ChatResponse{
			{
				Content: []llm.ContentBlock{
					{
						Type:       llm.ContentToolUse,
						ToolCallID: "call_1",
						ToolName:   "search",
						Input:      json.RawMessage(`{"pattern":"password"}`),
					},
				},
				StopReason: llm.StopToolUse,
				Usage:      llm.TokenUsage{InputTokens: 500, OutputTokens: 500},
			},
		},
	}

	registry := llm.NewRegistry()
	registry.Register("budget-provider", provider)

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "test.go"), []byte("package test"), 0644)

	runner := NewLLMRunner(nil, registry, dir)

	spec := core.ModuleSpec{
		Name:     "budget-test",
		Type:     "llm",
		Provider: "budget-provider",
		Prompt: &core.ModulePrompt{
			System: "Review code.",
		},
		Tools: &core.ModuleTools{
			Builtins: []string{"search"},
		},
		Agent: &core.ModuleAgent{MaxTurns: 10},
		Budget: &core.ModuleBudget{
			MaxTokens: 800,
		},
		Timeout: 30 * time.Second,
	}

	target := core.Target{Name: "test", Path: dir}
	chunk := &core.Chunk{Name: "c1", Files: []string{"test.go"}}

	result, err := runner.Run(context.Background(), spec, target, chunk, &RunOpts{
		EffectiveLabels: map[string]string{},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != core.StatusFailure {
		t.Errorf("expected failure (budget exceeded, no report_findings call), got %v", result.Status)
	}
	if provider.calls > 2 {
		t.Errorf("expected budget to stop agent after 1-2 calls, got %d", provider.calls)
	}
}
