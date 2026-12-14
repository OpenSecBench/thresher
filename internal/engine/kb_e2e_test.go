package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/config"
	"github.com/opensecbench/thresher/internal/core"
	kbfs "github.com/opensecbench/thresher/internal/kb/fs"
	"github.com/opensecbench/thresher/internal/llm"
	"github.com/opensecbench/thresher/internal/store/fs"
)

func TestE2E_KB_InlineInPrompt(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "app.go"), []byte("package main"), 0o644)

	kbDir := filepath.Join(dir, "kb")
	os.MkdirAll(kbDir, 0o755)
	os.WriteFile(filepath.Join(kbDir, "org-policy.md"), []byte("All SQL queries must use parameterized statements. Never use string interpolation for SQL."), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	var capturedRequest *llm.ChatRequest
	provider := &capturingProvider{
		inner: &mockProvider{
			responses: []*llm.ChatResponse{{
				Content: []llm.ContentBlock{{
					Type: llm.ContentToolUse, ToolCallID: "c1",
					ToolName: "report_findings",
					Input:    json.RawMessage(`{"findings":[]}`),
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
		Modules: []core.ModuleSpec{{
			Name: "review", Type: "llm", Provider: "test-llm",
			Prompt: &core.ModulePrompt{
				System: `Review code.
{{if index .KB "org-policy"}}
## Org Policy
{{index .KB "org-policy"}}
{{end}}`,
			},
			Timeout: 30 * time.Second,
		}},
		Knowledge: []config.KBConfig{{
			Name:        "org-policy",
			Path:        filepath.Join(kbDir, "org-policy.md"),
			Mode:        "inline",
			Description: "Org security policy",
		}},
		Store: config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)
	eng.LLMRunner.KBStores = map[string]core.KBStore{
		"org-policy": kbfs.New("org-policy", kbDir, "Org security policy"),
	}
	eng.LLMRunner.KBConfigs = cfg.Knowledge

	_, err := eng.RunModule(context.Background(), "review")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedRequest == nil {
		t.Fatal("LLM provider was not called")
	}
	if !strings.Contains(capturedRequest.System, "parameterized statements") {
		t.Errorf("expected inline KB content in system prompt, got: %s", capturedRequest.System)
	}
	if !strings.Contains(capturedRequest.System, "Org Policy") {
		t.Errorf("expected Org Policy header in system prompt, got: %s", capturedRequest.System)
	}
}

func TestE2E_KB_ReferenceManifest(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "app.go"), []byte("package main"), 0o644)

	kbDir := filepath.Join(dir, "vuln-db")
	os.MkdirAll(kbDir, 0o755)
	os.WriteFile(filepath.Join(kbDir, "cve-2024-1234.md"), []byte("SQL injection"), 0o644)
	os.WriteFile(filepath.Join(kbDir, "cve-2024-5678.md"), []byte("XSS"), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	var capturedRequest *llm.ChatRequest
	provider := &capturingProvider{
		inner: &mockProvider{
			responses: []*llm.ChatResponse{{
				Content: []llm.ContentBlock{{
					Type: llm.ContentToolUse, ToolCallID: "c1",
					ToolName: "report_findings",
					Input:    json.RawMessage(`{"findings":[]}`),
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
		Modules: []core.ModuleSpec{{
			Name: "review", Type: "llm", Provider: "test-llm",
			Prompt:  &core.ModulePrompt{System: "Review code."},
			Timeout: 30 * time.Second,
		}},
		Knowledge: []config.KBConfig{{
			Name:        "vuln-db",
			Path:        kbDir,
			Mode:        "reference",
			Description: "CVE reference data",
		}},
		Store: config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)
	eng.LLMRunner.KBStores = map[string]core.KBStore{
		"vuln-db": kbfs.New("vuln-db", kbDir, "CVE reference data"),
	}
	eng.LLMRunner.KBConfigs = cfg.Knowledge

	_, err := eng.RunModule(context.Background(), "review")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if capturedRequest == nil {
		t.Fatal("LLM provider was not called")
	}

	// Reference KBs should NOT be in the system prompt content
	if strings.Contains(capturedRequest.System, "SQL injection") {
		t.Error("reference KB content should NOT be inlined in system prompt")
	}
}

func TestE2E_KB_AgentToolAccess(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "target")
	os.MkdirAll(targetDir, 0o755)
	os.WriteFile(filepath.Join(targetDir, "app.go"), []byte("package main"), 0o644)

	kbDir := filepath.Join(dir, "vuln-db")
	os.MkdirAll(kbDir, 0o755)
	os.WriteFile(filepath.Join(kbDir, "cve-2024-1234.md"), []byte("# CVE-2024-1234\nSQL injection in query builder. CVSS 9.8. KEV listed."), 0o644)

	store := fs.New(filepath.Join(dir, "store"))

	kbStores := map[string]core.KBStore{
		"vuln-db": kbfs.New("vuln-db", kbDir, "CVE reference data"),
	}

	// Agent calls search_kb, then read_kb, then reports findings
	provider := &mockProvider{
		responses: []*llm.ChatResponse{
			// Turn 1: agent calls search_kb
			{
				Content: []llm.ContentBlock{{
					Type: llm.ContentToolUse, ToolCallID: "c1",
					ToolName: "search_kb",
					Input:    json.RawMessage(`{"name":"vuln-db","query":"SQL injection"}`),
				}},
				StopReason: llm.StopToolUse,
				Usage:      llm.TokenUsage{InputTokens: 200, OutputTokens: 50},
			},
			// Turn 2: agent calls read_kb for the found entry
			{
				Content: []llm.ContentBlock{{
					Type: llm.ContentToolUse, ToolCallID: "c2",
					ToolName: "read_kb",
					Input:    json.RawMessage(`{"name":"vuln-db","id":"cve-2024-1234.md"}`),
				}},
				StopReason: llm.StopToolUse,
				Usage:      llm.TokenUsage{InputTokens: 300, OutputTokens: 50},
			},
			// Turn 3: agent reports findings
			{
				Content: []llm.ContentBlock{{
					Type: llm.ContentToolUse, ToolCallID: "c3",
					ToolName: "report_findings",
					Input: json.RawMessage(`{"findings":[{
						"rule_id":"sql-injection","severity":"critical",
						"title":"SQL injection (KEV-listed CVE-2024-1234)",
						"file":"app.go","start_line":1,
						"description":"Matches KEV-listed CVE-2024-1234",
						"confidence":"high",
						"tags":["kev-listed","reachable"]
					}]}`),
				}},
				StopReason: llm.StopEndTurn,
				Usage:      llm.TokenUsage{InputTokens: 400, OutputTokens: 100},
			},
		},
	}

	registry := llm.NewRegistry()
	registry.Register("test-llm", provider)

	cfg := &config.Config{
		Target: config.TargetConfig{Path: targetDir, Name: "test"},
		Modules: []core.ModuleSpec{{
			Name: "review", Type: "llm", Provider: "test-llm",
			Prompt:  &core.ModulePrompt{System: "Review code. Use search_kb to check vulnerability databases."},
			Timeout: 30 * time.Second,
			Tools: &core.ModuleTools{
				Builtins: []string{"read_file", "search_kb", "read_kb", "list_kb"},
			},
			Agent: &core.ModuleAgent{MaxTurns: 10},
		}},
		Knowledge: []config.KBConfig{{
			Name:        "vuln-db",
			Path:        kbDir,
			Mode:        "reference",
			Description: "CVE reference data",
		}},
		Store: config.StoreConfig{Path: filepath.Join(dir, "store")},
	}

	eng := New(cfg, store)
	eng.LLMRunner = NewLLMRunner(store, registry, cfg.Store.Path)
	eng.LLMRunner.KBStores = kbStores
	eng.LLMRunner.KBConfigs = cfg.Knowledge

	result, err := eng.RunModule(context.Background(), "review")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}

	f := result.Findings[0]
	if f.RuleID != "sql-injection" {
		t.Errorf("expected sql-injection, got %s", f.RuleID)
	}
	if !strings.Contains(f.Title, "KEV") {
		t.Errorf("expected KEV in title, got %s", f.Title)
	}

	hasKEV := false
	for _, tag := range f.Tags {
		if tag == "kev-listed" {
			hasKEV = true
		}
	}
	if !hasKEV {
		t.Errorf("expected kev-listed tag, got %v", f.Tags)
	}
}
