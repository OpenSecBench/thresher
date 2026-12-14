package anthropic

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opensecbench/thresher/internal/llm"
)

func TestSimpleChat(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "test-key" {
			t.Errorf("expected api key header, got %q", r.Header.Get("x-api-key"))
		}
		if r.Header.Get("anthropic-version") != apiVersion {
			t.Errorf("expected version header %q", apiVersion)
		}

		body, _ := io.ReadAll(r.Body)
		var req apiRequest
		json.Unmarshal(body, &req)

		if req.Model != "claude-sonnet-4-20250514" {
			t.Errorf("expected model claude-sonnet-4-20250514, got %q", req.Model)
		}
		if len(req.System) == 0 || req.System[0].Text != "You are a security reviewer." {
			t.Errorf("unexpected system prompt")
		}
		if req.System[0].CacheControl == nil || req.System[0].CacheControl.Type != "ephemeral" {
			t.Error("expected cache_control on system message")
		}

		json.NewEncoder(w).Encode(apiResponse{
			Content: []apiResponseBlock{
				{Type: "text", Text: "No vulnerabilities found."},
			},
			StopReason: "end_turn",
			Usage: apiUsage{
				InputTokens:  100,
				OutputTokens: 20,
			},
		})
	}))
	defer server.Close()

	client, _ := New(llm.ProviderConfig{
		Type:     "anthropic",
		Model:    "claude-sonnet-4-20250514",
		Endpoint: server.URL,
	}, "test-key")

	resp, err := client.Chat(context.Background(), &llm.ChatRequest{
		System: "You are a security reviewer.",
		Messages: []llm.Message{
			llm.NewTextMessage(llm.RoleUser, "Review this code."),
		},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StopReason != llm.StopEndTurn {
		t.Errorf("expected end_turn, got %v", resp.StopReason)
	}
	if resp.Text() != "No vulnerabilities found." {
		t.Errorf("unexpected text: %q", resp.Text())
	}
	if resp.Usage.InputTokens != 100 {
		t.Errorf("expected 100 input tokens, got %d", resp.Usage.InputTokens)
	}
}

func TestToolUse(t *testing.T) {
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount == 1 {
			json.NewEncoder(w).Encode(apiResponse{
				Content: []apiResponseBlock{
					{
						Type:  "tool_use",
						ID:    "call_1",
						Name:  "report_findings",
						Input: json.RawMessage(`{"findings":[{"rule_id":"sql-injection","severity":"high","title":"SQL Injection","file":"db.go","start_line":42,"description":"Unsanitized input","confidence":"high"}]}`),
					},
				},
				StopReason: "tool_use",
				Usage:      apiUsage{InputTokens: 200, OutputTokens: 50},
			})
		} else {
			json.NewEncoder(w).Encode(apiResponse{
				Content: []apiResponseBlock{
					{Type: "text", Text: "Analysis complete."},
				},
				StopReason: "end_turn",
				Usage:      apiUsage{InputTokens: 250, OutputTokens: 10},
			})
		}
	}))
	defer server.Close()

	client, _ := New(llm.ProviderConfig{
		Type:     "anthropic",
		Model:    "claude-sonnet-4-20250514",
		Endpoint: server.URL,
	}, "test-key")

	resp, err := client.Chat(context.Background(), &llm.ChatRequest{
		System: "Review code.",
		Messages: []llm.Message{
			llm.NewTextMessage(llm.RoleUser, "Check for bugs."),
		},
		Tools: []llm.ToolDef{llm.ReportFindingsTool()},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StopReason != llm.StopToolUse {
		t.Errorf("expected tool_use stop, got %v", resp.StopReason)
	}

	calls := resp.ToolCalls()
	if len(calls) != 1 {
		t.Fatalf("expected 1 tool call, got %d", len(calls))
	}
	if calls[0].Name != "report_findings" {
		t.Errorf("expected report_findings, got %q", calls[0].Name)
	}

	findings, err := llm.ExtractFindings(calls[0].Input)
	if err != nil {
		t.Fatalf("extract findings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].RuleID != "sql-injection" {
		t.Errorf("expected sql-injection, got %q", findings[0].RuleID)
	}
}

func TestRetryOn429(t *testing.T) {
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if callCount <= 2 {
			w.WriteHeader(429)
			json.NewEncoder(w).Encode(map[string]any{
				"type": "error",
				"error": map[string]string{
					"type":    "rate_limit_error",
					"message": "rate limited",
				},
			})
			return
		}
		json.NewEncoder(w).Encode(apiResponse{
			Content:    []apiResponseBlock{{Type: "text", Text: "ok"}},
			StopReason: "end_turn",
			Usage:      apiUsage{InputTokens: 10, OutputTokens: 5},
		})
	}))
	defer server.Close()

	client, _ := New(llm.ProviderConfig{
		Type:     "anthropic",
		Model:    "claude-sonnet-4-20250514",
		Endpoint: server.URL,
	}, "test-key")

	resp, err := client.Chat(context.Background(), &llm.ChatRequest{
		Messages: []llm.Message{llm.NewTextMessage(llm.RoleUser, "hi")},
	})

	if err != nil {
		t.Fatalf("expected retry to succeed, got: %v", err)
	}
	if resp.Text() != "ok" {
		t.Errorf("unexpected response: %q", resp.Text())
	}
	if callCount != 3 {
		t.Errorf("expected 3 calls (2 retries + 1 success), got %d", callCount)
	}
}

func TestNonRetryableError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]any{
			"type": "error",
			"error": map[string]string{
				"type":    "invalid_request_error",
				"message": "bad request",
			},
		})
	}))
	defer server.Close()

	client, _ := New(llm.ProviderConfig{
		Type:     "anthropic",
		Model:    "claude-sonnet-4-20250514",
		Endpoint: server.URL,
	}, "test-key")

	_, err := client.Chat(context.Background(), &llm.ChatRequest{
		Messages: []llm.Message{llm.NewTextMessage(llm.RoleUser, "hi")},
	})

	if err == nil {
		t.Fatal("expected error for 400 response")
	}
	apiErr, ok := err.(*apiError)
	if !ok {
		t.Fatalf("expected *apiError, got %T", err)
	}
	if apiErr.StatusCode != 400 {
		t.Errorf("expected status 400, got %d", apiErr.StatusCode)
	}
}

func TestCacheUsage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(apiResponse{
			Content:    []apiResponseBlock{{Type: "text", Text: "cached"}},
			StopReason: "end_turn",
			Usage: apiUsage{
				InputTokens:              50,
				OutputTokens:             10,
				CacheCreationInputTokens: 200,
				CacheReadInputTokens:     150,
			},
		})
	}))
	defer server.Close()

	client, _ := New(llm.ProviderConfig{
		Type:     "anthropic",
		Model:    "claude-sonnet-4-20250514",
		Endpoint: server.URL,
	}, "test-key")

	resp, err := client.Chat(context.Background(), &llm.ChatRequest{
		System:   "Long system prompt...",
		Messages: []llm.Message{llm.NewTextMessage(llm.RoleUser, "analyze")},
	})

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Usage.CacheCreateTokens != 200 {
		t.Errorf("expected 200 cache create tokens, got %d", resp.Usage.CacheCreateTokens)
	}
	if resp.Usage.CacheReadTokens != 150 {
		t.Errorf("expected 150 cache read tokens, got %d", resp.Usage.CacheReadTokens)
	}
}
