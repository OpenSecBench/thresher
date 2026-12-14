package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/llm"
)

func TestExecTool_Construction(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:        "my_tool",
		Command:     "echo",
		Description: "echoes things",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	def := tool.Definition()
	if def.Name != "my_tool" {
		t.Fatalf("got name %q", def.Name)
	}
	if def.Description != "echoes things" {
		t.Fatalf("got description %q", def.Description)
	}
	// No parameters → default schema
	if !strings.Contains(string(def.InputSchema), `"type": "object"`) {
		t.Fatalf("expected default schema, got %s", def.InputSchema)
	}
}

func TestExecTool_ConstructionWithParameters(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "check_cve",
		Command: "scripts/check-cve.sh",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"cve_id": map[string]any{"type": "string"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	def := tool.Definition()
	if !strings.Contains(string(def.InputSchema), "cve_id") {
		t.Fatalf("expected custom schema, got %s", def.InputSchema)
	}
}

func TestExecTool_MissingName(t *testing.T) {
	_, err := NewExecTool(llm.CustomToolDef{Command: "echo"})
	if err == nil {
		t.Fatal("expected error for missing name")
	}
}

func TestExecTool_MissingCommand(t *testing.T) {
	_, err := NewExecTool(llm.CustomToolDef{Name: "my_tool"})
	if err == nil {
		t.Fatal("expected error for missing command")
	}
}

func TestExecTool_SuccessfulExecution(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "echo_test",
		Command: "echo",
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}

	// echo ignores stdin, prints newline
	out, err := tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.TrimSpace(out) != "" {
		t.Fatalf("expected empty echo output, got %q", out)
	}
}

func TestExecTool_NonZeroExit(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "fail",
		Command: "false",
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}

	out, err := tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("non-zero exit should return string, not error: %v", err)
	}
	if !strings.HasPrefix(out, "Error (exit") {
		t.Fatalf("expected exit error message, got %q", out)
	}
}

func TestExecTool_CommandNotFound(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "missing",
		Command: "/nonexistent/command/xyz",
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}

	_, err = tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("expected Go error for missing command")
	}
}

func TestExecTool_OutputTruncation(t *testing.T) {
	// Write a script that generates >8KB of output
	dir := t.TempDir()
	script := filepath.Join(dir, "big.sh")
	os.WriteFile(script, []byte("#!/bin/bash\nfor i in $(seq 1 10000); do echo \"line $i padding padding padding\"; done\n"), 0755)

	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "big_output",
		Command: script,
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}

	out, err := tool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "truncated") {
		t.Fatalf("expected truncation for large output, got len=%d", len(out))
	}
}

func TestExecTool_StdinPassthrough(t *testing.T) {
	tool, err := NewExecTool(llm.CustomToolDef{
		Name:    "cat_input",
		Command: "cat",
	})
	if err != nil {
		t.Fatalf("construct: %v", err)
	}

	input := json.RawMessage(`{"key":"value","nested":{"a":1}}`)
	out, err := tool.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, `"key"`) || !strings.Contains(out, `"value"`) {
		t.Fatalf("expected JSON passthrough, got %q", out)
	}
}
