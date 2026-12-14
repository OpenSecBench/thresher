package tools

import (
	"context"
	"strings"
	"testing"
)

func TestReadFinding_Found(t *testing.T) {
	tool := newReadFinding(ToolContext{
		Findings: []FindingRef{
			{ID: "f-001", Title: "SQL Injection", Severity: "critical", Source: "gosec", File: "db.go", Line: 42},
			{ID: "f-002", Title: "XSS", Severity: "high", Source: "review", File: "handler.go", Line: 10},
		},
	})

	out, err := tool.Execute(context.Background(), toJSON(t, readFindingInput{FindingID: "f-001"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "SQL Injection") {
		t.Fatalf("expected title, got %q", out)
	}
	if !strings.Contains(out, "critical") {
		t.Fatalf("expected severity, got %q", out)
	}
	if !strings.Contains(out, "db.go:42") {
		t.Fatalf("expected location with line, got %q", out)
	}
	if !strings.Contains(out, "gosec") {
		t.Fatalf("expected source, got %q", out)
	}
}

func TestReadFinding_NotFound(t *testing.T) {
	tool := newReadFinding(ToolContext{
		Findings: []FindingRef{
			{ID: "f-001", Title: "SQL Injection"},
		},
	})

	out, err := tool.Execute(context.Background(), toJSON(t, readFindingInput{FindingID: "f-999"}))
	if err != nil {
		t.Fatalf("not found should return string, not error: %v", err)
	}
	if !strings.Contains(out, "not found") {
		t.Fatalf("expected not found message, got %q", out)
	}
}

func TestReadFinding_EmptyFindings(t *testing.T) {
	tool := newReadFinding(ToolContext{Findings: nil})

	out, err := tool.Execute(context.Background(), toJSON(t, readFindingInput{FindingID: "any"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "not found") {
		t.Fatalf("expected not found, got %q", out)
	}
}

func TestReadFinding_FileWithoutLine(t *testing.T) {
	tool := newReadFinding(ToolContext{
		Findings: []FindingRef{
			{ID: "f-001", Title: "Config issue", File: "config.yaml"},
		},
	})

	out, err := tool.Execute(context.Background(), toJSON(t, readFindingInput{FindingID: "f-001"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Line is 0, so just file without colon
	if !strings.Contains(out, "Location: config.yaml") {
		t.Fatalf("expected location without line, got %q", out)
	}
	if strings.Contains(out, "config.yaml:0") {
		t.Fatalf("line 0 should not appear, got %q", out)
	}
}
