package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupSearchFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	os.MkdirAll(filepath.Join(dir, "handlers"), 0755)
	os.MkdirAll(filepath.Join(dir, "internal"), 0755)

	os.WriteFile(filepath.Join(dir, "handlers", "api.go"), []byte(
		"package handlers\n\nfunc HandleAPI() {\n\t// TODO: validate input\n}\n",
	), 0644)
	os.WriteFile(filepath.Join(dir, "handlers", "auth.go"), []byte(
		"package handlers\n\nfunc HandleAuth() {\n\t// TODO: check token\n}\n",
	), 0644)
	os.WriteFile(filepath.Join(dir, "internal", "db.go"), []byte(
		"package internal\n\nfunc Query(sql string) {\n\t// TODO: parameterize\n}\n",
	), 0644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(
		"package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"hello\")\n}\n",
	), 0644)

	return dir
}

func TestSearch_BasicPattern(t *testing.T) {
	dir := setupSearchFixture(t)
	tool := newSearch(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{Pattern: "TODO"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "TODO") {
		t.Fatalf("expected TODO matches, got %q", out)
	}
	// Should find 3 TODOs across 3 files
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 matches, got %d: %q", len(lines), out)
	}
}

func TestSearch_PathGlob(t *testing.T) {
	dir := setupSearchFixture(t)
	tool := newSearch(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{
		Pattern:  "TODO",
		PathGlob: "*.go",
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// *.go matches basename — should match all .go files
	if !strings.Contains(out, "TODO") {
		t.Fatalf("expected matches with *.go glob, got %q", out)
	}
}

func TestSearch_NoMatches(t *testing.T) {
	dir := setupSearchFixture(t)
	tool := newSearch(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{Pattern: "NONEXISTENT_STRING_xyz"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "No matches found." {
		t.Fatalf("expected no matches message, got %q", out)
	}
}

func TestSearch_MaxResults(t *testing.T) {
	dir := setupSearchFixture(t)
	tool := newSearch(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{
		Pattern:    "TODO",
		MaxResults: 1,
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "truncated at 1 results") {
		t.Fatalf("expected truncation message, got %q", out)
	}
}

func TestSearch_CaseSensitive(t *testing.T) {
	dir := setupSearchFixture(t)
	tool := newSearch(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{Pattern: "todo"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Search is case-sensitive, "todo" != "TODO"
	if out != "No matches found." {
		t.Fatalf("expected no matches for lowercase, got %q", out)
	}
}

func TestSearch_LargeFileSkipped(t *testing.T) {
	dir := t.TempDir()
	// File just over 1MB
	big := strings.Repeat("FINDME\n", 200000) // ~1.4MB
	os.WriteFile(filepath.Join(dir, "huge.txt"), []byte(big), 0644)
	os.WriteFile(filepath.Join(dir, "small.txt"), []byte("FINDME here\n"), 0644)

	tool := newSearch(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{Pattern: "FINDME"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Should find in small.txt but skip huge.txt
	if !strings.Contains(out, "small.txt") {
		t.Fatalf("expected match in small.txt, got %q", out)
	}
	if strings.Contains(out, "huge.txt") {
		t.Fatalf("huge.txt should be skipped (>1MB), got %q", out)
	}
}

func TestSearch_ResultFormat(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "test.go"), []byte("line one\nline two\nfind this\n"), 0644)

	tool := newSearch(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, searchInput{Pattern: "find this"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "test.go:3: find this") {
		t.Fatalf("expected 'test.go:3: find this', got %q", out)
	}
}
