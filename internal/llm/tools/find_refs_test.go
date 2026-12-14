package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindReferences_BasicSearch(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nimport \"fmt\"\nfunc A() { fmt.Println() }\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.go"), []byte("package b\nimport \"fmt\"\nfunc B() { fmt.Println() }\n"), 0644)
	os.WriteFile(filepath.Join(dir, "c.txt"), []byte("no fmt here\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{Symbol: "fmt.Println"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "a.go") || !strings.Contains(out, "b.go") {
		t.Fatalf("expected both .go files, got %q", out)
	}
	if !strings.Contains(out, "1 references") {
		t.Fatalf("expected reference counts, got %q", out)
	}
}

func TestFindReferences_ExtensionFilter(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "code.go"), []byte("FINDME\n"), 0644)
	os.WriteFile(filepath.Join(dir, "code.py"), []byte("FINDME\n"), 0644)
	os.WriteFile(filepath.Join(dir, "code.js"), []byte("FINDME\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{
		Symbol:         "FINDME",
		FileExtensions: []string{".go", ".py"},
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "code.go") || !strings.Contains(out, "code.py") {
		t.Fatalf("expected .go and .py, got %q", out)
	}
	if strings.Contains(out, "code.js") {
		t.Fatalf(".js should be filtered out, got %q", out)
	}
}

func TestFindReferences_ExtensionNormalization(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "code.go"), []byte("TARGET\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	// Pass "go" without dot — should be normalized to ".go"
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{
		Symbol:         "TARGET",
		FileExtensions: []string{"go"},
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "code.go") {
		t.Fatalf("extension without dot should still match, got %q", out)
	}
}

func TestFindReferences_NoMatches(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "code.go"), []byte("package main\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{Symbol: "NONEXISTENT"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "No references") {
		t.Fatalf("expected no references message, got %q", out)
	}
}

func TestFindReferences_MultipleOccurrencesInFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "multi.go"), []byte("err\nerr\nerr\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{Symbol: "err"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "3 references") {
		t.Fatalf("expected 3 references, got %q", out)
	}
}

func TestFindReferences_LargeFileSkipped(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("FINDME\n", 200000) // >1MB
	os.WriteFile(filepath.Join(dir, "huge.go"), []byte(big), 0644)
	os.WriteFile(filepath.Join(dir, "small.go"), []byte("FINDME\n"), 0644)

	tool := newFindReferences(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, findRefsInput{Symbol: "FINDME"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "huge.go") {
		t.Fatalf("huge.go should be skipped, got %q", out)
	}
	if !strings.Contains(out, "small.go") {
		t.Fatalf("expected small.go, got %q", out)
	}
}
