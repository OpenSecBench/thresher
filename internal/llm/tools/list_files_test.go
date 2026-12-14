package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListFiles_RootDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "subdir"), 0755)
	os.WriteFile(filepath.Join(dir, "file.go"), []byte("package main"), 0644)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Hello"), 0644)

	tool := newListFiles(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "."}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "subdir/") {
		t.Fatalf("expected subdir/ in listing, got %q", out)
	}
	if !strings.Contains(out, "file.go") {
		t.Fatalf("expected file.go in listing, got %q", out)
	}
	if !strings.Contains(out, "README.md") {
		t.Fatalf("expected README.md in listing, got %q", out)
	}
}

func TestListFiles_EmptyPath(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hi"), 0644)

	tool := newListFiles(ToolContext{TargetPath: dir})
	// Empty path should default to root
	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: ""}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "a.txt") {
		t.Fatalf("expected a.txt, got %q", out)
	}
}

func TestListFiles_Subdirectory(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "internal", "core"), 0755)
	os.WriteFile(filepath.Join(dir, "internal", "core", "types.go"), []byte("package core"), 0644)
	os.WriteFile(filepath.Join(dir, "internal", "core", "store.go"), []byte("package core"), 0644)

	tool := newListFiles(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "internal/core"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "types.go") || !strings.Contains(out, "store.go") {
		t.Fatalf("expected both files, got %q", out)
	}
}

func TestListFiles_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "empty"), 0755)

	tool := newListFiles(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "empty"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "Empty directory." {
		t.Fatalf("expected 'Empty directory.', got %q", out)
	}
}

func TestListFiles_PathTraversalBlocked(t *testing.T) {
	dir := t.TempDir()
	tool := newListFiles(ToolContext{TargetPath: dir})

	_, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "../../etc"}))
	if err == nil {
		t.Fatal("expected error for path traversal")
	}
}

func TestListFiles_NonexistentDir(t *testing.T) {
	dir := t.TempDir()
	tool := newListFiles(ToolContext{TargetPath: dir})

	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "nope"}))
	if err != nil {
		t.Fatalf("nonexistent dir should return string, not error: %v", err)
	}
	if !strings.HasPrefix(out, "Error:") {
		t.Fatalf("expected Error prefix, got %q", out)
	}
}

func TestListFiles_ShowsFileSizes(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "small.txt"), []byte("hi"), 0644)
	os.WriteFile(filepath.Join(dir, "medium.txt"), make([]byte, 2048), 0644)

	tool := newListFiles(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, listFilesInput{Path: "."}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "2B") {
		t.Fatalf("expected '2B' for small file, got %q", out)
	}
	if !strings.Contains(out, "KB") {
		t.Fatalf("expected KB size for medium file, got %q", out)
	}
}

func TestFormatSize(t *testing.T) {
	cases := []struct {
		bytes int64
		want  string
	}{
		{0, "0B"},
		{100, "100B"},
		{1023, "1023B"},
		{1024, "1.0KB"},
		{2560, "2.5KB"},
		{1048576, "1.0MB"},
		{1572864, "1.5MB"},
	}
	for _, c := range cases {
		got := formatSize(c.bytes)
		if got != c.want {
			t.Errorf("formatSize(%d) = %q, want %q", c.bytes, got, c.want)
		}
	}
}
