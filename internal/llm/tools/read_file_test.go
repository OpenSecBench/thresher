package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadFile_BasicRead(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "hello.go"), []byte("package main\n"), 0644)

	tool := newReadFile(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "hello.go"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "package main\n" {
		t.Fatalf("got %q", out)
	}
}

func TestReadFile_NestedFile(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "internal", "core"), 0755)
	os.WriteFile(filepath.Join(dir, "internal", "core", "types.go"), []byte("package core\n"), 0644)

	tool := newReadFile(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "internal/core/types.go"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "package core\n" {
		t.Fatalf("got %q", out)
	}
}

func TestReadFile_Truncation(t *testing.T) {
	dir := t.TempDir()
	// Write a file larger than 8KB
	big := strings.Repeat("x", 10*1024)
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(big), 0644)

	tool := newReadFile(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "big.txt"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasSuffix(out, "\n... (truncated)") {
		t.Fatal("expected truncation marker")
	}
	// Content before marker should be exactly maxReadBytes
	content := strings.TrimSuffix(out, "\n... (truncated)")
	if len(content) != maxReadBytes {
		t.Fatalf("truncated content length: got %d, want %d", len(content), maxReadBytes)
	}
}

func TestReadFile_ExactlyMaxBytes(t *testing.T) {
	dir := t.TempDir()
	exact := strings.Repeat("a", maxReadBytes)
	os.WriteFile(filepath.Join(dir, "exact.txt"), []byte(exact), 0644)

	tool := newReadFile(ToolContext{TargetPath: dir})
	out, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "exact.txt"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Exactly maxReadBytes should NOT be truncated
	if strings.Contains(out, "truncated") {
		t.Fatal("file at exactly maxReadBytes should not be truncated")
	}
}

func TestReadFile_FileNotFound(t *testing.T) {
	dir := t.TempDir()
	tool := newReadFile(ToolContext{TargetPath: dir})

	// File not found returns a string message, not a Go error
	out, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "nope.txt"}))
	if err != nil {
		t.Fatalf("file not found should return string, not error: %v", err)
	}
	if !strings.HasPrefix(out, "Error:") {
		t.Fatalf("expected Error prefix, got %q", out)
	}
}

func TestReadFile_PathTraversalBlocked(t *testing.T) {
	dir := t.TempDir()
	tool := newReadFile(ToolContext{TargetPath: dir})

	_, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "../../../etc/passwd"}))
	if err == nil {
		t.Fatal("expected error for path traversal")
	}
}

func TestReadFile_AbsolutePathBlocked(t *testing.T) {
	dir := t.TempDir()
	tool := newReadFile(ToolContext{TargetPath: dir})

	_, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "/etc/passwd"}))
	if err == nil {
		t.Fatal("expected error for absolute path")
	}
}

func TestReadFile_SymlinkEscapeBlocked(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("secret data"), 0644)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "link"))

	tool := newReadFile(ToolContext{TargetPath: dir})
	_, err := tool.Execute(context.Background(), toJSON(t, readFileInput{Path: "link"}))
	if err == nil {
		t.Fatal("expected error for symlink escape")
	}
}

func TestReadFile_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	tool := newReadFile(ToolContext{TargetPath: dir})

	_, err := tool.Execute(context.Background(), json.RawMessage(`{bad json`))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func toJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}
