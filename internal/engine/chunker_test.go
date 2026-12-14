package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestChunker_UnknownStrategy(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "nonexistent"})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("expected error for unknown strategy")
	}
}

func TestChunker_EmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "empty"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	if len(chunks[0].Files) != 0 {
		t.Errorf("expected 0 files in empty dir, got %d", len(chunks[0].Files))
	}
}

func TestChunker_NonexistentDirectory(t *testing.T) {
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: "/nonexistent/path", Name: "missing"})
	if err == nil {
		t.Fatal("expected error for nonexistent directory")
	}
}

func TestChunker_ByDirectory_EmptyDir(t *testing.T) {
	dir := t.TempDir()
	chunker := NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "empty"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 0 {
		t.Errorf("expected 0 chunks for empty dir, got %d", len(chunks))
	}
}

func TestChunker_ByDirectory_RootFilesOnly(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go": "package main",
		"go.mod":  "module test",
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk (root files), got %d", len(chunks))
	}
	if chunks[0].Name != "." {
		t.Errorf("expected root chunk name '.', got %q", chunks[0].Name)
	}
}

func TestChunker_ByDirectory_MixedRootAndSubdirs(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":          "package main",
		"api/handler.go":   "package api",
		"api/routes.go":    "package api",
		"store/store.go":   "package store",
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "by-directory"})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks (root + api + store), got %d", len(chunks))
	}
	if chunks[0].Name != "." {
		t.Errorf("first chunk should be root '.', got %q", chunks[0].Name)
	}
}

func TestChunker_IgnoresDefaultDirs(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":                  "package main",
		"vendor/dep/dep.go":        "package dep",
		"node_modules/pkg/index.js": "module.exports = {}",
		".git/config":              "[core]",
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, f := range chunks[0].Files {
		for _, ignored := range []string{"vendor", "node_modules", ".git"} {
			if filepath.HasPrefix(f, ignored) || f == ignored {
				t.Errorf("file %q should have been ignored", f)
			}
		}
	}
	if len(chunks[0].Files) != 1 {
		t.Errorf("expected 1 file (main.go only), got %d: %v", len(chunks[0].Files), chunks[0].Files)
	}
}

func TestChunker_ContentHash_Deterministic(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"a.go": "package a",
		"b.go": "package b",
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})

	chunks1, _ := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	chunks2, _ := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})

	if chunks1[0].Hash != chunks2[0].Hash {
		t.Error("same files should produce same hash")
	}
}

func TestChunker_ContentHash_Changes(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"a.go": "package a",
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})

	chunks1, _ := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})

	os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a // modified"), 0644)
	chunks2, _ := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})

	if chunks1[0].Hash == chunks2[0].Hash {
		t.Error("modified file should change the hash")
	}
}

func TestChunker_ByteSize(t *testing.T) {
	content := "package main\nfunc main() {}\n"
	dir := setupTarget(t, map[string]string{
		"main.go": content,
	})
	chunker := NewChunker(core.ChunkerSpec{Strategy: "whole"})
	chunks, _ := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if chunks[0].ByteSize != int64(len(content)) {
		t.Errorf("expected byte size %d, got %d", len(content), chunks[0].ByteSize)
	}
}

func TestChunkerExec_BinaryNotFound(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	chunker := NewChunker(core.ChunkerSpec{Command: "/nonexistent/chunker"})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("expected error for missing chunker binary")
	}
}

func TestChunkerExec_CrashingBinary(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	script := writeModule(t, "bad-chunker", `
cat > /dev/null
exit 1
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	_, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("expected error for crashing chunker")
	}
}

func TestChunkerExec_InvalidOutput(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	script := writeModule(t, "junk-chunker", `
cat > /dev/null
echo "not valid json"
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 0 {
		t.Errorf("expected 0 chunks for invalid output, got %d", len(chunks))
	}
}

func TestChunkerExec_ValidOutput(t *testing.T) {
	dir := setupTarget(t, map[string]string{
		"main.go":        "package main",
		"api/handler.go": "package api",
	})
	script := writeModule(t, "good-chunker", `
INPUT=$(cat)
TARGET=$(echo "$INPUT" | jq -r '.target.path')
echo '{"type":"chunk","chunk":{"name":"everything","files":["main.go","api/handler.go"]}}'
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	chunks, err := chunker.Chunk(context.Background(), core.Target{Path: dir, Name: "test"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(chunks) != 1 {
		t.Fatalf("expected 1 chunk, got %d", len(chunks))
	}
	if chunks[0].Name != "everything" {
		t.Errorf("expected chunk name 'everything', got %q", chunks[0].Name)
	}
	if chunks[0].Hash == "" {
		t.Error("expected auto-computed hash")
	}
}

func TestChunkerExec_Timeout(t *testing.T) {
	dir := setupTarget(t, map[string]string{"main.go": "package main"})
	script := writeModule(t, "slow-chunker", `
cat > /dev/null
exec sleep 30
`)
	chunker := NewChunker(core.ChunkerSpec{Command: script})
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, err := chunker.Chunk(ctx, core.Target{Path: dir, Name: "test"})
	if err == nil {
		t.Fatal("expected error for timed-out chunker")
	}
}
