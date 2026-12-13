package fs

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/opensecbench/thresher/internal/core"
)

func TestFileHashRoundTrip(t *testing.T) {
	dir := t.TempDir()
	reg := NewFileRegistry(dir)
	ctx := context.Background()

	got := reg.GetFileHash(ctx, "myrepo", "src/main.go")
	if got != "" {
		t.Fatalf("expected empty, got %q", got)
	}

	if err := reg.SetFileHash(ctx, "myrepo", "src/main.go", "abc123"); err != nil {
		t.Fatal(err)
	}

	got = reg.GetFileHash(ctx, "myrepo", "src/main.go")
	if got != "abc123" {
		t.Fatalf("expected abc123, got %q", got)
	}

	got = reg.GetFileHash(ctx, "myrepo", "src/other.go")
	if got != "" {
		t.Fatalf("expected empty for different path, got %q", got)
	}
}

func TestLastRunRoundTrip(t *testing.T) {
	dir := t.TempDir()
	reg := NewFileRegistry(dir)
	ctx := context.Background()

	ts, err := reg.GetLastRun(ctx, "myrepo", "semgrep", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.IsZero() {
		t.Fatalf("expected zero time, got %v", ts)
	}

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := reg.SetLastRun(ctx, "myrepo", "semgrep", "main", now); err != nil {
		t.Fatal(err)
	}

	ts, err = reg.GetLastRun(ctx, "myrepo", "semgrep", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Equal(now) {
		t.Fatalf("expected %v, got %v", now, ts)
	}

	ts2, err := reg.GetLastRun(ctx, "myrepo", "other-module", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !ts2.IsZero() {
		t.Fatalf("expected zero for different module, got %v", ts2)
	}
}

func TestHasChangedDetectsNewFiles(t *testing.T) {
	dir := t.TempDir()
	regDir := filepath.Join(dir, "store")
	os.MkdirAll(regDir, 0755)
	reg := NewFileRegistry(regDir)
	ctx := context.Background()

	srcDir := filepath.Join(dir, "src")
	os.MkdirAll(srcDir, 0755)
	os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main"), 0644)

	target := core.Target{Name: "test", Path: dir}
	changed, files, err := reg.HasChanged(ctx, target, []string{"**/*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected changed on first run")
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 changed file, got %d: %v", len(files), files)
	}
}

func TestHasChangedDetectsModifiedFiles(t *testing.T) {
	dir := t.TempDir()
	regDir := filepath.Join(dir, "store")
	os.MkdirAll(regDir, 0755)
	reg := NewFileRegistry(regDir)
	ctx := context.Background()

	goFile := filepath.Join(dir, "main.go")
	os.WriteFile(goFile, []byte("package main\nv1"), 0644)

	target := core.Target{Name: "test", Path: dir}

	// First call: everything is new
	_, _, err := reg.HasChanged(ctx, target, []string{"*.go"})
	if err != nil {
		t.Fatal(err)
	}

	// Second call: nothing changed
	changed, files, err := reg.HasChanged(ctx, target, []string{"*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatalf("expected no change, got changed files: %v", files)
	}

	// Modify the file
	os.WriteFile(goFile, []byte("package main\nv2"), 0644)

	changed, files, err = reg.HasChanged(ctx, target, []string{"*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected changed after modification")
	}
	if len(files) != 1 || files[0] != "main.go" {
		t.Fatalf("expected [main.go], got %v", files)
	}
}

func TestHasChangedNoChangeWhenStable(t *testing.T) {
	dir := t.TempDir()
	regDir := filepath.Join(dir, "store")
	os.MkdirAll(regDir, 0755)
	reg := NewFileRegistry(regDir)
	ctx := context.Background()

	os.WriteFile(filepath.Join(dir, "main.go"), []byte("stable"), 0644)
	target := core.Target{Name: "test", Path: dir}

	// Seed the registry
	reg.HasChanged(ctx, target, []string{"*.go"})

	// Check again: no change
	changed, _, err := reg.HasChanged(ctx, target, []string{"*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("expected no change")
	}
}

func TestRegistryPersistsToDisk(t *testing.T) {
	dir := t.TempDir()
	reg1 := NewFileRegistry(dir)
	ctx := context.Background()

	if err := reg1.SetFileHash(ctx, "repo", "a.go", "hash1"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if err := reg1.SetLastRun(ctx, "repo", "mod", "main", now); err != nil {
		t.Fatal(err)
	}

	// New instance reads from disk
	reg2 := NewFileRegistry(dir)

	got := reg2.GetFileHash(ctx, "repo", "a.go")
	if got != "hash1" {
		t.Fatalf("expected hash1 from new instance, got %q", got)
	}

	ts, err := reg2.GetLastRun(ctx, "repo", "mod", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Equal(now) {
		t.Fatalf("expected %v from new instance, got %v", now, ts)
	}
}

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.go", "main.go", true},
		{"*.go", "main.py", false},
		{"src/*.go", "src/main.go", true},
		{"src/*.go", "main.go", false},
		{"**/*.go", "main.go", true},
		{"**/*.go", "src/main.go", true},
		{"**/*.go", "src/pkg/main.go", true},
		{"**/*.go", "src/main.py", false},
		{"src/**/*.go", "src/main.go", true},
		{"src/**/*.go", "src/pkg/deep/main.go", true},
		{"src/**/*.go", "other/main.go", false},
		{"**", "anything", true},
		{"**", "a/b/c", true},
	}
	for _, tt := range tests {
		got := matchGlob(tt.pattern, tt.path)
		if got != tt.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}
