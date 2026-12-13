package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run(t, dir, "git", "init")
	run(t, dir, "git", "config", "user.email", "test@test.com")
	run(t, dir, "git", "config", "user.name", "Test")
	return dir
}

func run(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
}

func TestIsRepo(t *testing.T) {
	plain := t.TempDir()
	if IsRepo(plain) {
		t.Fatal("expected plain dir to not be a repo")
	}

	repo := initTestRepo(t)
	if !IsRepo(repo) {
		t.Fatal("expected git dir to be a repo")
	}
}

func TestResolveRefAndBranch(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "file.txt"), []byte("hello"), 0644)
	run(t, repo, "git", "add", "file.txt")
	run(t, repo, "git", "commit", "-m", "init")

	ref, err := ResolveRef(repo)
	if err != nil {
		t.Fatalf("ResolveRef: %v", err)
	}
	if len(ref) != 40 {
		t.Fatalf("expected 40-char SHA, got %q", ref)
	}

	branch, err := CurrentBranch(repo)
	if err != nil {
		t.Fatalf("CurrentBranch: %v", err)
	}
	if branch == "" {
		t.Fatal("expected non-empty branch name")
	}
}

func TestTrackedFiles(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "a.go"), []byte("package a"), 0644)
	os.MkdirAll(filepath.Join(repo, "sub"), 0755)
	os.WriteFile(filepath.Join(repo, "sub", "b.go"), []byte("package b"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "files")

	files, err := TrackedFiles(repo)
	if err != nil {
		t.Fatalf("TrackedFiles: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 files, got %d: %v", len(files), files)
	}

	found := map[string]bool{}
	for _, f := range files {
		found[f] = true
	}
	if !found["a.go"] || !found["sub/b.go"] {
		t.Fatalf("unexpected files: %v", files)
	}
}

func TestChangedFilesSince(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "a.go"), []byte("v1"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "v1")

	ref, _ := ResolveRef(repo)

	os.WriteFile(filepath.Join(repo, "a.go"), []byte("v2"), 0644)
	os.WriteFile(filepath.Join(repo, "b.go"), []byte("new"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "v2")

	changed, err := ChangedFilesSince(repo, ref)
	if err != nil {
		t.Fatalf("ChangedFilesSince: %v", err)
	}
	if len(changed) != 2 {
		t.Fatalf("expected 2 changed files, got %d: %v", len(changed), changed)
	}
}

func TestDetectTargetRepo(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("x"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "init")

	target := DetectTarget(repo)
	if target.Kind != core.TargetRepo {
		t.Fatalf("expected repo kind, got %s", target.Kind)
	}
	if target.Ref == "" {
		t.Fatal("expected non-empty ref")
	}
	if target.Name == "" {
		t.Fatal("expected non-empty name")
	}
}

func TestDetectTargetDirectory(t *testing.T) {
	dir := t.TempDir()
	target := DetectTarget(dir)
	if target.Kind != core.TargetDirectory {
		t.Fatalf("expected directory kind, got %s", target.Kind)
	}
	if target.Ref != "" {
		t.Fatalf("expected empty ref for plain dir, got %s", target.Ref)
	}
}
