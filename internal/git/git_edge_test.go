package git

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestIsRepo_NonexistentPath(t *testing.T) {
	if IsRepo("/nonexistent/path/to/repo") {
		t.Fatal("expected false for nonexistent path")
	}
}

func TestResolveRef_NotRepo(t *testing.T) {
	dir := t.TempDir()
	_, err := ResolveRef(dir)
	if err == nil {
		t.Fatal("expected error for non-repo directory")
	}
}

func TestResolveRef_EmptyRepo(t *testing.T) {
	repo := initTestRepo(t)
	_, err := ResolveRef(repo)
	if err == nil {
		t.Fatal("expected error for repo with no commits")
	}
}

func TestCurrentBranch_EmptyRepo(t *testing.T) {
	repo := initTestRepo(t)
	_, err := CurrentBranch(repo)
	if err == nil {
		t.Fatal("expected error for repo with no commits")
	}
}

func TestCurrentBranch_DetachedHEAD(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("v1"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "first")

	ref, _ := ResolveRef(repo)

	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("v2"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "second")

	run(t, repo, "git", "checkout", ref)

	branch, err := CurrentBranch(repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if branch != "" {
		t.Errorf("expected empty branch for detached HEAD, got %q", branch)
	}
}

func TestTrackedFiles_EmptyRepo(t *testing.T) {
	repo := initTestRepo(t)
	files, err := TrackedFiles(repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("expected 0 tracked files, got %d", len(files))
	}
}

func TestTrackedFiles_NotRepo(t *testing.T) {
	dir := t.TempDir()
	_, err := TrackedFiles(dir)
	if err == nil {
		t.Fatal("expected error for non-repo directory")
	}
}

func TestChangedFilesSince_EmptyRef(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "a.go"), []byte("package a"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "init")

	files, err := ChangedFilesSince(repo, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 file (all tracked), got %d", len(files))
	}
}

func TestChangedFilesSince_InvalidRef(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "a.go"), []byte("package a"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "init")

	_, err := ChangedFilesSince(repo, "0000000000000000000000000000000000000000")
	if err == nil {
		t.Fatal("expected error for invalid ref")
	}
}

func TestRemote_NoRemote(t *testing.T) {
	repo := initTestRepo(t)
	remote, err := Remote(repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if remote != "" {
		t.Errorf("expected empty remote, got %q", remote)
	}
}

func TestRemote_WithRemote(t *testing.T) {
	repo := initTestRepo(t)
	run(t, repo, "git", "remote", "add", "origin", "https://github.com/test/repo.git")

	remote, err := Remote(repo)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if remote != "https://github.com/test/repo.git" {
		t.Errorf("expected remote URL, got %q", remote)
	}
}

func TestDetectTarget_DetachedHEAD(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("v1"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "first")

	ref, _ := ResolveRef(repo)

	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("v2"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "second")

	run(t, repo, "git", "checkout", ref)

	target := DetectTarget(repo)
	if target.Kind != "repo" {
		t.Errorf("expected repo kind, got %s", target.Kind)
	}
	if target.Ref != ref {
		t.Errorf("expected ref %s, got %s", ref, target.Ref)
	}
	if target.Metadata != nil && target.Metadata["branch"] != "" {
		t.Errorf("expected empty branch for detached HEAD, got %q", target.Metadata["branch"])
	}
}

func TestDetectTarget_WithRemote(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("x"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "init")
	run(t, repo, "git", "remote", "add", "origin", "https://github.com/test/repo.git")

	target := DetectTarget(repo)
	if target.Remote != "https://github.com/test/repo.git" {
		t.Errorf("expected remote, got %q", target.Remote)
	}
}

func TestDetectTarget_NonexistentPath(t *testing.T) {
	target := DetectTarget("/nonexistent/path")
	if target.Kind != "directory" {
		t.Errorf("expected directory kind for nonexistent path, got %s", target.Kind)
	}
}

func TestIsRepo_FileNotDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir.txt")
	os.WriteFile(file, []byte("hello"), 0644)
	if IsRepo(file) {
		t.Fatal("expected false for a file, not a directory")
	}
}

func TestDetectTarget_BranchMetadata(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}

	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "f.txt"), []byte("x"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "init")

	target := DetectTarget(repo)
	if target.Metadata == nil {
		t.Fatal("expected metadata with branch")
	}
	if target.Metadata["branch"] == "" {
		t.Error("expected non-empty branch name in metadata")
	}
}
