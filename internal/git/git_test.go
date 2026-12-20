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

func TestParseDiffLineRanges(t *testing.T) {
	diff := `diff --git a/handlers/auth.go b/handlers/auth.go
index abc1234..def5678 100644
--- a/handlers/auth.go
+++ b/handlers/auth.go
@@ -10,0 +11,3 @@ func Login() {
+	// new code
+	validate()
+	return
@@ -25,2 +29,2 @@ func Logout() {
-	old1
-	old2
+	new1
+	new2
diff --git a/main.go b/main.go
index 1111111..2222222 100644
--- a/main.go
+++ b/main.go
@@ -5,1 +5,1 @@ package main
-var old = 1
+var new = 2
`

	result := parseDiffLineRanges(diff)

	if len(result) != 2 {
		t.Fatalf("expected 2 files, got %d", len(result))
	}

	auth := result["handlers/auth.go"]
	if len(auth) != 2 {
		t.Fatalf("expected 2 hunks in auth.go, got %d", len(auth))
	}
	if auth[0].Start != 11 || auth[0].Count != 3 {
		t.Errorf("hunk 0: got start=%d count=%d, want start=11 count=3", auth[0].Start, auth[0].Count)
	}
	if auth[1].Start != 29 || auth[1].Count != 2 {
		t.Errorf("hunk 1: got start=%d count=%d, want start=29 count=2", auth[1].Start, auth[1].Count)
	}

	main := result["main.go"]
	if len(main) != 1 {
		t.Fatalf("expected 1 hunk in main.go, got %d", len(main))
	}
	if main[0].Start != 5 || main[0].Count != 1 {
		t.Errorf("main.go hunk: got start=%d count=%d, want start=5 count=1", main[0].Start, main[0].Count)
	}
}

func TestParseDiffDeletionHunk(t *testing.T) {
	diff := `diff --git a/file.go b/file.go
--- a/file.go
+++ b/file.go
@@ -10,3 +10,0 @@ func Foo() {
-	line1
-	line2
-	line3
`
	result := parseDiffLineRanges(diff)
	hunks := result["file.go"]
	if len(hunks) != 1 {
		t.Fatalf("expected 1 hunk, got %d", len(hunks))
	}
	// A deletion hunk has count=0 on the + side
	if hunks[0].Start != 10 || hunks[0].Count != 0 {
		t.Errorf("got start=%d count=%d, want start=10 count=0", hunks[0].Start, hunks[0].Count)
	}
}

func TestDiffLineRangesIntegration(t *testing.T) {
	repo := initTestRepo(t)
	os.WriteFile(filepath.Join(repo, "file.go"), []byte("line1\nline2\nline3\nline4\nline5\n"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "v1")
	baseRef, _ := ResolveRef(repo)

	os.WriteFile(filepath.Join(repo, "file.go"), []byte("line1\nchanged\nline3\nline4\nline5\n"), 0644)
	run(t, repo, "git", "add", ".")
	run(t, repo, "git", "commit", "-m", "v2")

	ranges, err := DiffLineRanges(repo, baseRef)
	if err != nil {
		t.Fatalf("DiffLineRanges: %v", err)
	}
	if len(ranges) != 1 {
		t.Fatalf("expected 1 file, got %d", len(ranges))
	}
	hunks := ranges["file.go"]
	if len(hunks) != 1 {
		t.Fatalf("expected 1 hunk, got %d", len(hunks))
	}
	if hunks[0].Start != 2 || hunks[0].Count != 1 {
		t.Errorf("got start=%d count=%d, want start=2 count=1", hunks[0].Start, hunks[0].Count)
	}
}

func TestDiffLineRangesEmptyBaseRef(t *testing.T) {
	ranges, err := DiffLineRanges("/tmp", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ranges != nil {
		t.Fatalf("expected nil for empty base ref, got %v", ranges)
	}
}
