package tools

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecurePath_ValidRelativePath(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hi"), 0644)

	got, err := securePath(dir, "file.txt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := filepath.Join(dir, "file.txt")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSecurePath_NestedPath(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "a", "b")
	os.MkdirAll(sub, 0755)
	os.WriteFile(filepath.Join(sub, "deep.go"), []byte("package a"), 0644)

	got, err := securePath(dir, "a/b/deep.go")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filepath.Base(got) != "deep.go" {
		t.Fatalf("unexpected path: %q", got)
	}
}

func TestSecurePath_AbsolutePathRejected(t *testing.T) {
	dir := t.TempDir()
	_, err := securePath(dir, "/etc/passwd")
	if err == nil {
		t.Fatal("expected error for absolute path")
	}
	if err.Error() != "absolute paths are not allowed" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSecurePath_DotDotRejected(t *testing.T) {
	dir := t.TempDir()
	cases := []string{
		"../etc/passwd",
		"../../secret",
		"../../../etc/shadow",
	}
	for _, c := range cases {
		_, err := securePath(dir, c)
		if err == nil {
			t.Fatalf("expected error for %q", c)
		}
	}
}

func TestSecurePath_DotDotMiddleRejected(t *testing.T) {
	dir := t.TempDir()
	// "sub/../../../etc/passwd" cleans to "../../etc/passwd"
	_, err := securePath(dir, "sub/../../../etc/passwd")
	if err == nil {
		t.Fatal("expected error for path that cleans to traversal")
	}
}

func TestSecurePath_DotDotInsideValidDir(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "a", "b"), 0755)
	os.WriteFile(filepath.Join(dir, "a", "file.txt"), []byte("hi"), 0644)

	// "a/b/../file.txt" cleans to "a/file.txt" — should be allowed
	got, err := securePath(dir, "a/b/../file.txt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := filepath.Join(dir, "a", "file.txt")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSecurePath_SymlinkInsideTarget(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "real.txt"), []byte("real"), 0644)
	os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt"))

	got, err := securePath(dir, "link.txt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filepath.Base(got) != "real.txt" {
		t.Fatalf("expected resolved path to real.txt, got: %q", got)
	}
}

func TestSecurePath_SymlinkEscapingTarget(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0644)
	os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "escape.txt"))

	_, err := securePath(dir, "escape.txt")
	if err == nil {
		t.Fatal("expected error for symlink escaping target")
	}
	if err.Error() != "path escapes target directory" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSecurePath_DotPath(t *testing.T) {
	dir := t.TempDir()
	got, err := securePath(dir, ".")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	abs, _ := filepath.Abs(dir)
	if got != abs {
		t.Fatalf("got %q, want %q", got, abs)
	}
}

func TestSecurePath_EmptyPath(t *testing.T) {
	dir := t.TempDir()
	// Empty cleans to ".", which should resolve to target itself
	got, err := securePath(dir, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	abs, _ := filepath.Abs(dir)
	if got != abs {
		t.Fatalf("got %q, want %q", got, abs)
	}
}

func TestSecurePath_NonexistentFileAllowed(t *testing.T) {
	dir := t.TempDir()
	// securePath doesn't check existence — it validates the path is safe
	_, err := securePath(dir, "does-not-exist.go")
	if err != nil {
		t.Fatalf("unexpected error for nonexistent file: %v", err)
	}
}
