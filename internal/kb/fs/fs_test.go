package fs

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

func setupKB(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for path, content := range files {
		abs := filepath.Join(dir, path)
		os.MkdirAll(filepath.Dir(abs), 0o755)
		os.WriteFile(abs, []byte(content), 0o644)
	}
	return dir
}

func TestInfo(t *testing.T) {
	dir := setupKB(t, map[string]string{
		"cve-2024-1234.md": "# CVE-2024-1234\nSQL injection in foo",
		"cve-2024-5678.md": "# CVE-2024-5678\nXSS in bar",
		"subdir/cve-2024-9999.md": "nested entry",
		"README":                   "not a content file",
		"image.png":                "binary",
	})

	kb := New("vuln-db", dir, "Vulnerability reference data")
	info, err := kb.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "vuln-db" {
		t.Errorf("expected name vuln-db, got %s", info.Name)
	}
	if info.EntryCount != 3 {
		t.Errorf("expected 3 content files, got %d", info.EntryCount)
	}
	if info.Backend != "fs" {
		t.Errorf("expected backend fs, got %s", info.Backend)
	}
}

func TestList(t *testing.T) {
	dir := setupKB(t, map[string]string{
		"vulns/cve-2024-1234.md": "sqli",
		"vulns/cve-2024-5678.md": "xss",
		"policies/auth.md":       "auth policy",
	})

	kb := New("test", dir, "")
	ctx := context.Background()

	t.Run("list all", func(t *testing.T) {
		entries, err := kb.List(ctx, core.KBQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 3 {
			t.Fatalf("expected 3, got %d", len(entries))
		}
	})

	t.Run("list with prefix", func(t *testing.T) {
		entries, err := kb.List(ctx, core.KBQuery{Prefix: "vulns"})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("expected 2, got %d", len(entries))
		}
	})

	t.Run("list with limit", func(t *testing.T) {
		entries, err := kb.List(ctx, core.KBQuery{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Fatalf("expected 1, got %d", len(entries))
		}
	})

	t.Run("prefix traversal blocked", func(t *testing.T) {
		_, err := kb.List(ctx, core.KBQuery{Prefix: "../../etc"})
		if err == nil {
			t.Fatal("expected error for path traversal")
		}
	})
}

func TestRead(t *testing.T) {
	dir := setupKB(t, map[string]string{
		"vulns/cve-2024-1234.md": "# CVE-2024-1234\n\nSQL injection in user input handler.",
	})

	kb := New("test", dir, "")
	ctx := context.Background()

	t.Run("read existing", func(t *testing.T) {
		entry, err := kb.Read(ctx, "vulns/cve-2024-1234.md")
		if err != nil {
			t.Fatal(err)
		}
		if entry.ID != "vulns/cve-2024-1234.md" {
			t.Errorf("expected id vulns/cve-2024-1234.md, got %s", entry.ID)
		}
		if entry.Title != "cve 2024 1234" {
			t.Errorf("expected title 'cve 2024 1234', got %s", entry.Title)
		}
		if entry.Content == "" {
			t.Error("expected non-empty content")
		}
	})

	t.Run("read nonexistent", func(t *testing.T) {
		_, err := kb.Read(ctx, "vulns/nope.md")
		if err == nil {
			t.Fatal("expected error for missing entry")
		}
	})

	t.Run("path traversal blocked", func(t *testing.T) {
		_, err := kb.Read(ctx, "../../etc/passwd")
		if err == nil {
			t.Fatal("expected error for path traversal")
		}
	})
}

func TestSearch(t *testing.T) {
	dir := setupKB(t, map[string]string{
		"cve-2024-1234.md": "SQL injection in user input handler.\nAffects versions 1.0-2.3.",
		"cve-2024-5678.md": "Cross-site scripting via reflected input.\nAffects all versions.",
		"cve-2024-9999.md": "Buffer overflow in image parser.\nNo SQL involved.",
	})

	kb := New("test", dir, "")
	ctx := context.Background()

	t.Run("search matching", func(t *testing.T) {
		results, err := kb.Search(ctx, "SQL", core.KBSearchOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 2 {
			t.Fatalf("expected 2 results (1234 and 9999 mention SQL), got %d", len(results))
		}
	})

	t.Run("search case insensitive", func(t *testing.T) {
		results, err := kb.Search(ctx, "sql injection", core.KBSearchOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
		if results[0].ID != "cve-2024-1234.md" {
			t.Errorf("expected cve-2024-1234.md, got %s", results[0].ID)
		}
	})

	t.Run("search no match", func(t *testing.T) {
		results, err := kb.Search(ctx, "remote code execution", core.KBSearchOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 0 {
			t.Fatalf("expected 0 results, got %d", len(results))
		}
	})

	t.Run("search with max results", func(t *testing.T) {
		results, err := kb.Search(ctx, "Affects", core.KBSearchOpts{MaxResults: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != 1 {
			t.Fatalf("expected 1 result, got %d", len(results))
		}
	})

	t.Run("search returns match lines", func(t *testing.T) {
		results, err := kb.Search(ctx, "SQL injection", core.KBSearchOpts{})
		if err != nil {
			t.Fatal(err)
		}
		if len(results) == 0 {
			t.Fatal("expected results")
		}
		if results[0].Content == "" {
			t.Error("expected match lines in content")
		}
	})
}

func TestReadTruncation(t *testing.T) {
	dir := t.TempDir()
	large := make([]byte, maxReadBytes+1000)
	for i := range large {
		large[i] = 'x'
	}
	os.WriteFile(filepath.Join(dir, "big.md"), large, 0o644)

	kb := New("test", dir, "")
	entry, err := kb.Read(context.Background(), "big.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(entry.Content) > maxReadBytes+50 {
		t.Errorf("expected truncated content, got %d bytes", len(entry.Content))
	}
	if entry.Size != int64(len(large)) {
		t.Errorf("expected original size %d, got %d", len(large), entry.Size)
	}
}

func TestEmptyKB(t *testing.T) {
	dir := t.TempDir()
	kb := New("empty", dir, "empty kb")
	ctx := context.Background()

	info, _ := kb.Info(ctx)
	if info.EntryCount != 0 {
		t.Errorf("expected 0 entries, got %d", info.EntryCount)
	}

	entries, _ := kb.List(ctx, core.KBQuery{})
	if len(entries) != 0 {
		t.Errorf("expected empty list, got %d", len(entries))
	}

	results, _ := kb.Search(ctx, "anything", core.KBSearchOpts{})
	if len(results) != 0 {
		t.Errorf("expected empty search, got %d", len(results))
	}
}

func TestMissingKBDirectory(t *testing.T) {
	kb := New("missing", "/nonexistent/path", "")
	ctx := context.Background()

	entries, err := kb.List(ctx, core.KBQuery{})
	if err != nil {
		t.Fatal("list of missing dir should not error")
	}
	if len(entries) != 0 {
		t.Errorf("expected empty, got %d", len(entries))
	}
}
