package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func TestReconcileSubsystems_NoChanges(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "handlers/auth.go"}},
		{Name: "core", Files: []string{"internal/db.go", "internal/model.go"}},
	}
	current := []string{"handlers/api.go", "handlers/auth.go", "internal/db.go", "internal/model.go"}

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for identical file list")
	}
	if len(result) != 2 {
		t.Fatalf("expected 2 subsystems, got %d", len(result))
	}
	assertFiles(t, result, "web", []string{"handlers/api.go", "handlers/auth.go"})
	assertFiles(t, result, "core", []string{"internal/db.go", "internal/model.go"})
}

func TestReconcileSubsystems_NewFileInExistingDir(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "handlers/auth.go"}},
		{Name: "core", Files: []string{"internal/db.go"}},
	}
	current := []string{
		"handlers/api.go", "handlers/auth.go", "handlers/admin.go",
		"internal/db.go",
	}

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for new file in existing dir")
	}
	assertFiles(t, result, "web", []string{"handlers/api.go", "handlers/auth.go", "handlers/admin.go"})
}

func TestReconcileSubsystems_NewFileInNestedDir(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "engine", Files: []string{"internal/engine/runner.go", "internal/engine/chunker.go"}},
		{Name: "other", Files: []string{"README.md"}},
	}
	current := []string{
		"internal/engine/runner.go", "internal/engine/chunker.go",
		"internal/engine/cache/lru.go",
		"README.md",
	}

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for new file in nested subdir")
	}
	assertContainsFile(t, result, "engine", "internal/engine/cache/lru.go")
}

func TestReconcileSubsystems_DeletedFiles(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "handlers/auth.go", "handlers/legacy.go"}},
		{Name: "core", Files: []string{"internal/db.go"}},
	}
	current := []string{"handlers/api.go", "handlers/auth.go", "internal/db.go"}

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for deleted files")
	}
	assertFiles(t, result, "web", []string{"handlers/api.go", "handlers/auth.go"})
}

func TestReconcileSubsystems_UnplaceableGoesToOther(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go"}},
		{Name: "other", Files: []string{"README.md"}},
	}
	// A file in a brand-new directory with no affinity
	current := []string{"handlers/api.go", "README.md", "newpkg/thing.go"}

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for a single unplaceable file")
	}
	assertContainsFile(t, result, "other", "newpkg/thing.go")
}

func TestReconcileSubsystems_MassiveChangeTriggersRechunk(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go"}},
		{Name: "other", Files: []string{
			"go.mod", "go.sum", "README.md", "Makefile",
			"internal/a.go", "internal/b.go", "internal/c.go",
			"internal/d.go", "internal/e.go",
		}},
	}
	// 20 new files in unknown dirs, 10 cached = 30 total, 20 unplaceable = 66%
	current := make([]string, 0)
	for _, sub := range cached {
		current = append(current, sub.Files...)
	}
	for i := 0; i < 20; i++ {
		current = append(current, fmt.Sprintf("newpkg%d/file.go", i))
	}

	_, rechunk := reconcileSubsystems(cached, current)
	if !rechunk {
		t.Fatal("expected rechunk when many files are unplaceable")
	}
}

func TestReconcileSubsystems_NewTopLevelDirTriggersRechunk(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "handlers/auth.go"}},
		{Name: "other", Files: []string{
			"README.md", "Makefile", "go.mod", "go.sum",
			"internal/core/types.go", "internal/core/store.go",
			"internal/core/finding.go", "internal/core/module.go",
			"internal/core/chunk.go", "internal/core/event.go",
			"internal/config/config.go", "internal/config/validate.go",
			"internal/store/fs/fs.go", "internal/store/fs/fs_test.go",
		}},
	}
	// 10 new files in a brand-new top-level dir — a whole new service
	current := make([]string, 0)
	for _, sub := range cached {
		current = append(current, sub.Files...)
	}
	for i := 0; i < 10; i++ {
		current = append(current, fmt.Sprintf("newservice/file%d.go", i))
	}

	_, rechunk := reconcileSubsystems(cached, current)
	if !rechunk {
		t.Fatal("expected rechunk when new top-level dir has 10+ files")
	}
}

func TestReconcileSubsystems_FewNewTopLevelFilesNoRechunk(t *testing.T) {
	cached := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "handlers/auth.go"}},
		{Name: "other", Files: []string{
			"README.md", "Makefile", "go.mod", "go.sum",
			"internal/core/types.go", "internal/core/store.go",
			"internal/core/finding.go", "internal/core/module.go",
		}},
	}
	// 3 new files in a new dir — under the threshold
	current := make([]string, 0)
	for _, sub := range cached {
		current = append(current, sub.Files...)
	}
	current = append(current, "scripts/build.sh", "scripts/test.sh", "scripts/lint.sh")

	result, rechunk := reconcileSubsystems(cached, current)
	if rechunk {
		t.Fatal("expected no rechunk for 3 files in a new dir")
	}
	assertContainsFile(t, result, "other", "scripts/build.sh")
}

func TestEnsureComplete(t *testing.T) {
	subsystems := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go"}},
	}
	allFiles := []string{"handlers/api.go", "README.md", "Makefile"}

	result := ensureComplete(subsystems, allFiles)
	if len(result) != 2 {
		t.Fatalf("expected 2 subsystems, got %d", len(result))
	}
	assertFiles(t, result, "other", []string{"README.md", "Makefile"})
}

func TestEnsureComplete_AllAssigned(t *testing.T) {
	subsystems := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go", "README.md"}},
	}
	allFiles := []string{"handlers/api.go", "README.md"}

	result := ensureComplete(subsystems, allFiles)
	if len(result) != 1 {
		t.Fatalf("expected 1 subsystem (no other needed), got %d", len(result))
	}
}

func TestEnsureComplete_ExistingOther(t *testing.T) {
	subsystems := []llmSubsystem{
		{Name: "web", Files: []string{"handlers/api.go"}},
		{Name: "other", Files: []string{"README.md"}},
	}
	allFiles := []string{"handlers/api.go", "README.md", "Makefile"}

	result := ensureComplete(subsystems, allFiles)
	if len(result) != 2 {
		t.Fatalf("expected 2 subsystems, got %d", len(result))
	}
	assertContainsFile(t, result, "other", "Makefile")
	assertContainsFile(t, result, "other", "README.md")
}

func TestChunkerCachePersistence(t *testing.T) {
	dir := t.TempDir()
	c := &Chunker{StorePath: dir}

	cache := &chunkerCache{
		Subsystems: []llmSubsystem{
			{Name: "web", Files: []string{"api.go"}, Labels: map[string]string{"exposure": "external"}},
		},
	}

	if err := c.saveChunkerCache("myapp", cache); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := c.loadChunkerCache("myapp")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded == nil {
		t.Fatal("expected cached data, got nil")
	}
	if len(loaded.Subsystems) != 1 || loaded.Subsystems[0].Name != "web" {
		t.Fatalf("unexpected cached data: %+v", loaded)
	}
	if loaded.Subsystems[0].Labels["exposure"] != "external" {
		t.Fatal("labels not preserved in cache")
	}

	// Verify the file exists on disk
	path := filepath.Join(dir, ".chunker", "myapp.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache file not found: %v", err)
	}
}

func TestChunkerCacheNoStore(t *testing.T) {
	c := &Chunker{StorePath: ""}

	if err := c.saveChunkerCache("x", &chunkerCache{}); err != nil {
		t.Fatalf("save with no store should be a no-op, got: %v", err)
	}
	loaded, err := c.loadChunkerCache("x")
	if err != nil || loaded != nil {
		t.Fatalf("load with no store should return nil, got: %v, %v", loaded, err)
	}
}

// --- helpers ---

func assertFiles(t *testing.T, subs []llmSubsystem, name string, expected []string) {
	t.Helper()
	for _, sub := range subs {
		if sub.Name == name {
			got := make([]string, len(sub.Files))
			copy(got, sub.Files)
			sort.Strings(got)
			want := make([]string, len(expected))
			copy(want, expected)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("subsystem %q: expected %d files, got %d\n  want: %v\n  got:  %v", name, len(want), len(got), want, got)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("subsystem %q: file mismatch at %d\n  want: %v\n  got:  %v", name, i, want, got)
				}
			}
			return
		}
	}
	t.Fatalf("subsystem %q not found", name)
}

func assertContainsFile(t *testing.T, subs []llmSubsystem, name, file string) {
	t.Helper()
	for _, sub := range subs {
		if sub.Name == name {
			for _, f := range sub.Files {
				if f == file {
					return
				}
			}
			t.Fatalf("subsystem %q does not contain file %q (has: %v)", name, file, sub.Files)
		}
	}
	t.Fatalf("subsystem %q not found", name)
}
