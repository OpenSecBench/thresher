package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSearch_SymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.MkdirAll(target, 0o755)
	os.WriteFile(filepath.Join(target, "safe.txt"), []byte("safe content"), 0o644)

	outside := filepath.Join(dir, "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("SECRET_VALUE"), 0o644)

	// File symlink — the actual attack vector. Walk encounters the symlink
	// entry, our code resolves it and checks the boundary.
	os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(target, "evil.txt"))

	tool := &searchTool{targetPath: target}
	input, _ := json.Marshal(searchInput{Pattern: "SECRET_VALUE"})
	result, err := tool.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(result, "SECRET_VALUE") {
		t.Fatal("search followed symlink outside target — symlink escape not blocked")
	}
}

func TestFindRefs_SymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.MkdirAll(target, 0o755)
	os.WriteFile(filepath.Join(target, "safe.go"), []byte("package safe"), 0o644)

	outside := filepath.Join(dir, "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "secret.go"), []byte("LEAKED_SYMBOL"), 0o644)

	// File symlink pointing outside the target
	os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(target, "evil.go"))

	tool := &findRefsTool{targetPath: target}
	input, _ := json.Marshal(findRefsInput{Symbol: "LEAKED_SYMBOL"})
	result, err := tool.Execute(context.Background(), input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(result, "evil.go") {
		t.Fatal("find_references followed symlink outside target — symlink escape not blocked")
	}
	if !strings.Contains(result, "No references") {
		t.Fatalf("expected no references, got: %s", result)
	}
}

func TestExecTool_EnvFiltered(t *testing.T) {
	for _, env := range []string{
		"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY",
		"GITHUB_TOKEN", "GH_TOKEN", "MY_SECRET", "DB_PASSWORD",
	} {
		upper := strings.ToUpper(env)
		if !isSensitiveEnvVar(upper) {
			t.Errorf("expected %q to be filtered as sensitive", env)
		}
	}

	for _, env := range []string{"HOME", "PATH", "GOPATH", "USER", "LANG"} {
		upper := strings.ToUpper(env)
		if isSensitiveEnvVar(upper) {
			t.Errorf("expected %q to NOT be filtered", env)
		}
	}
}

func TestExecTool_FilteredEnv_ExcludesSecrets(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-test-secret")
	t.Setenv("THRESHER_TEST_SAFE", "safe-value")

	env := filteredEnv()
	for _, entry := range env {
		if strings.HasPrefix(entry, "ANTHROPIC_API_KEY=") {
			t.Fatal("filteredEnv should not include ANTHROPIC_API_KEY")
		}
	}

	found := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "THRESHER_TEST_SAFE=") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("filteredEnv should include non-sensitive env vars")
	}
}
