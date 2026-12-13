package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "thresher.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad_ValidMinimal(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Modules) != 1 {
		t.Fatalf("expected 1 module, got %d", len(cfg.Modules))
	}
	if cfg.Modules[0].Name != "test" {
		t.Errorf("module name: got %q, want test", cfg.Modules[0].Name)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/thresher.yaml")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if !strings.Contains(err.Error(), "read config") {
		t.Errorf("expected read config error, got: %v", err)
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
  bad indentation here: [
`)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid YAML")
	}
	if !strings.Contains(err.Error(), "parse config") {
		t.Errorf("expected parse config error, got: %v", err)
	}
}

func TestLoad_EmptyFile(t *testing.T) {
	path := writeConfig(t, "")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("empty config should load: %v", err)
	}
	if len(cfg.Modules) != 0 {
		t.Errorf("expected 0 modules, got %d", len(cfg.Modules))
	}
}

func TestValidate_NoModuleName(t *testing.T) {
	path := writeConfig(t, `
modules:
  - command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for missing module name")
	}
	if !strings.Contains(err.Error(), "module name is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_NoModuleCommand(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for missing command")
	}
	if !strings.Contains(err.Error(), "command is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_DuplicateModuleName(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
  - name: test
    command: cat
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for duplicate module name")
	}
	if !strings.Contains(err.Error(), "duplicate module name") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_PipelineUnknownModule(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: gosec
    command: gosec
pipelines:
  - name: security
    modules: [gosec, nonexistent]
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for unknown module in pipeline")
	}
	if !strings.Contains(err.Error(), "unknown module") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_PipelineNoName(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
pipelines:
  - modules: [test]
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for missing pipeline name")
	}
	if !strings.Contains(err.Error(), "pipeline name is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_HookNoName(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
hooks:
  - command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for missing hook name")
	}
	if !strings.Contains(err.Error(), "hook name is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_HookDuplicate(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
hooks:
  - name: notify
    command: echo
  - name: notify
    command: cat
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for duplicate hook name")
	}
	if !strings.Contains(err.Error(), "duplicate hook name") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_HookNoCommandOrURL(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
hooks:
  - name: empty
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	err = cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for hook with no command or URL")
	}
	if !strings.Contains(err.Error(), "command or url is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_Valid(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: gosec
    command: gosec
  - name: semgrep
    command: semgrep
pipelines:
  - name: security
    modules: [gosec, semgrep]
hooks:
  - name: notify
    command: echo done
  - name: webhook
    url: https://example.com/hook
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
}

func TestApplyDefaults_TargetPath(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !filepath.IsAbs(cfg.Target.Path) {
		t.Errorf("target path should be absolute, got %s", cfg.Target.Path)
	}
}

func TestApplyDefaults_StorePath(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !filepath.IsAbs(cfg.Store.Path) {
		t.Errorf("store path should be absolute, got %s", cfg.Store.Path)
	}
	if !strings.HasSuffix(cfg.Store.Path, ".thresher") {
		t.Errorf("store path should end with .thresher, got %s", cfg.Store.Path)
	}
}

func TestApplyDefaults_ModuleTimeout(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Modules[0].Timeout == 0 {
		t.Error("module should get default timeout")
	}
}

func TestApplyDefaults_ModuleScope(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Modules[0].Scope != "target" {
		t.Errorf("default scope should be target, got %s", cfg.Modules[0].Scope)
	}
}

func TestApplyDefaults_ChunkingStrategy(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Chunking.Strategy != "whole" {
		t.Errorf("default chunking strategy should be whole, got %s", cfg.Chunking.Strategy)
	}
}

func TestApplyDefaults_TargetName(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Target.Name == "" {
		t.Error("target name should be derived from path")
	}
}

func TestCacheConfig_Default(t *testing.T) {
	c := &CacheConfig{}
	if !c.IsEnabled() {
		t.Error("cache should be enabled by default")
	}
}

func TestCacheConfig_Disabled(t *testing.T) {
	f := false
	c := &CacheConfig{Enabled: &f}
	if c.IsEnabled() {
		t.Error("cache should be disabled")
	}
}

func TestFindModule(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: gosec
    command: gosec
  - name: semgrep
    command: semgrep
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if m := cfg.FindModule("gosec"); m == nil {
		t.Error("expected to find gosec")
	}
	if m := cfg.FindModule("nonexistent"); m != nil {
		t.Error("expected nil for nonexistent module")
	}
}

func TestFindPipeline(t *testing.T) {
	path := writeConfig(t, `
modules:
  - name: gosec
    command: gosec
pipelines:
  - name: security
    modules: [gosec]
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if p := cfg.FindPipeline("security"); p == nil {
		t.Error("expected to find security pipeline")
	}
	if p := cfg.FindPipeline("nonexistent"); p != nil {
		t.Error("expected nil for nonexistent pipeline")
	}
}

func TestIsMultiTarget(t *testing.T) {
	path := writeConfig(t, `
targets:
  - path: /tmp/a
  - path: /tmp/b
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.IsMultiTarget() {
		t.Error("expected multi-target")
	}
}

func TestResolveTargets(t *testing.T) {
	path := writeConfig(t, `
targets:
  - path: /tmp/a
    name: alpha
  - path: /tmp/b
modules:
  - name: test
    command: echo
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	targets := cfg.ResolveTargets()
	if len(targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(targets))
	}
	if targets[0].Name != "alpha" {
		t.Errorf("first target name: got %q, want alpha", targets[0].Name)
	}
	if targets[1].Name == "" {
		t.Error("second target should have name derived from path")
	}
}
