package llm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderSystemPrompt_Inline(t *testing.T) {
	cfg := &PromptConfig{
		System: "You are a security reviewer for {{.Target.Name}}.",
		Focus:  []string{"injection", "auth"},
	}
	pctx := &PromptContext{
		Target: TargetInfo{Name: "myapp", Path: "/tmp/myapp"},
		Focus:  []string{"injection", "auth"},
	}

	result, err := RenderSystemPrompt(cfg, "", pctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "myapp") {
		t.Errorf("expected target name in output, got: %s", result)
	}
}

func TestRenderSystemPrompt_File(t *testing.T) {
	dir := t.TempDir()
	promptFile := filepath.Join(dir, "review.md")
	if err := os.WriteFile(promptFile, []byte("Review {{.Target.Name}} for {{range .Focus}}{{.}} {{end}}"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &PromptConfig{
		SystemFile: "review.md",
		Focus:      []string{"xss", "sqli"},
	}
	pctx := &PromptContext{
		Target: TargetInfo{Name: "webapp"},
		Focus:  []string{"xss", "sqli"},
	}

	result, err := RenderSystemPrompt(cfg, dir, pctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "webapp") {
		t.Errorf("expected target name, got: %s", result)
	}
	if !strings.Contains(result, "xss") {
		t.Errorf("expected focus item, got: %s", result)
	}
}

func TestRenderSystemPrompt_Conditionals(t *testing.T) {
	cfg := &PromptConfig{
		System: `Review {{.Target.Name}}.
{{if .RunContext}}{{if eq .RunContext.Trigger "pull_request"}}This is a PR review.{{end}}{{end}}
{{if .Findings}}Has {{len .Findings}} upstream findings.{{end}}`,
	}

	t.Run("with PR context", func(t *testing.T) {
		pctx := &PromptContext{
			Target:     TargetInfo{Name: "app"},
			RunContext: &RunContextInfo{Trigger: "pull_request", BaseRef: "main"},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "PR review") {
			t.Errorf("expected PR context, got: %s", result)
		}
	})

	t.Run("without PR context", func(t *testing.T) {
		pctx := &PromptContext{
			Target:     TargetInfo{Name: "app"},
			RunContext: &RunContextInfo{Trigger: "push"},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(result, "PR review") {
			t.Errorf("should not contain PR context, got: %s", result)
		}
	})

	t.Run("with upstream findings", func(t *testing.T) {
		pctx := &PromptContext{
			Target:   TargetInfo{Name: "app"},
			Findings: []FindingInfo{{Title: "SQL Injection", Severity: "high"}},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "1 upstream findings") {
			t.Errorf("expected findings count, got: %s", result)
		}
	})
}

func TestRenderSystemPrompt_TemplateFunctions(t *testing.T) {
	cfg := &PromptConfig{
		System: `{{upper "hello"}} {{lower "WORLD"}} {{join .Focus ", "}}`,
		Focus:  []string{"a", "b", "c"},
	}
	pctx := &PromptContext{
		Focus: []string{"a", "b", "c"},
	}

	result, err := RenderSystemPrompt(cfg, "", pctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(result, "HELLO") {
		t.Errorf("upper failed, got: %s", result)
	}
	if !strings.Contains(result, "world") {
		t.Errorf("lower failed, got: %s", result)
	}
	if !strings.Contains(result, "a, b, c") {
		t.Errorf("join failed, got: %s", result)
	}
}

func TestValidatePromptTemplate(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		cfg := &PromptConfig{System: "Hello {{.Target.Name}}"}
		if err := ValidatePromptTemplate(cfg, ""); err != nil {
			t.Errorf("expected valid template, got: %v", err)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		cfg := &PromptConfig{System: "Hello {{.Target.Name"}
		if err := ValidatePromptTemplate(cfg, ""); err == nil {
			t.Error("expected error for invalid template")
		}
	})
}

func TestBuildCodeBlock(t *testing.T) {
	files := map[string][]byte{
		"main.go":          []byte("package main\n"),
		"handlers/admin.go": []byte("package handlers\n"),
	}
	result := BuildCodeBlock(files)
	if !strings.Contains(result, "--- handlers/admin.go ---") {
		t.Errorf("expected file header, got: %s", result)
	}
	if !strings.Contains(result, "--- main.go ---") {
		t.Errorf("expected file header, got: %s", result)
	}
	// Should be sorted
	adminIdx := strings.Index(result, "handlers/admin.go")
	mainIdx := strings.Index(result, "main.go")
	if adminIdx > mainIdx {
		t.Error("files should be sorted alphabetically")
	}
}

func TestBuildFindingsContext(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		result := BuildFindingsContext(nil)
		if result != "" {
			t.Errorf("expected empty for no findings, got: %s", result)
		}
	})

	t.Run("with findings", func(t *testing.T) {
		findings := []FindingInfo{
			{
				Title:    "SQL Injection",
				Severity: "high",
				Source:   "gosec",
				Location: &LocationInfo{File: "db.go", StartLine: 42},
			},
		}
		result := BuildFindingsContext(findings)
		if !strings.Contains(result, "HIGH") {
			t.Errorf("expected uppercase severity, got: %s", result)
		}
		if !strings.Contains(result, "db.go:42") {
			t.Errorf("expected location, got: %s", result)
		}
	})
}

func TestPromptConfigValidate(t *testing.T) {
	t.Run("system only", func(t *testing.T) {
		cfg := &PromptConfig{System: "hello"}
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected valid, got: %v", err)
		}
	})

	t.Run("file only", func(t *testing.T) {
		cfg := &PromptConfig{SystemFile: "prompt.md"}
		if err := cfg.Validate(); err != nil {
			t.Errorf("expected valid, got: %v", err)
		}
	})

	t.Run("both", func(t *testing.T) {
		cfg := &PromptConfig{System: "hello", SystemFile: "prompt.md"}
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for both system and system_file")
		}
	})

	t.Run("neither", func(t *testing.T) {
		cfg := &PromptConfig{}
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for neither system nor system_file")
		}
	})
}
