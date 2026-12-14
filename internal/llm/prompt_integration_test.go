package llm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderPrompt_ExposureConditional(t *testing.T) {
	dir := t.TempDir()
	prompt := `You are a reviewer.
{{if eq .Labels.exposure "internal" -}}
Skip browser-based attacks for internal services.
{{end -}}
{{if eq .Labels.exposure "external" -}}
External service: pay extra attention to input validation.
{{end -}}
Done.`
	promptFile := filepath.Join(dir, "review.md")
	os.WriteFile(promptFile, []byte(prompt), 0644)

	cfg := &PromptConfig{SystemFile: "review.md"}

	t.Run("external exposure", func(t *testing.T) {
		pctx := &PromptContext{
			Labels: map[string]string{"exposure": "external"},
		}
		result, err := RenderSystemPrompt(cfg, dir, pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "pay extra attention to input validation") {
			t.Error("expected external exposure section")
		}
		if strings.Contains(result, "Skip browser-based attacks") {
			t.Error("should not contain internal section for external exposure")
		}
	})

	t.Run("internal exposure", func(t *testing.T) {
		pctx := &PromptContext{
			Labels: map[string]string{"exposure": "internal"},
		}
		result, err := RenderSystemPrompt(cfg, dir, pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "Skip browser-based attacks") {
			t.Error("expected internal exposure section")
		}
		if strings.Contains(result, "pay extra attention") {
			t.Error("should not contain external section for internal exposure")
		}
	})

	t.Run("no exposure label", func(t *testing.T) {
		pctx := &PromptContext{
			Labels: map[string]string{"team": "platform"},
		}
		result, err := RenderSystemPrompt(cfg, dir, pctx)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(result, "browser-based") || strings.Contains(result, "pay extra attention") {
			t.Error("neither exposure section should render without the label")
		}
	})
}

func TestRenderPrompt_UpstreamFindings(t *testing.T) {
	cfg := &PromptConfig{
		System: `Review this code.
{{if .Findings -}}
## Upstream findings
{{range .Findings -}}
- [{{.Severity | upper}}] {{.Title}} at {{.Location.File}}:{{.Location.StartLine}} (from {{.Source}})
{{end -}}
{{else -}}
No upstream findings.
{{end -}}`,
	}

	t.Run("with upstream findings", func(t *testing.T) {
		pctx := &PromptContext{
			Findings: []FindingInfo{
				{
					Title:    "SQL Injection via fmt.Sprintf",
					Severity: "high",
					Source:   "module:pattern-scan",
					Location: &LocationInfo{File: "handlers/user.go", StartLine: 42},
				},
				{
					Title:    "Command Injection",
					Severity: "critical",
					Source:   "module:pattern-scan",
					Location: &LocationInfo{File: "handlers/admin.go", StartLine: 15},
				},
			},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "[HIGH] SQL Injection") {
			t.Error("expected formatted upstream finding with uppercase severity")
		}
		if !strings.Contains(result, "handlers/user.go:42") {
			t.Error("expected location in upstream finding")
		}
		if !strings.Contains(result, "(from module:pattern-scan)") {
			t.Error("expected source in upstream finding")
		}
		if strings.Contains(result, "No upstream findings") {
			t.Error("should not show 'no findings' when findings exist")
		}
	})

	t.Run("without upstream findings", func(t *testing.T) {
		pctx := &PromptContext{}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "No upstream findings") {
			t.Error("expected 'no upstream findings' when none exist")
		}
	})
}

func TestRenderPrompt_PRContext(t *testing.T) {
	cfg := &PromptConfig{
		System: `{{if eq .RunContext.Trigger "pull_request" -}}
PR review against {{.RunContext.BaseRef}}.
{{else -}}
Full scan.
{{end -}}`,
	}

	t.Run("pull request", func(t *testing.T) {
		pctx := &PromptContext{
			RunContext: &RunContextInfo{Trigger: "pull_request", BaseRef: "main"},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "PR review against main") {
			t.Errorf("expected PR context, got: %s", result)
		}
	})

	t.Run("push trigger", func(t *testing.T) {
		pctx := &PromptContext{
			RunContext: &RunContextInfo{Trigger: "push"},
		}
		result, err := RenderSystemPrompt(cfg, "", pctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(result, "Full scan") {
			t.Errorf("expected full scan context, got: %s", result)
		}
	})
}

func TestRenderPrompt_CacheEfficiency(t *testing.T) {
	cfg := &PromptConfig{
		System: `You are a security reviewer.
{{if .Labels.exposure}}Exposure: {{.Labels.exposure}}{{end}}

## Focus
{{range .Focus -}}
- {{.}}
{{end}}`,
	}

	pctx1 := &PromptContext{
		Labels: map[string]string{"exposure": "external"},
		Focus:  []string{"injection", "auth"},
	}
	pctx2 := &PromptContext{
		Labels: map[string]string{"exposure": "external"},
		Focus:  []string{"injection", "auth"},
	}

	r1, err := RenderSystemPrompt(cfg, "", pctx1)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := RenderSystemPrompt(cfg, "", pctx2)
	if err != nil {
		t.Fatal(err)
	}
	if r1 != r2 {
		t.Error("same context should produce identical prompts for cache hits")
	}
}
