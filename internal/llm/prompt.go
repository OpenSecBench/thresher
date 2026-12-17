package llm

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	"github.com/opensecbench/thresher/internal/core"
)

type PromptContext struct {
	Target     TargetInfo
	Chunk      *ChunkInfo
	Code       string
	Findings   []FindingInfo
	Labels     map[string]string
	RunContext *RunContextInfo
	Config     map[string]any
	Focus      []string
	KB         map[string]string
	KBManifest []KBManifestEntry
}

type KBManifestEntry struct {
	Name        string
	Description string
	EntryCount  int
	Backend     string
}

type TargetInfo struct {
	Name string
	Path string
	Ref  string
}

type ChunkInfo struct {
	Name  string
	Files []string
}

type FindingInfo struct {
	ID          string
	RuleID      string
	Title       string
	Severity    string
	Source      string
	Description string
	Location    *LocationInfo
}

type LocationInfo struct {
	File      string
	StartLine int
	EndLine   int
}

type RunContextInfo struct {
	Mode    string
	Trigger string
	BaseRef string
}

var templateFuncs = template.FuncMap{
	"upper":     strings.ToUpper,
	"lower":     strings.ToLower,
	"join":      strings.Join,
	"contains":  strings.Contains,
	"hasPrefix": strings.HasPrefix,
	"hasSuffix": strings.HasSuffix,
	"default": func(def, val string) string {
		if val == "" {
			return def
		}
		return val
	},
}

func RenderSystemPrompt(promptCfg *PromptConfig, configDir string, pctx *PromptContext) (string, error) {
	tmplText, err := loadPromptText(promptCfg, configDir)
	if err != nil {
		return "", err
	}

	tmpl := template.New("system").Funcs(templateFuncs)

	if promptCfg.SystemFile != "" {
		if err := loadAssociatedTemplates(tmpl, promptCfg.SystemFile, configDir); err != nil {
			return "", fmt.Errorf("load prompt includes: %w", err)
		}
	}

	if _, err := tmpl.Parse(tmplText); err != nil {
		return "", fmt.Errorf("parse system prompt template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, pctx); err != nil {
		return "", fmt.Errorf("render system prompt template: %w", err)
	}

	return buf.String(), nil
}

func RenderUserPrompt(promptCfg *PromptConfig, configDir string, pctx *PromptContext) (string, error) {
	if promptCfg.User == "" && promptCfg.UserFile == "" {
		return "", nil
	}

	tmplText, err := loadFileOrInline(promptCfg.User, promptCfg.UserFile, configDir)
	if err != nil {
		return "", err
	}

	tmpl := template.New("user").Funcs(templateFuncs)

	if promptCfg.UserFile != "" {
		if err := loadAssociatedTemplates(tmpl, promptCfg.UserFile, configDir); err != nil {
			return "", fmt.Errorf("load user prompt includes: %w", err)
		}
	}

	if _, err := tmpl.Parse(tmplText); err != nil {
		return "", fmt.Errorf("parse user prompt template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, pctx); err != nil {
		return "", fmt.Errorf("render user prompt template: %w", err)
	}

	return buf.String(), nil
}

func loadPromptText(cfg *PromptConfig, configDir string) (string, error) {
	return loadFileOrInline(cfg.System, cfg.SystemFile, configDir)
}

func loadFileOrInline(inline, file, configDir string) (string, error) {
	if inline != "" {
		return inline, nil
	}
	path := file
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, path)
	}

	absConfig, err := filepath.Abs(configDir)
	if err != nil {
		return "", fmt.Errorf("resolve config dir: %w", err)
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve prompt file path: %w", err)
	}

	cleaned := filepath.Clean(absPath)
	if !strings.HasPrefix(cleaned, absConfig+string(filepath.Separator)) && cleaned != absConfig {
		return "", fmt.Errorf("prompt file %q escapes config directory", file)
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return "", fmt.Errorf("read prompt file %s: %w", file, err)
	}
	return string(data), nil
}

func loadAssociatedTemplates(tmpl *template.Template, systemFile string, configDir string) error {
	promptPath := systemFile
	if !filepath.IsAbs(promptPath) {
		promptPath = filepath.Join(configDir, promptPath)
	}
	absPrompt, err := filepath.Abs(promptPath)
	if err != nil {
		return err
	}
	promptDir := filepath.Dir(absPrompt)

	// Walk the prompt's parent directory for .md files to register as sub-templates
	baseDir := filepath.Dir(promptDir)
	return filepath.WalkDir(baseDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		if path == absPrompt {
			return nil
		}
		rel, err := filepath.Rel(baseDir, path)
		if err != nil {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		_, err = tmpl.New(rel).Parse(string(data))
		return err
	})
}

func ValidatePromptTemplate(promptCfg *PromptConfig, configDir string) error {
	text, err := loadPromptText(promptCfg, configDir)
	if err != nil {
		return err
	}
	_, err = template.New("validate").Funcs(templateFuncs).Parse(text)
	if err != nil {
		return fmt.Errorf("invalid prompt template: %w", err)
	}
	return nil
}

func BuildCodeBlock(files map[string][]byte) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&buf, "--- %s ---\n", name)
		lines := bytes.Split(files[name], []byte("\n"))
		for i, line := range lines {
			if i == len(lines)-1 && len(line) == 0 {
				break
			}
			fmt.Fprintf(&buf, "%4d| %s\n", i+1, line)
		}
		buf.WriteByte('\n')
	}
	return buf.String()
}

func FormatUpstreamFindings(findings []core.Finding) []FindingInfo {
	infos := make([]FindingInfo, 0, len(findings))
	for _, f := range findings {
		info := FindingInfo{
			ID:          f.ID,
			RuleID:      f.RuleID,
			Title:       f.Title,
			Severity:    string(f.Severity),
			Source:      f.Source,
			Description: f.Description,
		}
		if f.Location != nil {
			info.Location = &LocationInfo{
				File:      f.Location.File,
				StartLine: f.Location.StartLine,
				EndLine:   f.Location.EndLine,
			}
		}
		infos = append(infos, info)
	}
	return infos
}

func BuildFocusSection(focus []string) string {
	if len(focus) == 0 {
		return ""
	}
	var buf bytes.Buffer
	buf.WriteString("\n## Analysis Focus\n")
	for _, f := range focus {
		fmt.Fprintf(&buf, "- %s\n", f)
	}
	return buf.String()
}

func BuildFindingsContext(findings []FindingInfo) string {
	if len(findings) == 0 {
		return ""
	}
	var buf bytes.Buffer
	buf.WriteString("\n## Prior Analysis Results\n")
	for _, f := range findings {
		loc := ""
		if f.Location != nil {
			loc = fmt.Sprintf(" at %s:%d", f.Location.File, f.Location.StartLine)
		}
		fmt.Fprintf(&buf, "- [%s] %s%s (%s)\n", strings.ToUpper(f.Severity), f.Title, loc, f.Source)
		if f.Description != "" {
			fmt.Fprintf(&buf, "  %s\n", f.Description)
		}
	}
	return buf.String()
}
