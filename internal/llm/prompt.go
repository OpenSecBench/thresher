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
	ID       string
	RuleID   string
	Title    string
	Severity string
	Source   string
	Location *LocationInfo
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

	tmpl, err := template.New("system").Funcs(templateFuncs).Parse(tmplText)
	if err != nil {
		return "", fmt.Errorf("parse system prompt template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, pctx); err != nil {
		return "", fmt.Errorf("render system prompt template: %w", err)
	}

	return buf.String(), nil
}

func loadPromptText(cfg *PromptConfig, configDir string) (string, error) {
	if cfg.System != "" {
		return cfg.System, nil
	}
	path := cfg.SystemFile
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, path)
	}

	absConfig, err := filepath.Abs(configDir)
	if err != nil {
		return "", fmt.Errorf("resolve config dir: %w", err)
	}
	realConfig, err := filepath.EvalSymlinks(absConfig)
	if err != nil {
		realConfig = absConfig
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve prompt file path: %w", err)
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("resolve prompt file %s: %w", cfg.SystemFile, err)
	}

	if !strings.HasPrefix(realPath, realConfig+string(filepath.Separator)) && realPath != realConfig {
		return "", fmt.Errorf("system_file %q escapes config directory", cfg.SystemFile)
	}

	data, err := os.ReadFile(realPath)
	if err != nil {
		return "", fmt.Errorf("read prompt file %s: %w", cfg.SystemFile, err)
	}
	return string(data), nil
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
		buf.Write(files[name])
		if len(files[name]) > 0 && files[name][len(files[name])-1] != '\n' {
			buf.WriteByte('\n')
		}
		buf.WriteByte('\n')
	}
	return buf.String()
}

func FormatUpstreamFindings(findings []core.Finding) []FindingInfo {
	infos := make([]FindingInfo, 0, len(findings))
	for _, f := range findings {
		info := FindingInfo{
			ID:       f.ID,
			RuleID:   f.RuleID,
			Title:    f.Title,
			Severity: string(f.Severity),
			Source:   f.Source,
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
	}
	return buf.String()
}
