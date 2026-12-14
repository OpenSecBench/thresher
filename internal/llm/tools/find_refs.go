package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/llm"
)

type findRefsTool struct {
	targetPath string
}

func newFindReferences(tctx ToolContext) Tool {
	return &findRefsTool{targetPath: tctx.TargetPath}
}

type findRefsInput struct {
	Symbol         string   `json:"symbol"`
	FileExtensions []string `json:"file_extensions,omitempty"`
}

func (t *findRefsTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "find_references",
		Description: "Find all files that reference a symbol or string. Returns file paths with match counts.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"symbol": {
					"type": "string",
					"description": "Symbol or string to search for"
				},
				"file_extensions": {
					"type": "array",
					"items": {"type": "string"},
					"description": "Optional file extensions to search (e.g. ['.go', '.py'])"
				}
			},
			"required": ["symbol"]
		}`),
	}
}

func (t *findRefsTool) Execute(_ context.Context, input json.RawMessage) (string, error) {
	var in findRefsInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	absTarget, err := filepath.Abs(t.targetPath)
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}

	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		realTarget = absTarget
	}

	extSet := make(map[string]bool)
	for _, ext := range in.FileExtensions {
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		extSet[ext] = true
	}

	type fileMatch struct {
		path  string
		count int
	}
	var matches []fileMatch

	filepath.Walk(absTarget, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}

		realPath, symErr := filepath.EvalSymlinks(path)
		if symErr != nil {
			return nil
		}
		if !strings.HasPrefix(realPath, realTarget+string(filepath.Separator)) && realPath != realTarget {
			return nil
		}

		if len(extSet) > 0 && !extSet[filepath.Ext(path)] {
			return nil
		}
		fi, statErr := os.Stat(realPath)
		if statErr != nil || fi.Size() > 1024*1024 {
			return nil
		}

		f, err := os.Open(realPath)
		if err != nil {
			return nil
		}
		defer f.Close()

		count := 0
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), in.Symbol) {
				count++
			}
		}

		if count > 0 {
			relPath, _ := filepath.Rel(absTarget, path)
			matches = append(matches, fileMatch{path: relPath, count: count})
		}
		return nil
	})

	if len(matches) == 0 {
		return fmt.Sprintf("No references to %q found.", in.Symbol), nil
	}

	var lines []string
	for _, m := range matches {
		lines = append(lines, fmt.Sprintf("  %s (%d references)", m.path, m.count))
	}
	return fmt.Sprintf("References to %q:\n%s", in.Symbol, strings.Join(lines, "\n")), nil
}
