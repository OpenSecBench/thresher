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

const defaultMaxResults = 20

type searchTool struct {
	targetPath string
}

func newSearch(tctx ToolContext) Tool {
	return &searchTool{targetPath: tctx.TargetPath}
}

type searchInput struct {
	Pattern    string `json:"pattern"`
	PathGlob   string `json:"path_glob,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
}

func (t *searchTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "search",
		Description: "Search for a text pattern across files in the project. Returns matching lines with file paths and line numbers.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"pattern": {
					"type": "string",
					"description": "Text pattern to search for (case-sensitive substring match)"
				},
				"path_glob": {
					"type": "string",
					"description": "Optional glob pattern to filter files (e.g. '*.go', 'handlers/*.go')"
				},
				"max_results": {
					"type": "integer",
					"description": "Maximum number of matching lines to return (default 20)"
				}
			},
			"required": ["pattern"]
		}`),
	}
}

func (t *searchTool) Execute(_ context.Context, input json.RawMessage) (string, error) {
	var in searchInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	maxResults := in.MaxResults
	if maxResults <= 0 {
		maxResults = defaultMaxResults
	}

	absTarget, err := filepath.Abs(t.targetPath)
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}

	var results []string
	truncated := false

	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		realTarget = absTarget
	}

	walkErr := filepath.Walk(absTarget, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if len(results) >= maxResults {
			truncated = true
			return filepath.SkipAll
		}

		realPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil
		}
		if !strings.HasPrefix(realPath, realTarget+string(filepath.Separator)) && realPath != realTarget {
			return nil
		}

		relPath, _ := filepath.Rel(absTarget, path)

		if in.PathGlob != "" {
			matched, _ := filepath.Match(in.PathGlob, filepath.Base(path))
			if !matched {
				matchedRel, _ := filepath.Match(in.PathGlob, relPath)
				if !matchedRel {
					return nil
				}
			}
		}

		fi, err := os.Stat(realPath)
		if err != nil || fi.Size() > 1024*1024 {
			return nil
		}

		f, err := os.Open(realPath)
		if err != nil {
			return nil
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			if strings.Contains(line, in.Pattern) {
				results = append(results, fmt.Sprintf("%s:%d: %s", relPath, lineNum, line))
				if len(results) >= maxResults {
					truncated = true
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	if walkErr != nil {
		return fmt.Sprintf("Error walking files: %v", walkErr), nil
	}

	if len(results) == 0 {
		return "No matches found.", nil
	}

	out := strings.Join(results, "\n")
	if truncated {
		out += fmt.Sprintf("\n... (truncated at %d results)", maxResults)
	}
	return out, nil
}
