package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/opensecbench/thresher/internal/llm"
)

type listFilesTool struct {
	targetPath string
}

func newListFiles(tctx ToolContext) Tool {
	return &listFilesTool{targetPath: tctx.TargetPath}
}

type listFilesInput struct {
	Path string `json:"path"`
}

func (t *listFilesTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "list_files",
		Description: "List files and directories at the given path. Shows file sizes. The path is relative to the project root.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {
					"type": "string",
					"description": "Directory path relative to the project root (empty or '.' for root)"
				}
			}
		}`),
	}
}

func (t *listFilesTool) Execute(_ context.Context, input json.RawMessage) (string, error) {
	var in listFilesInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	dirPath := in.Path
	if dirPath == "" {
		dirPath = "."
	}

	absPath, err := securePath(t.targetPath, dirPath)
	if err != nil {
		return "", err
	}

	entries, err := os.ReadDir(absPath)
	if err != nil {
		return fmt.Sprintf("Error: %v", err), nil
	}

	var lines []string
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if entry.IsDir() {
			lines = append(lines, fmt.Sprintf("  %s/", entry.Name()))
		} else {
			lines = append(lines, fmt.Sprintf("  %s (%s)", entry.Name(), formatSize(info.Size())))
		}
	}

	if len(lines) == 0 {
		return "Empty directory.", nil
	}

	relPath, _ := filepath.Rel(t.targetPath, absPath)
	if relPath == "." {
		relPath = "/"
	}
	return fmt.Sprintf("%s:\n%s", relPath, strings.Join(lines, "\n")), nil
}

func formatSize(bytes int64) string {
	switch {
	case bytes >= 1024*1024:
		return fmt.Sprintf("%.1fMB", float64(bytes)/(1024*1024))
	case bytes >= 1024:
		return fmt.Sprintf("%.1fKB", float64(bytes)/1024)
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}
