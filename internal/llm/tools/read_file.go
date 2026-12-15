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

const maxReadBytes = 8 * 1024

type readFileTool struct {
	targetPath string
}

func newReadFile(tctx ToolContext) Tool {
	return &readFileTool{targetPath: tctx.TargetPath}
}

type readFileInput struct {
	Path string `json:"path"`
}

func (t *readFileTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "read_file",
		Description: "Read the contents of a file. The path is relative to the project root. Output is truncated to ~8KB.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {
					"type": "string",
					"description": "File path relative to the project root"
				}
			},
			"required": ["path"]
		}`),
	}
}

func (t *readFileTool) Execute(_ context.Context, input json.RawMessage) (string, error) {
	var in readFileInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	absPath, err := securePath(t.targetPath, in.Path)
	if err != nil {
		return "", err
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return fmt.Sprintf("Error: %v", err), nil
	}

	if len(data) > maxReadBytes {
		return string(data[:maxReadBytes]) + "\n... (truncated)", nil
	}
	return string(data), nil
}

func securePath(targetPath, relPath string) (string, error) {
	if filepath.IsAbs(relPath) {
		return "", fmt.Errorf("absolute paths are not allowed")
	}

	cleaned := filepath.Clean(relPath)
	if strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("path traversal is not allowed")
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}

	absPath := filepath.Join(absTarget, cleaned)

	realTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		realTarget = absTarget
	}

	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		realPath = absPath
	}

	if !strings.HasPrefix(realPath, realTarget+string(filepath.Separator)) && realPath != realTarget {
		return "", fmt.Errorf("path escapes target directory")
	}

	return realPath, nil
}
