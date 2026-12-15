package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"

	"github.com/opensecbench/thresher/internal/llm"
)

type gitBlameTool struct {
	targetPath string
}

func newGitBlame(tctx ToolContext) Tool {
	return &gitBlameTool{targetPath: tctx.TargetPath}
}

type gitBlameInput struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
}

func (t *gitBlameTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "git_blame",
		Description: "Show who last modified each line of a file. Optionally restrict to a line range.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {
					"type": "string",
					"description": "File path relative to the project root"
				},
				"start_line": {
					"type": "integer",
					"description": "Starting line number (optional)"
				},
				"end_line": {
					"type": "integer",
					"description": "Ending line number (optional)"
				}
			},
			"required": ["path"]
		}`),
	}
}

func (t *gitBlameTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	var in gitBlameInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	if _, err := securePath(t.targetPath, in.Path); err != nil {
		return "", err
	}

	args := []string{"blame", "--date=short"}
	if in.StartLine > 0 && in.EndLine > 0 {
		args = append(args, "-L", strconv.Itoa(in.StartLine)+","+strconv.Itoa(in.EndLine))
	} else if in.StartLine > 0 {
		args = append(args, "-L", strconv.Itoa(in.StartLine)+",+20")
	}
	args = append(args, "--", in.Path)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = t.targetPath
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("Error: %s", stderr.String()), nil
	}

	out := stdout.String()
	if len(out) > maxReadBytes {
		out = out[:maxReadBytes] + "\n... (truncated)"
	}
	return out, nil
}
