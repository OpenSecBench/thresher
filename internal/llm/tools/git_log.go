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

type gitLogTool struct {
	targetPath string
}

func newGitLog(tctx ToolContext) Tool {
	return &gitLogTool{targetPath: tctx.TargetPath}
}

type gitLogInput struct {
	Path       string `json:"path,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
}

func (t *gitLogTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "git_log",
		Description: "Show recent git commit history for a file or directory. Returns commit hash, author, date, and message.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"path": {
					"type": "string",
					"description": "File or directory path relative to the project root (empty for entire repo)"
				},
				"max_entries": {
					"type": "integer",
					"description": "Maximum number of commits to show (default 10)"
				}
			}
		}`),
	}
}

func (t *gitLogTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	var in gitLogInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	maxEntries := in.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 10
	}

	args := []string{
		"log",
		"--format=%h %an %ad %s",
		"--date=short",
		"-n", strconv.Itoa(maxEntries),
	}
	if in.Path != "" {
		if _, err := securePath(t.targetPath, in.Path); err != nil {
			return "", err
		}
		args = append(args, "--", in.Path)
	}

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = t.targetPath
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("Error: %s", stderr.String()), nil
	}

	out := stdout.String()
	if out == "" {
		return "No commits found.", nil
	}
	return out, nil
}
