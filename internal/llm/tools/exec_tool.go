package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/opensecbench/thresher/internal/llm"
)

type ExecTool struct {
	name        string
	command     string
	description string
	schema      json.RawMessage
}

func NewExecTool(def llm.CustomToolDef) (*ExecTool, error) {
	if def.Name == "" {
		return nil, fmt.Errorf("custom tool name is required")
	}
	if def.Command == "" {
		return nil, fmt.Errorf("custom tool %q: command is required", def.Name)
	}

	var schema json.RawMessage
	if def.Parameters != nil {
		data, err := json.Marshal(def.Parameters)
		if err != nil {
			return nil, fmt.Errorf("custom tool %q: marshal parameters: %w", def.Name, err)
		}
		schema = data
	} else {
		schema = json.RawMessage(`{"type": "object"}`)
	}

	return &ExecTool{
		name:        def.Name,
		command:     def.Command,
		description: def.Description,
		schema:      schema,
	}, nil
}

func (t *ExecTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        t.name,
		Description: t.description,
		InputSchema: t.schema,
	}
}

func (t *ExecTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	cmd := exec.CommandContext(ctx, t.command)
	cmd.Stdin = bytes.NewReader(input)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return fmt.Sprintf("Error (exit %d): %s", exitErr.ExitCode(), stderr.String()), nil
		}
		return "", fmt.Errorf("exec tool %q: %w", t.name, err)
	}

	out := stdout.String()
	if len(out) > maxReadBytes {
		out = out[:maxReadBytes] + "\n... (truncated)"
	}
	return out, nil
}
