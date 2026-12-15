package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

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
	cmd.Env = filteredEnv()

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

var sensitiveEnvPrefixes = []string{
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_ACCESS_KEY_ID",
	"AWS_SESSION_TOKEN",
	"KUBECONFIG",
	"KUBERNETES_",
	"DOCKER_AUTH_CONFIG",
	"DOCKER_PASSWORD",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"GITLAB_TOKEN",
	"AZURE_",
	"GCP_",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"DATABASE_URL",
	"DB_PASSWORD",
	"NPM_TOKEN",
	"PYPI_TOKEN",
	"NUGET_API_KEY",
	"SECRET_",
	"TOKEN_",
	"_SECRET",
	"_TOKEN",
	"_KEY",
	"_PASSWORD",
	"_CREDENTIALS",
}

func filteredEnv() []string {
	var filtered []string
	for _, entry := range os.Environ() {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if isSensitiveEnvVar(upper) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func isSensitiveEnvVar(upper string) bool {
	for _, prefix := range sensitiveEnvPrefixes {
		if strings.HasPrefix(upper, prefix) || strings.HasSuffix(upper, prefix) {
			return true
		}
	}
	return false
}
