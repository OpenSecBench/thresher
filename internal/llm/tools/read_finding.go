package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/opensecbench/thresher/internal/llm"
)

type readFindingTool struct {
	findings map[string]FindingRef
}

func newReadFinding(tctx ToolContext) Tool {
	fm := make(map[string]FindingRef, len(tctx.Findings))
	for _, f := range tctx.Findings {
		fm[f.ID] = f
	}
	return &readFindingTool{findings: fm}
}

type readFindingInput struct {
	FindingID string `json:"finding_id"`
}

func (t *readFindingTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "read_finding",
		Description: "Read the details of an upstream finding by its ID.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"finding_id": {
					"type": "string",
					"description": "The ID of the finding to read"
				}
			},
			"required": ["finding_id"]
		}`),
	}
}

func (t *readFindingTool) Execute(_ context.Context, input json.RawMessage) (string, error) {
	var in readFindingInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	f, ok := t.findings[in.FindingID]
	if !ok {
		return fmt.Sprintf("Finding %q not found.", in.FindingID), nil
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("ID: %s", f.ID))
	parts = append(parts, fmt.Sprintf("Title: %s", f.Title))
	parts = append(parts, fmt.Sprintf("Severity: %s", f.Severity))
	parts = append(parts, fmt.Sprintf("Source: %s", f.Source))
	if f.File != "" {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		parts = append(parts, fmt.Sprintf("Location: %s", loc))
	}
	if f.Description != "" {
		parts = append(parts, fmt.Sprintf("Description: %s", f.Description))
	}

	return strings.Join(parts, "\n"), nil
}
