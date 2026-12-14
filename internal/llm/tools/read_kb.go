package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
)

type readKBTool struct {
	stores map[string]core.KBStore
}

func newReadKB(tctx ToolContext) Tool {
	return &readKBTool{stores: tctx.KBStores}
}

type readKBInput struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

func (t *readKBTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "read_kb",
		Description: "Read a specific entry from a knowledge base by ID (from list_kb).",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"name": {
					"type": "string",
					"description": "Knowledge base name"
				},
				"id": {
					"type": "string",
					"description": "Entry ID from list_kb"
				}
			},
			"required": ["name", "id"]
		}`),
	}
}

func (t *readKBTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	var in readKBInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "", fmt.Errorf("parse input: %w", err)
	}

	store, ok := t.stores[in.Name]
	if !ok {
		available := make([]string, 0, len(t.stores))
		for name := range t.stores {
			available = append(available, name)
		}
		return fmt.Sprintf("Unknown knowledge base %q. Available: %s", in.Name, strings.Join(available, ", ")), nil
	}

	entry, err := store.Read(ctx, in.ID)
	if err != nil {
		return fmt.Sprintf("Error reading %s/%s: %v", in.Name, in.ID, err), nil
	}

	return entry.Content, nil
}
