package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
)

type listKBTool struct {
	stores map[string]core.KBStore
}

func newListKB(tctx ToolContext) Tool {
	return &listKBTool{stores: tctx.KBStores}
}

type listKBInput struct {
	Name   string `json:"name"`
	Prefix string `json:"prefix,omitempty"`
}

func (t *listKBTool) Definition() llm.ToolDef {
	names := make([]string, 0, len(t.stores))
	for name := range t.stores {
		names = append(names, name)
	}
	desc := fmt.Sprintf("List entries in a knowledge base. Available: %s", strings.Join(names, ", "))

	return llm.ToolDef{
		Name:        "list_kb",
		Description: desc,
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"name": {
					"type": "string",
					"description": "Knowledge base name"
				},
				"prefix": {
					"type": "string",
					"description": "Filter by path prefix (optional)"
				}
			},
			"required": ["name"]
		}`),
	}
}

func (t *listKBTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	var in listKBInput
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

	entries, err := store.List(ctx, core.KBQuery{Prefix: in.Prefix, Limit: 50})
	if err != nil {
		return fmt.Sprintf("Error listing %s: %v", in.Name, err), nil
	}

	if len(entries) == 0 {
		return fmt.Sprintf("No entries found in %s", in.Name), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s (%d entries):\n", in.Name, len(entries))
	for _, e := range entries {
		fmt.Fprintf(&b, "  %s (%d bytes)\n", e.ID, e.Size)
	}
	return b.String(), nil
}
