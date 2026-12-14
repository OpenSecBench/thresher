package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
)

type searchKBTool struct {
	stores map[string]core.KBStore
}

func newSearchKB(tctx ToolContext) Tool {
	return &searchKBTool{stores: tctx.KBStores}
}

type searchKBInput struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

func (t *searchKBTool) Definition() llm.ToolDef {
	return llm.ToolDef{
		Name:        "search_kb",
		Description: "Search a knowledge base for relevant entries. Returns matching entries with context lines.",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"name": {
					"type": "string",
					"description": "Knowledge base name"
				},
				"query": {
					"type": "string",
					"description": "Search query"
				}
			},
			"required": ["name", "query"]
		}`),
	}
}

func (t *searchKBTool) Execute(ctx context.Context, input json.RawMessage) (string, error) {
	var in searchKBInput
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

	results, err := store.Search(ctx, in.Query, core.KBSearchOpts{MaxResults: 10})
	if err != nil {
		return fmt.Sprintf("Error searching %s: %v", in.Name, err), nil
	}

	if len(results) == 0 {
		return fmt.Sprintf("No results for %q in %s", in.Query, in.Name), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d results for %q in %s:\n\n", len(results), in.Query, in.Name)
	for _, r := range results {
		fmt.Fprintf(&b, "--- %s ---\n%s\n\n", r.ID, r.Content)
	}
	return b.String(), nil
}
