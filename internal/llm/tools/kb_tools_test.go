package tools

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/opensecbench/thresher/internal/core"
)

type mockKBStore struct {
	name    string
	entries map[string]core.KBEntry
}

func (m *mockKBStore) Name() string { return m.name }

func (m *mockKBStore) Info(_ context.Context) (core.KBInfo, error) {
	return core.KBInfo{Name: m.name, EntryCount: len(m.entries)}, nil
}

func (m *mockKBStore) List(_ context.Context, q core.KBQuery) ([]core.KBEntryMeta, error) {
	var result []core.KBEntryMeta
	for _, e := range m.entries {
		if q.Prefix != "" && !strings.HasPrefix(e.ID, q.Prefix) {
			continue
		}
		result = append(result, e.KBEntryMeta)
		if q.Limit > 0 && len(result) >= q.Limit {
			break
		}
	}
	return result, nil
}

func (m *mockKBStore) Read(_ context.Context, id string) (core.KBEntry, error) {
	e, ok := m.entries[id]
	if !ok {
		return core.KBEntry{}, fmt.Errorf("entry %q not found", id)
	}
	return e, nil
}

func (m *mockKBStore) Search(_ context.Context, query string, opts core.KBSearchOpts) ([]core.KBEntry, error) {
	var result []core.KBEntry
	for _, e := range m.entries {
		if strings.Contains(e.Content, query) || strings.Contains(e.ID, query) {
			result = append(result, e)
			if opts.MaxResults > 0 && len(result) >= opts.MaxResults {
				break
			}
		}
	}
	return result, nil
}

func newTestKBStores() map[string]core.KBStore {
	return map[string]core.KBStore{
		"vuln-db": &mockKBStore{
			name: "vuln-db",
			entries: map[string]core.KBEntry{
				"sql-injection": {
					KBEntryMeta: core.KBEntryMeta{ID: "sql-injection", Title: "SQL Injection", Size: 500},
					Content:     "SQL injection occurs when untrusted input is used in SQL queries.",
				},
				"xss": {
					KBEntryMeta: core.KBEntryMeta{ID: "xss", Title: "Cross-Site Scripting", Size: 300},
					Content:     "XSS allows injection of scripts into web pages.",
				},
			},
		},
		"org-policy": &mockKBStore{
			name: "org-policy",
			entries: map[string]core.KBEntry{
				"waf-policy": {
					KBEntryMeta: core.KBEntryMeta{ID: "waf-policy", Title: "WAF Policy", Size: 200},
					Content:     "WAF mitigates SQL injection for external endpoints.",
				},
			},
		},
	}
}

// --- list_kb tests ---

func TestListKB_ListEntries(t *testing.T) {
	stores := newTestKBStores()
	tool := newListKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, listKBInput{Name: "vuln-db"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "sql-injection") || !strings.Contains(out, "xss") {
		t.Fatalf("expected both entries, got %q", out)
	}
	if !strings.Contains(out, "2 entries") {
		t.Fatalf("expected entry count, got %q", out)
	}
}

func TestListKB_WithPrefix(t *testing.T) {
	stores := newTestKBStores()
	tool := newListKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, listKBInput{Name: "vuln-db", Prefix: "sql"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "sql-injection") {
		t.Fatalf("expected sql-injection, got %q", out)
	}
	if strings.Contains(out, "xss") {
		t.Fatalf("xss should be filtered by prefix, got %q", out)
	}
}

func TestListKB_UnknownKB(t *testing.T) {
	stores := newTestKBStores()
	tool := newListKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, listKBInput{Name: "nonexistent"}))
	if err != nil {
		t.Fatalf("unknown KB should return string, not error: %v", err)
	}
	if !strings.Contains(out, "Unknown knowledge base") {
		t.Fatalf("expected unknown KB message, got %q", out)
	}
	// Should list available KBs
	if !strings.Contains(out, "vuln-db") || !strings.Contains(out, "org-policy") {
		t.Fatalf("expected available KBs listed, got %q", out)
	}
}

func TestListKB_DefinitionListsAvailable(t *testing.T) {
	stores := newTestKBStores()
	tool := newListKB(ToolContext{KBStores: stores})
	def := tool.Definition()
	if !strings.Contains(def.Description, "vuln-db") {
		t.Fatalf("definition should list available KBs, got %q", def.Description)
	}
}

// --- read_kb tests ---

func TestReadKB_ReadEntry(t *testing.T) {
	stores := newTestKBStores()
	tool := newReadKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, readKBInput{Name: "vuln-db", ID: "sql-injection"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "untrusted input") {
		t.Fatalf("expected content, got %q", out)
	}
}

func TestReadKB_EntryNotFound(t *testing.T) {
	stores := newTestKBStores()
	tool := newReadKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, readKBInput{Name: "vuln-db", ID: "nope"}))
	if err != nil {
		t.Fatalf("not found should return string, not error: %v", err)
	}
	if !strings.HasPrefix(out, "Error reading") {
		t.Fatalf("expected error message, got %q", out)
	}
}

func TestReadKB_UnknownKB(t *testing.T) {
	stores := newTestKBStores()
	tool := newReadKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, readKBInput{Name: "nope", ID: "any"}))
	if err != nil {
		t.Fatalf("unknown KB should return string, not error: %v", err)
	}
	if !strings.Contains(out, "Unknown knowledge base") {
		t.Fatalf("expected unknown KB message, got %q", out)
	}
}

// --- search_kb tests ---

func TestSearchKB_FindsMatches(t *testing.T) {
	stores := newTestKBStores()
	tool := newSearchKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, searchKBInput{Name: "vuln-db", Query: "injection"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "sql-injection") {
		t.Fatalf("expected sql-injection result, got %q", out)
	}
}

func TestSearchKB_NoResults(t *testing.T) {
	stores := newTestKBStores()
	tool := newSearchKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, searchKBInput{Name: "vuln-db", Query: "NOMATCH_xyz"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "No results") {
		t.Fatalf("expected no results message, got %q", out)
	}
}

func TestSearchKB_UnknownKB(t *testing.T) {
	stores := newTestKBStores()
	tool := newSearchKB(ToolContext{KBStores: stores})

	out, err := tool.Execute(context.Background(), toJSON(t, searchKBInput{Name: "nope", Query: "anything"}))
	if err != nil {
		t.Fatalf("unknown KB should return string, not error: %v", err)
	}
	if !strings.Contains(out, "Unknown knowledge base") {
		t.Fatalf("expected unknown KB message, got %q", out)
	}
}
