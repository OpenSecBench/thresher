package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/opensecbench/thresher/internal/core"
	"github.com/opensecbench/thresher/internal/llm"
)

type Tool interface {
	Definition() llm.ToolDef
	Execute(ctx context.Context, input json.RawMessage) (string, error)
}

var builtinFactories = map[string]func(cfg ToolContext) Tool{}

func registerBuiltin(name string, factory func(cfg ToolContext) Tool) {
	builtinFactories[name] = factory
}

type ToolContext struct {
	TargetPath string
	Findings   []FindingRef
	KBStores   map[string]core.KBStore
}

type FindingRef struct {
	ID          string
	Title       string
	Severity    string
	Source      string
	Description string
	File        string
	Line        int
}

func NewBuiltin(name string, tctx ToolContext) (Tool, error) {
	factory, ok := builtinFactories[name]
	if !ok {
		return nil, fmt.Errorf("unknown builtin tool: %q", name)
	}
	return factory(tctx), nil
}

func AvailableBuiltins() []string {
	names := make([]string, 0, len(builtinFactories))
	for name := range builtinFactories {
		names = append(names, name)
	}
	return names
}

func init() {
	registerBuiltin("read_file", newReadFile)
	registerBuiltin("search", newSearch)
	registerBuiltin("list_files", newListFiles)
	registerBuiltin("git_log", newGitLog)
	registerBuiltin("git_blame", newGitBlame)
	registerBuiltin("find_references", newFindReferences)
	registerBuiltin("read_finding", newReadFinding)
	registerBuiltin("list_kb", newListKB)
	registerBuiltin("read_kb", newReadKB)
	registerBuiltin("search_kb", newSearchKB)
}
