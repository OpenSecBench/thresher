# Thresher

Go CLI tool for modular repo analysis. Module path: `github.com/opensecbench/thresher`

## Build & Test

```bash
make build        # builds to bin/thresher
make test         # go test ./...
make lint         # go vet ./...
make clean        # remove bin/
```

## Project Structure

- `cmd/thresher/` — entrypoint
- `internal/core/` — core types (zero internal deps, everything depends on this)
- `internal/config/` — config loading, validation, global+project merge
- `internal/context/` — run context (mode, trigger, metadata)
- `internal/engine/` — orchestration (chunker, exec runner, LLM runner, pipeline, cache)
- `internal/executor/` — DAG executor with GateFunc budget enforcement and parallel fan-out
- `internal/store/fs/` — filesystem store (registry, baselines, snapshots)
- `internal/protocol/` — module/chunker protocol types + NDJSON parser (10MB line cap)
- `internal/cli/` — cobra command definitions
- `internal/hook/` — hook execution (command + webhook, with sensitive data redaction)
- `internal/git/` — git operations
- `internal/github/` — GitHub integration
- `internal/format/` — output formatters (SARIF, JSON, CSV)
- `internal/kb/` — knowledge base interface + filesystem backend
- `internal/llm/` — LLM provider abstraction, prompt builder, registry
- `internal/llm/anthropic/` — Anthropic Messages API (prompt caching, tool use)
- `internal/llm/openai/` — OpenAI Chat Completions
- `internal/llm/bedrock/` — AWS Bedrock
- `internal/llm/ollama/` — Ollama local models
- `internal/llm/tools/` — built-in agent tools (read_file, search, list_files, git_log, git_blame, find_refs, read_finding, KB tools, exec custom tools)
- `pkg/protocol/` — public protocol types for Go module authors
- `examples/` — example modules, chunkers, configs

## Conventions

- `internal/core/` has zero dependencies on other internal packages
- Two module types: `type: llm` (native, thresher owns the LLM call) and exec-based (JSON stdin, NDJSON stdout)
- LLM modules use providers configured in the `providers:` block; API keys are always env var names (`api_key_env:`), never inline
- LLM prompt config: `system`/`system_file` for system message, `user`/`user_file` for user message; both support Go `text/template` with `{{template "path/to/include.md"}}` for composable prompts
- Built-in tools in `internal/llm/tools/` are read-only, scoped to target directory, with symlink boundary enforcement
- Store interface is in `internal/core/`; implementations are in `internal/store/`
- Config is YAML, loaded by `internal/config/` (global config merges under project config)
- Targets can come from CLI args, `--glob`, or the config file; CLI targets override config targets
- Use `context.Context` for cancellation throughout
- Errors should wrap with `fmt.Errorf("thing: %w", err)` for context
- Tests go next to the code they test (`foo_test.go` alongside `foo.go`)
- All file access on user-controlled paths must use `filepath.EvalSymlinks` + boundary check
- GitHub Actions are pinned to commit SHAs, not mutable version tags
