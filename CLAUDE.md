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
- `internal/config/` — config loading and validation
- `internal/engine/` — orchestration (module runner, chunker, pipeline, cache)
- `internal/store/fs/` — filesystem store implementation
- `internal/protocol/` — module/chunker protocol types + NDJSON parser
- `internal/cli/` — cobra command definitions
- `internal/hook/` — hook execution
- `internal/git/` — git operations
- `internal/format/` — output formatters
- `pkg/protocol/` — public protocol types for Go module authors
- `examples/` — example modules, chunkers, configs

## Conventions

- `internal/core/` has zero dependencies on other internal packages
- Modules are exec-based: JSON stdin, NDJSON stdout, stderr for logs
- Store interface is in `internal/core/`; implementations are in `internal/store/`
- Config is YAML, loaded by `internal/config/`
- Use `context.Context` for cancellation throughout
- Errors should wrap with `fmt.Errorf("thing: %w", err)` for context
- Tests go next to the code they test (`foo_test.go` alongside `foo.go`)
