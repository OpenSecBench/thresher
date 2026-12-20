# Thresher

A pipeline orchestrator that breaks targets into chunks and runs modules against them — scripts, external tools, LLM agents, or anything that reads JSON and writes results. Thresher handles the chunking, content-hash caching, finding lifecycle, and cross-module consolidation. You define what to run and how to decompose the work.

Its primary use case is security analysis: run SAST, SCA, and secret scanners alongside LLM-based code review in a single pipeline, then consolidate the results. See [chaff](https://github.com/opensecbench/chaff) for a drop-in security analysis kit built on thresher.


## Install

**From source:**

```bash
go install github.com/opensecbench/thresher/cmd/thresher@latest
```

**From release binaries:**

Download from [Releases](https://github.com/opensecbench/thresher/releases) — binaries are available for Linux and macOS (amd64/arm64).

## Quick Start

```bash
# Initialize a config in your repo
thresher init

# Run all configured modules
thresher scan

# View findings
thresher findings

# View artifacts
thresher artifacts
```

## Configuration

Thresher is configured via `thresher.yaml` in your project root.

**Minimal:**

```yaml
target:
  path: .

modules:
  - name: grep-todo
    command: ./modules/grep-todo.sh
```

**Full example:**

```yaml
target:
  path: .
  name: my-project

store:
  path: .thresher
  retention:
    snapshots: 10

chunking:
  strategy: by-directory    # whole, by-directory, or exec-based custom

cache:
  enabled: true
  file_patterns: ["**/*.go", "**/*.py"]

modules:
  - name: grep-todo
    command: ./modules/grep-todo.sh
    timeout: 1m
    scope: target           # target or chunk

  - name: deep-analysis
    command: ./modules/analyze.sh
    scope: chunk            # target or chunk
    cache: true             # per-module cache control (default: true)
    sensitivity: high       # artifacts are treated as sensitive
    inputs: [grep-todo]     # receives grep-todo's artifacts as input

pipelines:
  - name: quick
    modules: [grep-todo]

hooks:
  - name: notify
    on: [finding.new]
    command: "jq -c '{severity: .data.severity}'"

  - name: webhook
    on: [scan.completed]
    url: "https://example.com/hooks/thresher"
```

### Providers

LLM providers are configured once and referenced by name from modules. API keys are always env var names — never put keys in config files.

```yaml
providers:
  claude:
    type: anthropic
    model: claude-sonnet-4-20250514
    api_key_env: ANTHROPIC_API_KEY

  gpt4:
    type: openai
    model: gpt-4o
    api_key_env: OPENAI_API_KEY

  local:
    type: ollama
    model: llama3.2:8b
    endpoint: http://localhost:11434
```

Provider types: `anthropic`, `openai` (also covers openai-compatible APIs via `endpoint`), `ollama`, `bedrock`.

**Provider options:**

| Field | Description |
|-------|-------------|
| `type` | Provider type: `anthropic`, `openai`, `ollama`, `bedrock` |
| `model` | Model name (required) |
| `api_key_env` | Env var name containing the API key (required for anthropic/openai) |
| `endpoint` | Custom API endpoint URL. Use for openai-compatible servers (llama-server, vLLM) |
| `allow_local` | Set `true` to allow `endpoint` to target localhost/private IPs (auto-set for ollama) |
| `region` | AWS region (bedrock only) |
| `aws_profile` | AWS profile name (bedrock only) |
| `temperature` | Sampling temperature (0 = deterministic). Pointer — omit to use provider default |
| `seed` | Random seed for reproducible output (openai, ollama only) |
| `top_p` | Nucleus sampling parameter |

**Reproducible runs:** Set `temperature: 0` and `seed: 0` for near-deterministic output (~90% content-identical across runs). Cross-session non-determinism with local models is typically from the inference server's KV cache, not thresher.

```yaml
providers:
  deterministic:
    type: openai
    model: gpt-4o
    api_key_env: OPENAI_API_KEY
    temperature: 0
    seed: 0

  local-llama:
    type: openai
    model: qwen3-32b
    endpoint: http://localhost:8080/v1
    allow_local: true
    temperature: 0
    seed: 0
```

### Native LLM Modules

Native `type: llm` modules let thresher own the full LLM experience — provider, prompt, tools, agent loop, caching, and budget.

**Simple mode** (no tools) — single prompt, structured response:

```yaml
modules:
  - name: quick-review
    type: llm
    provider: claude
    scope: chunk
    prompt:
      system: "Review this code for security issues."
      focus: [injection, auth-bypass]
    budget:
      max_cost_usd: 2.00
```

**Agent mode** (with tools) — multi-turn investigation loop:

```yaml
modules:
  - name: deep-review
    type: llm
    provider: claude
    scope: chunk
    prompt:
      system_file: prompts/deep-review.md
      focus: [injection, auth-bypass, data-flow]
    tools:
      builtins: [read_file, search, list_files, git_log, git_blame]
    agent:
      max_turns: 15
      context_management: truncate
    budget:
      max_cost_usd: 20.00
```

**JSON output mode** — for providers that support JSON schema output but not tool calls (Ollama, local models via llama-server):

```yaml
modules:
  - name: local-review
    type: llm
    provider: local-llama
    scope: chunk
    output_format: json
    prompt:
      system: "Review this code for security issues."
    budget:
      max_output_tokens: 4096
```

Built-in tools are read-only and scoped to the target directory. Custom exec-based tools can be added via `tools.custom`.

**Agent configuration:**

| Field | Description | Default |
|-------|-------------|---------|
| `max_turns` | Maximum tool-call rounds before forced report | 10 |
| `context_management` | `truncate` or `summarize` | `truncate` |
| `max_context_tokens` | Drop oldest messages when context exceeds this | (unlimited) |

**Local model recommendations:**

Use **simple mode** (no tools) for local models. Benchmarking across 6 models (4B–35B) showed agent mode scores below single-shot for every local model tested — local models use all turns on tool calls and rarely produce findings.

```yaml
providers:
  local:
    type: openai
    model: qwen3-32b
    endpoint: http://localhost:8080/v1
    allow_local: true
    temperature: 0
    seed: 0

modules:
  - name: local-review
    type: llm
    provider: local
    scope: chunk
    output_format: json
    prompt:
      system_file: prompts/security-review.md
      focus: [injection, auth-bypass, xss]
    budget:
      max_output_tokens: 4096
```

Prompts support Go `text/template` with access to target, chunk, upstream findings, tags, and run context. Use `system_file` to keep prompts in separate files — templates can include other `.md` files from the same directory tree with `{{template "core/preamble.md"}}`. Both system and user messages are configurable:

```yaml
prompt:
  system_file: prompts/security/system.md
  user: "You have {{len .Findings}} upstream findings to review."
  focus: [injection, auth-bypass]
```

### Multi-Target

Scan multiple repositories in one run. Targets can come from the config file, CLI arguments, or a glob pattern:

```bash
# Positional arguments
thresher scan full ./repo-a ./repo-b

# Shell glob expansion
thresher scan full /repos/*

# --glob flag (useful in scripts where you don't want shell expansion)
thresher scan full --glob "/repos/*"

# Parallel with concurrency control
thresher scan full --glob "/repos/*" --concurrency 8
```

CLI targets override the config file's `target:` section, so the config defines *how* to scan and the CLI defines *what* to scan:

```bash
# Use a shared config against any repo
thresher scan full --config ~/analysis-kit/configs/default.yaml /path/to/repo
```

Targets can also be listed in the config file:

```yaml
targets:
  - path: ./repo-a
    name: frontend
  - path: ./repo-b
    name: backend
```

## Writing Exec Modules

Exec modules are executables that read JSON from stdin and write NDJSON to stdout. Any language works — shell scripts, Python, Go binaries, etc. For LLM-based analysis, prefer native `type: llm` modules (see above) — exec modules are the escape hatch for tools that don't fit the native model.

**Input** (JSON on stdin):

```json
{
  "version": "1",
  "target": {"name": "my-repo", "path": "/path/to/repo"},
  "chunk": {"name": "src/api", "files": ["src/api/handler.go"]},
  "artifacts_dir": "/path/to/.thresher",
  "input_artifacts": [],
  "config": {}
}
```

**Output** (NDJSON on stdout):

```jsonl
{"type":"status","message":"Starting analysis..."}
{"type":"finding","finding":{"rule_id":"sql-injection","severity":"high","title":"SQL injection in query builder","location":{"file":"db/query.go","start_line":42}}}
{"type":"artifact","artifact":{"kind":"json","inline":true,"content":"{\"report\":\"data\"}"}}
{"type":"usage","usage":{"input_tokens":1500,"output_tokens":300,"cost":0.005,"model":"claude-sonnet-4-20250514"}}
{"type":"summary","total_findings":1}
```

**Message types:**

| Type | Purpose |
|------|---------|
| `status` | Progress log messages |
| `progress` | Numeric progress (`current`/`total`) |
| `finding` | An analysis finding with severity, location, and details |
| `artifact` | A generated artifact (inline JSON or file path) |
| `usage` | Token/cost reporting for LLM-based modules |
| `summary` | End-of-run summary |

**Exit codes:** 0 = success, 1 = failure (findings still stored), ≥ 2 = error.

**Severity levels:** `critical`, `high`, `medium`, `low`, `info`.

For the full protocol specification — including caching, pipelines,
artifact passing, and worked examples — see
[docs/MODULE-PROTOCOL.md](docs/MODULE-PROTOCOL.md).

### Example Module

```bash
#!/bin/bash
set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

grep -rn 'TODO\|FIXME' "$TARGET_PATH" --include='*.go' 2>/dev/null | while IFS=: read -r file line content; do
  rel="${file#$TARGET_PATH/}"
  cat <<JSON
{"type":"finding","finding":{"rule_id":"todo","severity":"info","title":"TODO comment","location":{"file":"$rel","start_line":$line}}}
JSON
done
```

### Knowledge Base

LLM modules can reference a knowledge base for additional context during analysis:

```yaml
knowledge:
  - name: security-policies
    path: ./docs/security
    description: "Internal security policies and coding standards"
```

KB entries are available to agent-mode LLM modules via built-in tools (`list_kb`, `read_kb`, `search_kb`).

## Chunking

Chunking controls how repositories are decomposed before modules run. Per-chunk modules execute once per chunk; target-scoped modules see the whole repo.

| Strategy | Behavior |
|----------|----------|
| `whole` (default) | Entire repo as one chunk |
| `by-directory` | One chunk per top-level directory |
| Custom exec | Your own chunker binary via `command:` |

Chunk-level caching means only changed chunks are re-analyzed. Unchanged chunks carry forward their previous findings and artifacts.

## Caching

Two layers:

- **Coarse-grained**: For target-scoped modules. Skips the entire module if no tracked files changed since last run.
- **Per-chunk**: For chunk-scoped modules. Content-hash per chunk — only re-runs chunks whose files changed. Findings and artifacts from unchanged chunks are carried forward.

### Scope + Cache Matrix

| `scope` | `cache` | Behavior | Use case |
|---------|---------|----------|----------|
| `chunk` | `true` (default) | Only re-analyze changed chunks | LLM security review — token savings |
| `chunk` | `false` | Re-analyze all chunks every run | LLM review when you want fresh analysis |
| `target` | `true` (default) | Skip module if no files changed | SAST tools (semgrep, gosec) |
| `target` | `false` | Always re-run on full target | SCA, secrets detection, tools with external state |

The default for all modules is `scope: chunk` with `cache: true`. Override per module:

```yaml
modules:
  - name: semgrep
    command: modules/semgrep.sh
    scope: target         # runs on whole repo, not per chunk
    cache: true           # skip if no files changed

  - name: trivy
    command: modules/trivy.sh
    scope: target
    cache: false          # always re-run (dependency DB updates externally)

  - name: llm-review
    type: llm
    provider: claude
    scope: chunk          # per-chunk analysis
    # cache: true is the default — unchanged chunks carry forward
```

Use `--force` to bypass all caching.

## Hooks

Hooks fire on events during and after scans:

```yaml
hooks:
  - name: slack-notify
    on: [finding.new]
    command: ./hooks/notify.sh      # receives event JSON on stdin

  - name: webhook
    on: [scan.completed]
    url: https://example.com/hook   # POST with event JSON body
    timeout: 10s
```

Events: `scan.completed`, `finding.new`, `finding.fixed`, `finding.absent`.

- `finding.fixed` — a scan module re-analyzed the code and the finding is gone.
- `finding.absent` — an imported file (SARIF/JSON) no longer includes the finding. Lower confidence than `fixed`; could be a rule change or tool version difference rather than a code fix.

Webhooks support retries with linear backoff (configurable `retries` field, default 2). Retries on 5xx and 429; immediate failure on other 4xx.

Modules marked `sensitivity: high` have their event data redacted in hook payloads.

## CLI Commands

| Command | Description |
|---------|-------------|
| `thresher init` | Create a starter `thresher.yaml` |
| `thresher scan` | Run all modules (or `--module`, `scan <pipeline>`) |
| `thresher findings` | List findings (`--status open\|fixed\|absent\|all`, `--severity`, `--module`) |
| `thresher artifacts` | List stored artifacts |
| `thresher snapshots` | List analysis snapshots |
| `thresher manifest` | Generate a compact manifest from latest snapshot |
| `thresher events` | List recorded events |
| `thresher chunks` | Show how the target decomposes into chunks |
| `thresher import` | Import external results (SARIF, JSON) |
| `thresher export` | Export findings to a file (`-o file.json\|.sarif\|.csv`) |
| `thresher findings diff` | Compare findings between snapshots (`--format text\|json`) |
| `thresher gc` | Clean up old snapshots (`--keep`, `--dry-run`) |
| `thresher config show` | Print resolved configuration |
| `thresher config validate` | Validate configuration |
| `thresher status` | Show target and store status |
| `thresher completion` | Generate shell completions (bash, zsh, fish) |

## Import and Export

**Import** findings from external tools (SARIF or JSON):

```bash
thresher import --source semgrep --kind sarif results.sarif
thresher import --source custom-tool --kind json findings.json
```

JSON import accepts a bare array of findings or `{"findings": [...]}`. Both SARIF and JSON imports extract findings into the store; other formats are stored as artifacts only.

Import is idempotent and safe to run repeatedly (e.g., on every CI build). Re-importing the same file is a no-op. When findings change between imports:

- **New findings** are tracked with `finding.new` hooks.
- **Disappeared findings** are marked `absent` (not `fixed`) with `finding.absent` hooks — the tool stopped reporting them, but the reason is unknown.
- **FirstSeen** timestamps are preserved across re-imports.

**Export** findings to a file (format auto-detected from extension):

```bash
thresher export -o findings.json                    # JSON
thresher export -o results.sarif                    # SARIF 2.1.0
thresher export -o report.csv                       # CSV
thresher export -o findings.json --severity high    # filtered
thresher export -o findings.json --status all       # include fixed/absent
```

## Development

```bash
make build          # build to bin/thresher
make test           # go test ./...
make lint           # go vet ./...
make release        # cross-compile linux/darwin amd64/arm64
```

## License

See [LICENSE](LICENSE) for details.
