# Module Protocol

A thresher module is any executable that reads JSON from stdin and writes
NDJSON (newline-delimited JSON) to stdout. Shell scripts, Python, Go
binaries, containers — anything that speaks this protocol works.

Thresher invokes the module's command, pipes input as JSON on stdin,
collects NDJSON output from stdout, and reads stderr as the module's
log. The module runs with the same permissions as the user running
`thresher scan`.

## Quick Start

A minimal module in bash:

```bash
#!/bin/bash
set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

grep -rn 'TODO' "$TARGET_PATH" --include='*.go' 2>/dev/null | while IFS=: read -r file line content; do
  rel="${file#$TARGET_PATH/}"
  snippet=$(echo "$content" | sed 's/"/\\"/g' | head -c 200)
  cat <<JSON
{"type":"finding","finding":{"rule_id":"todo","severity":"info","title":"TODO comment","location":{"file":"$rel","start_line":$line,"snippet":"$snippet"}}}
JSON
done
```

Register it in `thresher.yaml`:

```yaml
modules:
  - name: grep-todo
    command: ./modules/grep-todo.sh
    scope: target
```

Run it: `thresher scan -m grep-todo`

## Input

Thresher sends a single JSON object to the module's stdin. The module
should read all of stdin before starting work.

```json
{
  "version": "1",
  "target": {
    "kind": "repo",
    "name": "my-project",
    "path": "/absolute/path/to/repo",
    "ref": "abc123def456",
    "remote": "https://github.com/org/repo.git",
    "metadata": {}
  },
  "chunk": {
    "name": "src/api",
    "files": ["src/api/handler.go", "src/api/routes.go"],
    "hash": "sha256:...",
    "metadata": {}
  },
  "config": {
    "rules": "default",
    "threshold": 5
  },
  "artifacts_dir": "/absolute/path/to/.thresher",
  "input_artifacts": [
    {
      "id": "abc123",
      "kind": "sarif",
      "source": "gosec",
      "path": "/absolute/path/to/.thresher/artifacts/...",
      "created_at": "2026-01-15T10:30:00Z",
      "tags": {}
    }
  ],
  "previous_artifacts": [],
  "cache": {
    "changed_files": ["src/api/handler.go"],
    "all_changed": false
  }
}
```

### Input Fields

| Field | Type | Always present | Description |
|-------|------|:-:|-------------|
| `version` | string | yes | Protocol version. Currently `"1"`. |
| `target` | object | yes | The analysis target. |
| `target.kind` | string | yes | `"repo"`, `"directory"`, or `"org"`. |
| `target.name` | string | yes | Human-readable target name. |
| `target.path` | string | yes | Absolute filesystem path to the target. |
| `target.ref` | string | no | Git commit hash, if the target is a repo. |
| `target.remote` | string | no | Git remote URL, if available. |
| `target.metadata` | object | no | Arbitrary key-value pairs from config. |
| `chunk` | object | no | Present only for chunk-scoped modules. |
| `chunk.name` | string | yes* | Chunk identifier (e.g., directory name). |
| `chunk.files` | string[] | yes* | Absolute paths to files in this chunk. |
| `chunk.hash` | string | yes* | Content hash of the chunk's files. |
| `chunk.metadata` | object | no | Arbitrary key-value pairs. |
| `config` | object | no | Module-specific config from `thresher.yaml`. |
| `artifacts_dir` | string | yes | Absolute path to the `.thresher` store. |
| `input_artifacts` | array | no | Artifacts from upstream modules (see Pipelines). |
| `previous_artifacts` | array | no | This module's artifacts from the previous run. |
| `cache` | object | no | Cache information for the current run. |
| `cache.changed_files` | string[] | no | Files that changed since the last run. |
| `cache.all_changed` | bool | yes* | `true` if all files should be treated as changed. |

\* Present when parent object is present.

### Target-Scoped vs Chunk-Scoped

Modules declare their scope in `thresher.yaml`:

```yaml
modules:
  - name: gosec
    command: ./modules/gosec-sarif.sh
    scope: target    # runs once on the whole repo
  - name: llm-review
    command: ./modules/llm-review.sh
    scope: chunk     # runs once per chunk
```

- **`scope: target`** (default): The module receives the full target.
  `chunk` is null. The module scans everything under `target.path`.
- **`scope: chunk`**: The module is invoked once per chunk. `chunk`
  is populated with the chunk name, file list, and content hash.
  Only process files listed in `chunk.files`.

Chunk-scoped modules benefit from per-chunk caching — if a chunk's
content hash hasn't changed, thresher skips the module for that chunk
and carries forward the previous results.

### Config Passthrough

The `config` field passes module-specific configuration from
`thresher.yaml` through to the module unchanged:

```yaml
modules:
  - name: semgrep
    command: ./modules/semgrep.sh
    config:
      ruleset: "p/security-audit"
      severity_threshold: "warning"
```

The module receives `{"config": {"ruleset": "p/security-audit", "severity_threshold": "warning"}}`.

### Cache Information

The `cache` field tells the module what changed since its last run:

- `all_changed: true` — treat everything as changed (first run, or
  `--force` was used).
- `all_changed: false` with `changed_files` — only these files changed.
  The module can use this to optimize its work (e.g., only scan changed
  files), but it's not required to — scanning everything is always correct.

## Output

The module writes NDJSON (one JSON object per line) to stdout. Each
line must be a complete, valid JSON object. Lines are processed in
order as they're written — the module doesn't need to buffer.

Stderr is captured as the module's log and stored in the scan result.
Use stderr for human-readable progress and debugging output.

### Message Types

#### `finding` — Report an analysis finding

```json
{"type":"finding","finding":{"rule_id":"sql-injection","severity":"high","title":"SQL injection in query builder","description":"User input concatenated into SQL query without parameterization.","location":{"file":"db/query.go","start_line":42,"end_line":42,"snippet":"query := fmt.Sprintf(\"SELECT * FROM users WHERE id = '%s'\", input)"},"metadata":{"cwe":"CWE-89","confidence":"high"}}}
```

| Field | Type | Required | Description |
|-------|------|:-:|-------------|
| `rule_id` | string | yes | Stable identifier for the rule that triggered. |
| `severity` | string | yes | `"critical"`, `"high"`, `"medium"`, `"low"`, or `"info"`. |
| `title` | string | yes | Short description of the finding. |
| `description` | string | no | Detailed explanation. |
| `location.file` | string | yes | File path relative to the target root. |
| `location.start_line` | int | no | 1-indexed line number. |
| `location.end_line` | int | no | End line (same as start for single-line findings). |
| `location.snippet` | string | no | Source code at the finding location (max 200 chars). |
| `metadata` | object | no | Arbitrary key-value pairs (CWE, confidence, etc.). |

**Finding identity**: Thresher computes a finding's ID from
`sha256(rule_id + location.file + location.start_line + target.name)`.
Two findings with the same rule at the same location are the same
finding. This drives reconciliation — when a previously-seen finding
disappears from a scan, thresher marks it as fixed.

#### `artifact` — Emit a generated file

```json
{"type":"artifact","artifact":{"kind":"sarif","inline":true,"content":"{...}"}}
{"type":"artifact","artifact":{"kind":"json","path":"report.json","tags":{"format":"custom"}}}
```

| Field | Type | Required | Description |
|-------|------|:-:|-------------|
| `kind` | string | yes | Artifact type (`"sarif"`, `"json"`, `"csv"`, etc.). |
| `inline` | bool | no | If `true`, `content` holds the artifact data. |
| `content` | string | no | Artifact content (when `inline: true`). |
| `path` | string | no | Path to artifact file (when `inline: false`). Must be under `target.path`. |
| `tags` | object | no | Arbitrary key-value metadata. |

Use `inline: true` for small artifacts (< 1MB). Use `path` for larger
files — write the file to disk under the target directory, then
reference its path. The path must not escape the target directory.

#### `status` — Log a progress message

```json
{"type":"status","message":"Scanning 42 files..."}
```

Informational. Logged but not stored.

#### `progress` — Numeric progress

```json
{"type":"progress","current":15,"total":42}
```

For progress bars and ETAs. `current` and `total` are integers.

#### `usage` — Token and cost reporting

```json
{"type":"usage","usage":{"input_tokens":1500,"output_tokens":300,"total_tokens":1800,"cost":0.005,"model":"claude-sonnet-4-20250514"}}
```

For LLM-based modules. All fields are optional. Multiple `usage`
messages are summed across the run.

| Field | Type | Description |
|-------|------|-------------|
| `input_tokens` | int | Tokens sent to the model. |
| `output_tokens` | int | Tokens received from the model. |
| `total_tokens` | int | Total tokens (may differ from sum if cached). |
| `cost` | float | Estimated cost in USD. |
| `model` | string | Model identifier. |

#### `summary` — End-of-run summary

```json
{"type":"summary","total_findings":5,"by_severity":{"high":2,"medium":3}}
```

Optional. If provided, thresher logs it. The actual finding count is
determined by the `finding` messages, not the summary.

## Exit Codes

| Code | Meaning | Thresher behavior |
|------|---------|-------------------|
| 0 | Success | Findings are stored. Module marked successful. |
| 1 | Failure | Findings are still stored. Module marked as failed. Use for "scan completed but found policy violations." |
| ≥ 2 | Error | Module marked as errored. Output may be partially parsed. |

A module that crashes (signal, OOM) is treated as an error.

## Pipelines and Artifact Passing

Modules can declare dependencies on other modules. The dependent
module receives its upstream modules' artifacts in `input_artifacts`:

```yaml
modules:
  - name: gosec
    command: ./modules/gosec-sarif.sh
  - name: llm-review
    command: ./modules/llm-review.sh
    inputs: [gosec]
```

When `llm-review` runs, its `input_artifacts` contains the artifacts
produced by `gosec`. The artifact's `path` field points to the stored
file in the `.thresher` directory — the module can read it directly.

Thresher resolves module dependencies topologically. A module only
runs after all its `inputs` have completed.

## Timeouts

Modules have a configurable timeout (default: 5 minutes):

```yaml
modules:
  - name: slow-scanner
    command: ./modules/slow.sh
    timeout: 15m
```

When a module exceeds its timeout, thresher kills the process and
marks the run as an error.

## Environment Variables

Modules inherit the user's environment. Additional variables can be
set per-module in `thresher.yaml`:

```yaml
modules:
  - name: llm-review
    command: ./modules/llm-review.sh
    env:
      ANTHROPIC_API_KEY: "${ANTHROPIC_API_KEY}"
      MODEL: "claude-sonnet-4-20250514"
```

## Sensitivity

Modules can be marked as handling sensitive data:

```yaml
modules:
  - name: secret-scanner
    command: ./modules/secrets.sh
    sensitivity: high
```

When `sensitivity: high`, hook event data is redacted — hooks receive
`{"_redacted": true}` instead of finding details. This prevents
secrets found by the module from leaking through webhook hooks.

## Writing a Module in Go

The `pkg/protocol` package provides typed Go structs for module I/O:

```go
package main

import (
    "encoding/json"
    "fmt"
    "os"

    "github.com/opensecbench/thresher/pkg/protocol"
)

func main() {
    var input protocol.ModuleInput
    if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
        fmt.Fprintf(os.Stderr, "error: %v\n", err)
        os.Exit(2)
    }

    // ... run analysis on input.Target.Path ...

    out := protocol.OutputMessage{
        Type: "finding",
        Finding: &protocol.FindingOutput{
            RuleID:   "my-rule",
            Severity: "medium",
            Title:    "Example finding",
            Location: &protocol.Location{
                File:      "main.go",
                StartLine: 10,
            },
        },
    }
    json.NewEncoder(os.Stdout).Encode(out)
}
```

## Examples

The `examples/modules/` directory contains working modules:

| Module | Description | Demonstrates |
|--------|-------------|-------------|
| `grep-todo` | Finds TODO/FIXME comments | Minimal module, shell scripting |
| `gosec-sarif` | Wraps gosec SAST scanner | SARIF parsing, real tool integration |
| `semgrep-sarif` | Wraps semgrep via Docker | Docker-based tools, SARIF |
| `trufflehog-secrets` | Wraps trufflehog secret scanner | JSON parsing, secret detection |
| `gen-report` | Generates a file listing artifact | Artifact output (inline) |
| `check-report` | Reads artifacts from gen-report | Pipeline input artifacts |
| `debug-echo` | Logs input, emits per-file findings | Debugging, chunk behavior |
