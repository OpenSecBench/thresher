# Security Policy

## Reporting a Vulnerability

To report a security vulnerability in Thresher, use
[GitHub's private vulnerability reporting](https://github.com/OpenSecBench/thresher/security/advisories/new).

Do **not** open a public issue for security reports.

We aim to acknowledge reports within 48 hours and provide a fix or
mitigation timeline within 7 days.

## Scope

Thresher is an analysis orchestrator — it runs external tools and
stores their output. Its security surface includes:

- **Store contents.** Findings may contain source code snippets,
  file paths, and details from security tool output. Artifact files
  store raw tool output (SARIF, JSON) verbatim.
- **Module execution.** Modules are exec-based processes. Thresher
  runs whatever command the config specifies with the privileges of
  the calling user.
- **Hook execution.** Hooks (command and webhook) fire on scan events
  and receive finding metadata. Webhook URLs are validated to block
  requests to localhost and private IP ranges.

## Data Sensitivity

### Source snippets in findings

Findings may include a `snippet` field containing source code from
the scanned target. If the flagged line contains a hardcoded secret,
that secret is stored in plaintext in the `.thresher/` directory and
included in SARIF exports.

Thresher warns when findings contain snippets after a scan:

```
level=WARN msg="findings contain source snippets that may include secrets" count=32
```

### Artifact storage

Imported artifacts (SARIF files, JSON output) are stored verbatim.
These may contain source code fragments, internal file paths, and
environment information from the scanning tool.

### Encryption at rest

Thresher supports optional encryption for store contents. See the
project documentation for configuration. When encryption is not
enabled, all store data is plaintext on disk.

**Limitations (best-effort, defense-in-depth):**

- Snippet redaction is best-effort. Source code may appear in finding
  descriptions, artifact content, or module-specific metadata fields.
- Artifact metadata (ID, kind, source, file paths, timestamps)
  remains in cleartext even when encryption is enabled.
- Directory structure reveals module names, target names, and finding
  counts.

We accept pull requests to close gaps and add defense-in-depth layers.

## Module Trust

Thresher executes module commands as configured in `thresher.yaml`.
It does not sandbox modules — a module has the same access as the
user running `thresher scan`. Only configure modules you trust.

Module output is parsed as NDJSON. Thresher does not execute code
from module output, but finding metadata and artifact content are
stored as provided by the module.

## Supported Versions

Security fixes are applied to the latest release only. There is no
backport policy for older versions.
