#!/usr/bin/env python3
"""Component-boundary chunker for scanner.

Groups files into named components based on glob patterns from the chunker
config. Files not matching any component go into an "_unclaimed" chunk.

Config example (in scanner.yaml):
  chunking:
    command: ./by-component.py
    config:
      components:
        auth:
          - "src/auth/*"
          - "src/middleware/auth*"
        api:
          - "src/api/**"
        data:
          - "src/models/*"
          - "src/db/*"

Protocol: reads ChunkerInput JSON from stdin, writes NDJSON chunks to stdout.
"""
import sys
import json
import os
import fnmatch

IGNORE_DIRS = {".git", ".scanner", "node_modules", "vendor", "__pycache__", ".venv"}


def collect_files(root):
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and not d.startswith(".")]
        for f in filenames:
            rel = os.path.relpath(os.path.join(dirpath, f), root)
            files.append(rel)
    return sorted(files)


def match_file(filepath, patterns):
    for pat in patterns:
        if fnmatch.fnmatch(filepath, pat):
            return True
        if "**" in pat:
            parts = pat.split("**")
            if len(parts) == 2 and filepath.startswith(parts[0].rstrip("/")) and fnmatch.fnmatch(os.path.basename(filepath), parts[1].lstrip("/")):
                return True
    return False


def main():
    input_data = json.load(sys.stdin)
    target_path = input_data["target"]["path"]
    config = input_data.get("config", {})
    components = config.get("components", {})

    if not components:
        print(json.dumps({"type": "status", "message": "error: no components defined in config"}), file=sys.stderr)
        sys.exit(2)

    all_files = collect_files(target_path)
    claimed = set()

    for name, patterns in sorted(components.items()):
        if isinstance(patterns, dict):
            patterns = patterns.get("patterns", [])
        if not isinstance(patterns, list):
            continue

        matched = [f for f in all_files if match_file(f, patterns)]
        for f in matched:
            claimed.add(f)

        if matched:
            print(json.dumps({
                "type": "chunk",
                "chunk": {
                    "name": name,
                    "files": sorted(matched),
                    "metadata": {"pattern_count": str(len(patterns))},
                },
            }))

    unclaimed = sorted(set(all_files) - claimed)
    if unclaimed:
        print(json.dumps({
            "type": "chunk",
            "chunk": {
                "name": "_unclaimed",
                "files": unclaimed,
            },
        }))


if __name__ == "__main__":
    main()
