#!/bin/bash
# gen-report: generates a JSON report artifact listing all files in the target.
# Used for testing pipeline artifact passing.

set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')
TARGET_NAME=$(echo "$INPUT" | jq -r '.target.name')

echo >&2 "[gen-report] generating file report for $TARGET_NAME"

# Build a JSON report of all files
REPORT=$(find "$TARGET_PATH" -type f -not -path '*/.scanner/*' -not -path '*/.git/*' | \
  while read -r f; do
    rel="${f#$TARGET_PATH/}"
    size=$(stat -c%s "$f" 2>/dev/null || stat -f%z "$f" 2>/dev/null || echo 0)
    echo "{\"file\":\"$rel\",\"size\":$size}"
  done | jq -s '{files: ., total: length}')

# Emit as an inline artifact
cat <<EOJSON
{"type":"artifact","artifact":{"kind":"json","tags":{"report":"file-inventory"},"inline":true,"content":$(echo "$REPORT" | jq -c '.' | jq -Rs '.')}}
EOJSON

echo '{"type":"summary","total_findings":0}'
