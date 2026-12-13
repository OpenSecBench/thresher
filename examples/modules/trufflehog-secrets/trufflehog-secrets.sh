#!/bin/bash
# trufflehog-secrets: wraps trufflehog as a thresher module
#
# Scans the target for secrets, emits findings via protocol.
# Requires: trufflehog, jq

set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

if [ -z "$TARGET_PATH" ] || [ ! -d "$TARGET_PATH" ]; then
  echo '{"type":"status","message":"error: invalid target path"}'
  exit 2
fi

if ! command -v trufflehog &>/dev/null; then
  echo '{"type":"status","message":"error: trufflehog not found"}'
  exit 2
fi

echo '{"type":"status","message":"Running trufflehog..."}'

EXCLUDE_FILE=$(mktemp)
trap 'rm -f "$EXCLUDE_FILE"' EXIT
echo '^\.thresher/' > "$EXCLUDE_FILE"

count=0
trufflehog filesystem --json --no-update \
  --exclude-paths="$EXCLUDE_FILE" \
  "$TARGET_PATH" 2>/dev/null | while read -r line; do

  # Skip log lines
  if echo "$line" | jq -e '.DetectorName' >/dev/null 2>&1; then
    detector=$(echo "$line" | jq -r '.DetectorName')
    verified=$(echo "$line" | jq -r '.Verified')
    file=$(echo "$line" | jq -r '.SourceMetadata.Data.Filesystem.file // "unknown"')
    line_num=$(echo "$line" | jq -r '.SourceMetadata.Data.Filesystem.line // 0')
    description=$(echo "$line" | jq -r '.DetectorDescription // ""' | head -c 200)

    # Make file path relative to target
    file="${file#$TARGET_PATH/}"

    if [ "$verified" = "true" ]; then
      severity="high"
    else
      severity="medium"
    fi

    jq -n -c \
      --arg rule_id "trufflehog-${detector,,}" \
      --arg severity "$severity" \
      --arg title "${detector} secret detected" \
      --arg description "$description" \
      --arg file "$file" \
      --argjson start_line "$line_num" \
      '{type:"finding",finding:{rule_id:$rule_id,severity:$severity,title:$title,description:$description,location:{file:$file,start_line:$start_line,end_line:$start_line}}}'

    count=$((count + 1))
  fi
done

jq -n -c --argjson total "$count" '{type:"summary",total_findings:$total}'
