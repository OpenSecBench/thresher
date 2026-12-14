#!/bin/bash
# trufflehog: secret scanning, emits NDJSON findings
set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

if [ -z "$TARGET_PATH" ] || [ ! -d "$TARGET_PATH" ]; then
  echo '{"type":"status","message":"error: invalid target path"}'
  exit 2
fi

echo '{"type":"status","message":"Running trufflehog..."}'

EXCLUDE_FILE=$(mktemp)
trap 'rm -f "$EXCLUDE_FILE"' EXIT
cat > "$EXCLUDE_FILE" <<'PATTERNS'
^\.thresher/
^\.git/
^vendor/
^node_modules/
PATTERNS

TRUFFLEHOG_BIN="${TRUFFLEHOG_BIN:-trufflehog}"
if ! command -v "$TRUFFLEHOG_BIN" &>/dev/null; then
  # Fall back to Docker
  TRUFFLEHOG_CMD="docker run --rm -v $TARGET_PATH:/src:ro trufflesecurity/trufflehog:latest filesystem --json --no-update /src"
else
  TRUFFLEHOG_CMD="$TRUFFLEHOG_BIN filesystem --json --no-update --exclude-paths=$EXCLUDE_FILE $TARGET_PATH"
fi

count=0
$TRUFFLEHOG_CMD 2>/dev/null | while read -r line; do
  if echo "$line" | jq -e '.DetectorName' >/dev/null 2>&1; then
    detector=$(echo "$line" | jq -r '.DetectorName')
    verified=$(echo "$line" | jq -r '.Verified')
    file=$(echo "$line" | jq -r '.SourceMetadata.Data.Filesystem.file // "unknown"')
    line_num=$(echo "$line" | jq -r '.SourceMetadata.Data.Filesystem.line // 0')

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
      --arg file "$file" \
      --argjson start_line "$line_num" \
      '{type:"finding",finding:{rule_id:$rule_id,severity:$severity,title:$title,location:{file:$file,start_line:$start_line}}}'

    count=$((count + 1))
  fi
done

echo "{\"type\":\"summary\",\"total_findings\":$count}"
