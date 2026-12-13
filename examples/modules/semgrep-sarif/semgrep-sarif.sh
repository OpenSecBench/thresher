#!/bin/bash
# semgrep-sarif: wraps semgrep (via Docker) as a thresher module
#
# Runs semgrep on the target, parses SARIF output, emits findings via protocol.
# Requires: docker, jq

set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')
if [ -z "$TARGET_PATH" ] || [ ! -d "$TARGET_PATH" ]; then
  echo '{"type":"status","message":"error: invalid target path"}'
  exit 2
fi

if ! command -v docker &>/dev/null; then
  echo '{"type":"status","message":"error: docker not found"}'
  exit 2
fi

echo '{"type":"status","message":"Running semgrep via Docker..."}'

SARIF_FILE=$(mktemp)
trap 'rm -f "$SARIF_FILE"' EXIT

docker run --rm -v "$TARGET_PATH:/src" returntocorp/semgrep \
  semgrep scan --config auto --sarif -q /src > "$SARIF_FILE" 2>/dev/null || true

COUNT=$(jq '.runs[0].results | length' "$SARIF_FILE")
echo "{\"type\":\"status\",\"message\":\"semgrep found $COUNT issues\"}" >&2

jq -c '.runs[0].results[]' "$SARIF_FILE" | while read -r result; do
  rule_id=$(echo "$result" | jq -r '.ruleId // "unknown"')
  level=$(echo "$result" | jq -r '.level // "none"')
  message=$(echo "$result" | jq -r '.message.text // ""' | head -c 200)
  file=$(echo "$result" | jq -r '.locations[0].physicalLocation.artifactLocation.uri // ""')
  start_line=$(echo "$result" | jq -r '.locations[0].physicalLocation.region.startLine // 0')
  end_line=$(echo "$result" | jq -r '.locations[0].physicalLocation.region.endLine // 0')
  snippet=$(echo "$result" | jq -r '.locations[0].physicalLocation.region.snippet.text // ""' | head -c 200)

  # Normalize Docker mount paths: /src/foo.go → foo.go
  file="${file#/src/}"

  case "$level" in
    error)   severity="high" ;;
    warning) severity="medium" ;;
    note)    severity="low" ;;
    *)       severity="info" ;;
  esac

  jq -n -c \
    --arg rule_id "$rule_id" \
    --arg severity "$severity" \
    --arg title "$message" \
    --arg file "$file" \
    --argjson start_line "$start_line" \
    --argjson end_line "$end_line" \
    --arg snippet "$snippet" \
    '{type:"finding",finding:{rule_id:$rule_id,severity:$severity,title:$title,location:{file:$file,start_line:$start_line,end_line:$end_line,snippet:$snippet}}}'
done

jq -n -c --argjson total "$COUNT" '{type:"summary",total_findings:$total}'
