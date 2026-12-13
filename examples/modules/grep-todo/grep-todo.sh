#!/bin/bash
# grep-todo: finds TODO/FIXME comments in source files
# A minimal example of a thresher module.
#
# Protocol: reads ModuleInput JSON from stdin, writes NDJSON to stdout.

set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

if [ -z "$TARGET_PATH" ] || [ ! -d "$TARGET_PATH" ]; then
  echo '{"type":"status","message":"error: invalid target path"}'
  exit 2
fi

echo '{"type":"status","message":"Scanning for TODO/FIXME comments..."}'

count=0
grep -rn --include='*.go' --include='*.py' --include='*.js' --include='*.ts' --include='*.sh' \
  -E '(TODO|FIXME|HACK|XXX)' "$TARGET_PATH" 2>/dev/null | while IFS=: read -r file line content; do
  rel_file="${file#$TARGET_PATH/}"
  snippet=$(echo "$content" | sed 's/"/\\"/g' | head -c 200)
  cat <<EOJSON
{"type":"finding","finding":{"rule_id":"todo-comment","severity":"info","title":"TODO/FIXME comment","location":{"file":"$rel_file","start_line":$line,"snippet":"$snippet"}}}
EOJSON
  count=$((count + 1))
done

echo "{\"type\":\"summary\",\"total_findings\":$count}"
