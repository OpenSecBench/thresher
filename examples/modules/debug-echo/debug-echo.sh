#!/bin/bash
# debug-echo: logs what the scanner sends it, emits one finding per chunk file
# Used for testing chunking behavior — proves which chunks get called.

set -euo pipefail

INPUT=$(cat)

CHUNK_NAME=$(echo "$INPUT" | jq -r '.chunk.name // "WHOLE"')
CHUNK_FILES=$(echo "$INPUT" | jq -r '.chunk.files // [] | join(", ")')
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')
TARGET_NAME=$(echo "$INPUT" | jq -r '.target.name')

echo >&2 "[debug-echo] CALLED chunk=$CHUNK_NAME target=$TARGET_NAME path=$TARGET_PATH"
echo >&2 "[debug-echo] FILES: $CHUNK_FILES"

# Emit one finding per file in the chunk so we can verify carry-forward
echo "$INPUT" | jq -c '.chunk.files // [] | .[]' | while read -r file; do
  file=$(echo "$file" | tr -d '"')
  cat <<EOJSON
{"type":"finding","finding":{"rule_id":"debug-echo","severity":"info","title":"debug: seen $file","location":{"file":"$file","start_line":1}}}
EOJSON
done
