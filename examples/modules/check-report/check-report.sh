#!/bin/bash
# check-report: consumes an artifact from gen-report and checks for large files.
# Used for testing pipeline artifact passing (inputs).

set -euo pipefail

INPUT=$(cat)
TARGET_NAME=$(echo "$INPUT" | jq -r '.target.name')
ARTIFACTS_DIR=$(echo "$INPUT" | jq -r '.artifacts_dir')
INPUT_ARTIFACTS=$(echo "$INPUT" | jq -c '.input_artifacts // []')
NUM_INPUTS=$(echo "$INPUT_ARTIFACTS" | jq 'length')

echo >&2 "[check-report] target=$TARGET_NAME artifacts_dir=$ARTIFACTS_DIR input_artifacts=$NUM_INPUTS"

if [ "$NUM_INPUTS" -eq 0 ]; then
  echo >&2 "[check-report] ERROR: no input artifacts received!"
  echo '{"type":"finding","finding":{"rule_id":"no-inputs","severity":"high","title":"No input artifacts received - pipeline may be broken"}}'
  exit 1
fi

# Read each input artifact and check for large files
echo "$INPUT_ARTIFACTS" | jq -c '.[]' | while read -r art; do
  ART_ID=$(echo "$art" | jq -r '.id')
  ART_PATH=$(echo "$art" | jq -r '.path')
  FULL_PATH="$ART_PATH"

  echo >&2 "[check-report] reading artifact $ART_ID from $FULL_PATH"

  if [ ! -f "$FULL_PATH" ]; then
    echo >&2 "[check-report] WARNING: artifact file not found: $FULL_PATH"
    continue
  fi

  # Parse the report and flag files over 1KB
  CONTENT=$(cat "$FULL_PATH")
  echo "$CONTENT" | jq -c '.files[]? | select(.size > 1024)' | while read -r entry; do
    FILE=$(echo "$entry" | jq -r '.file')
    SIZE=$(echo "$entry" | jq -r '.size')
    cat <<EOJSON
{"type":"finding","finding":{"rule_id":"large-file","severity":"info","title":"Large file: $FILE (${SIZE}B)","location":{"file":"$FILE","start_line":1}}}
EOJSON
  done
done

echo '{"type":"summary","total_findings":0}'
