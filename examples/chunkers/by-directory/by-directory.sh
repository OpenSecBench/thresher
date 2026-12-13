#!/bin/bash
# by-directory: exec-based chunker that splits a target into one chunk per
# top-level directory, plus a root chunk for files not inside any subdirectory.
#
# Usage in thresher.yaml:
#   chunking:
#     command: ./examples/chunkers/by-directory/by-directory.sh
#     config:
#       ignore: [vendor, node_modules]
#       max_depth: 1

set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')
IGNORE=$(echo "$INPUT" | jq -r '.config.ignore // [] | .[]' 2>/dev/null)

IGNORE_SET=""
for i in $IGNORE; do
  IGNORE_SET="$IGNORE_SET $i"
done

should_ignore() {
  local name="$1"
  case "$name" in
    .git|.thresher|__pycache__|.venv) return 0 ;;
  esac
  for i in $IGNORE_SET; do
    [ "$name" = "$i" ] && return 0
  done
  return 1
}

root_files=""
for entry in "$TARGET_PATH"/*; do
  [ -e "$entry" ] || continue
  name=$(basename "$entry")
  should_ignore "$name" && continue

  if [ -d "$entry" ]; then
    files=$(find "$entry" -type f | sort)
    file_list=""
    for f in $files; do
      rel="${f#$TARGET_PATH/}"
      if [ -z "$file_list" ]; then
        file_list="\"$rel\""
      else
        file_list="$file_list, \"$rel\""
      fi
    done
    [ -z "$file_list" ] && continue
    echo "{\"type\":\"chunk\",\"chunk\":{\"name\":\"$name\",\"files\":[$file_list]}}"
  else
    rel="${entry#$TARGET_PATH/}"
    if [ -z "$root_files" ]; then
      root_files="\"$rel\""
    else
      root_files="$root_files, \"$rel\""
    fi
  fi
done

if [ -n "$root_files" ]; then
  echo "{\"type\":\"chunk\",\"chunk\":{\"name\":\".\",\"files\":[$root_files]}}"
fi
