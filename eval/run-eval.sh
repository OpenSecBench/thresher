#!/usr/bin/env bash
# Run thresher against a target and score findings against ground truth.
#
# Usage:
#   eval/run-eval.sh <target-dir> <truth-file> [thresher-args...]
#
# Example:
#   eval/run-eval.sh ../thresher-examples/testapp eval/truth/testapp.json
#   eval/run-eval.sh ../thresher-examples/testapp eval/truth/testapp.json --verbose
#
# Requires: .env sourced (API keys), thresher built (bin/thresher)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
THRESHER="$REPO_DIR/bin/thresher"

if [ $# -lt 2 ]; then
    echo "usage: $0 <target-dir> <truth-file> [thresher-args...]" >&2
    exit 1
fi

TARGET_DIR="$(cd "$1" && pwd)"
TRUTH_FILE="$2"
shift 2

if [ ! -f "$THRESHER" ]; then
    echo "thresher not built. Run: make build" >&2
    exit 1
fi

# Create temp dir for this eval run
EVAL_DIR=$(mktemp -d)
trap 'rm -rf "$EVAL_DIR"' EXIT

echo "=== Eval: $(basename "$TARGET_DIR") ==="
echo "Target:  $TARGET_DIR"
echo "Truth:   $TRUTH_FILE"
echo "Output:  $EVAL_DIR"
echo ""

# Run thresher
echo "--- Running thresher scan ---"
cd "$TARGET_DIR"
"$THRESHER" scan full "$@" || true

# Export findings
echo ""
echo "--- Exporting findings ---"
"$THRESHER" findings list --format json > "$EVAL_DIR/findings.json" 2>/dev/null || true

FINDING_COUNT=$(python3 -c "import json; print(len(json.load(open('$EVAL_DIR/findings.json'))))" 2>/dev/null || echo 0)
echo "Found $FINDING_COUNT findings"

# Score
echo ""
echo "--- Scoring ---"
cd "$REPO_DIR"
go run eval/score.go -truth "$TRUTH_FILE" -findings "$EVAL_DIR/findings.json" -show-fn -show-fp

# Also save JSON metrics
go run eval/score.go -truth "$TRUTH_FILE" -findings "$EVAL_DIR/findings.json" -json > "$EVAL_DIR/metrics.json"
echo ""
echo "JSON metrics saved to $EVAL_DIR/metrics.json"
