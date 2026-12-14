#!/bin/bash
set -euo pipefail

#
# Workflow test: scan thresher at multiple commits to verify
# chunking, caching, incremental analysis, and the full pipeline.
#
# Usage: cd test/workflow && ./run.sh
#
# Requires: OPENAI_API_KEY, docker, jq, trufflehog (or docker fallback)
#

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
THRESHER="${THRESHER_BIN:-$REPO_DIR/bin/thresher}"

# Source .env from the parent project if present
for envfile in "$REPO_DIR/../../.env" "$REPO_DIR/../.env" "$SCRIPT_DIR/.env"; do
  if [ -f "$envfile" ]; then
    set -a; source "$envfile"; set +a
    break
  fi
done

# --- Checks ---

if ! command -v "$THRESHER" &>/dev/null && [ ! -x "$THRESHER" ]; then
  echo "ERROR: thresher not found. Build with: cd $REPO_DIR && make build"
  exit 1
fi

if [ -z "${OPENAI_API_KEY:-}" ]; then
  echo "ERROR: OPENAI_API_KEY not set. Put it in .env or export it."
  exit 1
fi

if ! command -v docker &>/dev/null; then
  echo "ERROR: docker not found."
  exit 1
fi

if ! command -v jq &>/dev/null; then
  echo "ERROR: jq not found."
  exit 1
fi

chmod +x "$SCRIPT_DIR/modules/"*.sh

echo "============================================"
echo " Thresher Workflow Test"
echo " SAST + SCA + Secrets + LLM Consolidation"
echo "============================================"
echo ""
echo "Target: $REPO_DIR (thresher repo)"
echo "Thresher: $THRESHER"
echo ""

cd "$SCRIPT_DIR"

# Clean previous runs
rm -rf .thresher

# --- Step 1: Dry run to see what would execute ---

echo "--- Step 1: Dry run ---"
"$THRESHER" scan full --dry-run --verbose 2>&1
echo ""

# --- Step 2: Show chunk decomposition ---

echo "--- Step 2: Chunk decomposition (LLM chunker) ---"
"$THRESHER" chunks --verbose 2>&1
echo ""

# --- Step 3: Run the full pipeline ---

echo "--- Step 3: Running full pipeline ---"
"$THRESHER" scan full --verbose 2>&1
echo ""

# --- Step 4: Show results ---

echo "--- Step 4: Results by module ---"
echo ""

for mod in semgrep trivy trufflehog consolidate; do
  count=$("$THRESHER" findings --module "$mod" -o json 2>/dev/null | jq 'length' 2>/dev/null || echo "0")
  echo "  $mod: $count findings"
done
echo ""

echo "--- All findings ---"
"$THRESHER" findings 2>&1
echo ""

echo "--- By severity ---"
"$THRESHER" findings -o json 2>/dev/null | jq -r 'group_by(.severity) | .[] | "\(.[0].severity): \(length)"' 2>/dev/null || echo "(no findings)"
echo ""

# --- Step 5: Show snapshot ---

echo "--- Step 5: Snapshot provenance ---"
"$THRESHER" snapshots 2>&1
echo ""

# --- Step 6: Re-scan to verify caching ---

echo "--- Step 6: Re-scan (should use cache) ---"
"$THRESHER" scan full --verbose 2>&1
echo ""

# --- Step 7: Export SARIF ---

echo "--- Step 7: Export SARIF ---"
"$THRESHER" export -o findings.sarif --status all 2>&1
echo "  Exported to: $SCRIPT_DIR/findings.sarif"
if [ -f findings.sarif ]; then
  echo "  SARIF runs: $(jq '.runs | length' findings.sarif)"
  echo "  SARIF results: $(jq '[.runs[].results[]] | length' findings.sarif)"
fi
echo ""

echo "============================================"
echo " Workflow test complete."
echo " Store: $SCRIPT_DIR/.thresher"
echo "============================================"
