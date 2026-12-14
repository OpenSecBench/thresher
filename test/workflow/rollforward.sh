#!/bin/bash
set -euo pipefail

#
# Rollforward test: scan thresher at multiple commits to verify that
# the LLM chunker reconciles correctly, caching works across code
# changes, and findings track through the history.
#
# Uses git worktree so the main working tree stays untouched.
#
# Usage: cd test/workflow && ./rollforward.sh
#

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
THRESHER="$REPO_DIR/bin/thresher"
WORKTREE_DIR="/tmp/thresher-rollforward"
STORE_DIR="$SCRIPT_DIR/.thresher-rollforward"

# Three commits that represent meaningful changes:
# 1. LLM chunker landed (adds internal/engine/chunker_llm.go + related)
COMMIT_1="97376bf"
COMMIT_1_DESC="LLM chunker"
# 2. DAG executor (adds internal/executor/, refactors engine)
COMMIT_2="1f0f535"
COMMIT_2_DESC="DAG executor"
# 3. Current HEAD (security fixes, test workflow)
COMMIT_3="HEAD"
COMMIT_3_DESC="HEAD (security fixes + workflow)"

# Source .env
for envfile in "$REPO_DIR/../../.env" "$REPO_DIR/../.env" "$SCRIPT_DIR/.env"; do
  if [ -f "$envfile" ]; then
    set -a; source "$envfile"; set +a
    break
  fi
done

# --- Checks ---

if [ ! -x "$THRESHER" ]; then
  echo "ERROR: thresher not found at $THRESHER"
  echo "Build with: cd $REPO_DIR && make build"
  exit 1
fi

if [ -z "${OPENAI_API_KEY:-}" ]; then
  echo "ERROR: OPENAI_API_KEY not set."
  exit 1
fi

chmod +x "$SCRIPT_DIR/modules/"*.sh

separator() {
  echo ""
  echo "============================================"
  echo " $1"
  echo "============================================"
  echo ""
}

scan_at_commit() {
  local commit="$1"
  local desc="$2"
  local step="$3"

  separator "Step $step: Scan at $commit ($desc)"

  # Update worktree to this commit
  cd "$WORKTREE_DIR"
  git checkout "$commit" -- . 2>/dev/null || git checkout "$commit" 2>/dev/null
  local sha=$(git rev-parse --short HEAD)
  echo "Checked out: $sha"
  echo "Files: $(find . -name '*.go' -not -path './.git/*' -not -path './.thresher*' | wc -l) Go files"
  echo ""

  # Create a thresher config that points at the worktree
  cat > "$WORKTREE_DIR/thresher-test.yaml" << YAML
target:
  path: $WORKTREE_DIR
  name: thresher

store:
  path: $STORE_DIR

providers:
  openai:
    type: openai
    model: gpt-4o-mini
    api_key_env: OPENAI_API_KEY

chunking:
  strategy: llm
  config:
    provider: openai
    max_chunks: 8

cache:
  enabled: true
  file_patterns:
    - "**/*.go"
    - "go.mod"
    - "go.sum"

modules:
  - name: semgrep
    command: $SCRIPT_DIR/modules/semgrep.sh
    scope: chunk
    timeout: 5m
    labels:
      type: sast

  - name: trivy
    command: $SCRIPT_DIR/modules/trivy.sh
    scope: target
    timeout: 5m
    cache: false
    labels:
      type: sca

  - name: trufflehog
    command: $SCRIPT_DIR/modules/trufflehog.sh
    scope: target
    timeout: 5m
    cache: false
    labels:
      type: secrets

pipelines:
  - name: scan
    modules: [semgrep, trivy, trufflehog]

defaults:
  timeout: 5m
YAML

  echo "--- Chunks ---"
  "$THRESHER" chunks --config "$WORKTREE_DIR/thresher-test.yaml" --verbose 2>&1
  echo ""

  echo "--- Scan ---"
  "$THRESHER" scan scan --config "$WORKTREE_DIR/thresher-test.yaml" --verbose 2>&1
  echo ""

  echo "--- Findings ---"
  "$THRESHER" findings --config "$WORKTREE_DIR/thresher-test.yaml" 2>&1 || echo "(no findings)"
  echo ""

  echo "--- Snapshots ---"
  "$THRESHER" snapshots --config "$WORKTREE_DIR/thresher-test.yaml" 2>&1 || echo "(no snapshots)"
  echo ""
}

# --- Setup ---

separator "Rollforward Test Setup"

# Clean previous runs
rm -rf "$WORKTREE_DIR" "$STORE_DIR"

# Create worktree at the first commit
cd "$REPO_DIR"
git worktree add "$WORKTREE_DIR" "$COMMIT_1" 2>&1
echo "Worktree created at $WORKTREE_DIR"

# --- Run scans ---

scan_at_commit "$COMMIT_1" "$COMMIT_1_DESC" 1

# Advance to commit 2
cd "$WORKTREE_DIR"
git checkout "$COMMIT_2" 2>&1 || true
scan_at_commit "$COMMIT_2" "$COMMIT_2_DESC" 2

# Advance to HEAD
cd "$WORKTREE_DIR"
git checkout "$(cd "$REPO_DIR" && git rev-parse HEAD)" 2>&1 || true
scan_at_commit "$COMMIT_3" "$COMMIT_3_DESC" 3

# --- Summary ---

separator "Rollforward Summary"

echo "Snapshots in store:"
"$THRESHER" snapshots --config "$WORKTREE_DIR/thresher-test.yaml" 2>&1 || true
echo ""

echo "Finding diff between first and last scan:"
"$THRESHER" diff --config "$WORKTREE_DIR/thresher-test.yaml" 2>&1 || echo "(no diff available or no findings)"
echo ""

# --- Cleanup ---

separator "Cleanup"
cd "$REPO_DIR"
git worktree remove "$WORKTREE_DIR" 2>/dev/null || rm -rf "$WORKTREE_DIR"
echo "Worktree removed."
echo ""
echo "Store preserved at: $STORE_DIR"
echo "Run 'rm -rf $STORE_DIR' to clean up."
