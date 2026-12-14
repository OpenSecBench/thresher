#!/bin/bash
# trivy: SCA dependency scan (native or Docker), emits NDJSON findings
set -euo pipefail

INPUT=$(cat)
TARGET_PATH=$(echo "$INPUT" | jq -r '.target.path')

if [ -z "$TARGET_PATH" ] || [ ! -d "$TARGET_PATH" ]; then
  echo '{"type":"status","message":"error: invalid target path"}'
  exit 2
fi

TRIVY_OUT=$(mktemp)
trap 'rm -f "$TRIVY_OUT"' EXIT

if command -v trivy &>/dev/null; then
  echo '{"type":"status","message":"Running trivy (native)..."}'
  trivy fs --scanners vuln --format json --quiet "$TARGET_PATH" > "$TRIVY_OUT" 2>/dev/null || true
elif command -v docker &>/dev/null; then
  echo '{"type":"status","message":"Running trivy (Docker)..."}'
  docker run --rm -v "$TARGET_PATH:/src:ro" aquasec/trivy \
    fs --scanners vuln --format json --quiet /src > "$TRIVY_OUT" 2>/dev/null || true
else
  echo '{"type":"status","message":"error: neither trivy nor docker found"}'
  exit 2
fi

if ! jq -e '.Results' "$TRIVY_OUT" >/dev/null 2>&1; then
  echo '{"type":"status","message":"trivy produced no parseable output"}'
  echo '{"type":"summary","total_findings":0}'
  exit 0
fi

count=0
jq -c '.Results[]? | select(.Vulnerabilities) | .Target as $target | .Vulnerabilities[]?' "$TRIVY_OUT" | while read -r vuln; do
  vuln_id=$(echo "$vuln" | jq -r '.VulnerabilityID // "unknown"')
  pkg=$(echo "$vuln" | jq -r '.PkgName // "unknown"')
  installed=$(echo "$vuln" | jq -r '.InstalledVersion // ""')
  fixed=$(echo "$vuln" | jq -r '.FixedVersion // ""')
  title=$(echo "$vuln" | jq -r '.Title // .VulnerabilityID' | head -c 200)
  trivy_sev=$(echo "$vuln" | jq -r '.Severity // "UNKNOWN"')

  case "$trivy_sev" in
    CRITICAL) severity="critical" ;;
    HIGH)     severity="high" ;;
    MEDIUM)   severity="medium" ;;
    LOW)      severity="low" ;;
    *)        severity="info" ;;
  esac

  desc="$pkg@$installed"
  if [ -n "$fixed" ] && [ "$fixed" != "null" ]; then
    desc="$desc (fix: $fixed)"
  fi

  jq -n -c \
    --arg rule_id "$vuln_id" \
    --arg severity "$severity" \
    --arg title "$title" \
    --arg description "$desc" \
    --arg file "go.mod" \
    '{type:"finding",finding:{rule_id:$rule_id,severity:$severity,title:$title,description:$description,location:{file:$file,start_line:0}}}'

  count=$((count + 1))
done

echo "{\"type\":\"summary\",\"total_findings\":$count}"
