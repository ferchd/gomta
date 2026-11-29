#!/usr/bin/env bash
# Run from repository root with govulncheck, trivy and Docker installed.
# Usage: bash ops/production/check_vulnerabilities.sh ferchd/gomta@sha256:...
set -euo pipefail
if [[ $# != 1 ]]; then
  echo 'Pass the verified immutable GoMTA image digest.' >&2
  exit 2
fi
image="$1"
if [[ ! "$image" =~ ^ferchd/gomta@sha256:[a-f0-9]{64}$ ]]; then
  echo 'Pass the verified immutable GoMTA image digest.' >&2
  exit 2
fi
command -v govulncheck >/dev/null
command -v trivy >/dev/null
command -v docker >/dev/null
# Do not suppress unfixed findings; triage and patch before release.
govulncheck ./...
for arch in amd64 arm64; do
  trivy image --platform "linux/$arch" --scanners vuln \
    --severity HIGH,CRITICAL --exit-code 1 --timeout 10m "$image"
done
echo "Vulnerability gate passed for Go source and both image platforms."
