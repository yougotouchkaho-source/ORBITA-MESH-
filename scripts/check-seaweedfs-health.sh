#!/usr/bin/env bash
# Read-only endpoint checks; does not change configuration or data.
set -Eeuo pipefail
MASTER_URL="${SEAWEEDFS_MASTER_URL:-}"
S3_ENDPOINT="${SEAWEEDFS_S3_ENDPOINT:-}"
if [[ -z "$MASTER_URL" && -z "$S3_ENDPOINT" ]]; then
  echo "Set SEAWEEDFS_MASTER_URL and/or SEAWEEDFS_S3_ENDPOINT." >&2; exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "curl: NOT INSTALLED" >&2; exit 127; }
failures=0
check_http() {
  local label="$1" url="$2" code
  echo "=== $label ==="
  if ! code="$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' --connect-timeout 4 --max-time 10 "$url")"; then
    echo "UNREACHABLE: $url"; failures=$((failures + 1)); return
  fi
  echo "HTTP $code"
  case "$code" in 2??|403|405) ;; *) failures=$((failures + 1)) ;; esac
}
if [[ -n "$MASTER_URL" ]]; then
  check_http "SeaweedFS master cluster status" "${MASTER_URL%/}/cluster/status"
fi
if [[ -n "$S3_ENDPOINT" ]]; then
  # An unauthenticated 403 can mean the gateway is reachable; it does not
  # validate credentials, bucket policy, read/write access or durability.
  check_http "SeaweedFS S3 gateway" "${S3_ENDPOINT%/}/"
fi
echo
if (( failures > 0 )); then
  echo "One or more endpoint checks failed; this is not a full cluster assessment."; exit 1
fi
echo "Endpoints responded. Authentication, bucket access, replication, metadata durability"
echo "and failover still require authenticated integration tests."
