#!/usr/bin/env bash
# Read-only Kopia repository/snapshot inventory. Verification is opt-in.
set -Eeuo pipefail
VERIFY_PERCENT=""
while (($#)); do
  case "$1" in
    --verify-percent)
      [[ $# -ge 2 ]] || { echo "Missing percentage" >&2; exit 2; }
      VERIFY_PERCENT="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--verify-percent 1..100]"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [[ -n "$VERIFY_PERCENT" && ! "$VERIFY_PERCENT" =~ ^([1-9]|[1-9][0-9]|100)$ ]]; then
  echo "--verify-percent must be an integer from 1 to 100" >&2; exit 2
fi
command -v kopia >/dev/null 2>&1 || { echo "kopia: NOT INSTALLED" >&2; exit 127; }
echo "=== Kopia version ==="
kopia --version
echo
echo "=== Repository status ==="
kopia repository status
echo
echo "=== Snapshot inventory ==="
kopia snapshot list --all
if [[ -n "$VERIFY_PERCENT" ]]; then
  echo
  echo "=== Snapshot content verification: ${VERIFY_PERCENT}% ==="
  kopia snapshot verify --verify-files-percent="$VERIFY_PERCENT"
else
  echo
  echo "Verification not run. Use --verify-percent 1 or 100 to opt in."
fi
echo
echo "Inventory complete. This does not replace an isolated restore drill."
