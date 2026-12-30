#!/usr/bin/env bash
# Runs a command and reports the tail of its output as annotations when it fails.
set -uo pipefail
out=$(mktemp)
"$@" 2>&1 | tee "$out"
status=${PIPESTATUS[0]}
if [[ $status != 0 ]]; then
  grep -vE '^ *(Compiling|Downloaded|Downloading|Checking|Locking|Adding|Updating) |\.\.\. ok$' "$out" | head -c 36000 | split -b 3600 - "$out."
  for part in "$out".*; do
    text=$(<"$part")
    text=${text//'%'/'%25'}
    text=${text//$'\r'/}
    echo "::error title=$(basename "$part")::${text//$'\n'/'%0A'}"
  done
fi
exit "$status"
