#!/usr/bin/env bash
# Runs a command and reports its output as annotations when it fails.
set -uo pipefail
out=$(mktemp)
"$@" 2>&1 | tee "$out"
status=${PIPESTATUS[0]}
if [[ $status != 0 ]]; then
  grep -vE '^ *(Compiling|Downloaded|Downloading|Checking|Locking|Adding|Updating) |\.\.\. ok$' "$out" | split -C 3500 -a 3 - "$out."
  n=0
  for part in "$out".*; do
    levels=(error warning notice)
    text=$(<"$part")
    text=${text//'%'/'%25'}
    text=${text//$'\r'/}
    echo "::${levels[n / 10]:-debug} title=$(basename "$part")::${text//$'\n'/'%0A'}"
    n=$((n + 1))
  done
fi
exit "$status"
