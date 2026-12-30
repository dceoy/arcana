#!/usr/bin/env bash
# Runs the built Worker in the local Workers runtime and checks the real request path.
set -euo pipefail
cd "$(dirname "$0")/../crates/arcana-edge"
cat > .dev.vars <<'VARS'
ENVELOPE_MAC_KEY=synthetic-mac
BEARER_OLD=old-token
BEARER_NEW=new-token
SIGNED_KEY=signed-key
BODY_SIGNED_KEY=body-signed-key
VARS
log=$(mktemp)
npx --yes wrangler@4.177.0 dev --local-protocol https --port 8787 > "$log" 2>&1 &
trap 'kill %1 2>/dev/null; cat "$log"' EXIT
base=https://127.0.0.1:8787
for _ in $(seq 1 120); do
  curl -ksf -o /dev/null "$base/healthz" && break
  sleep 1
done

# usage: expect <status> <body pattern> <curl arguments...>
expect() {
  local status=$1 pattern=$2 response
  shift 2
  response=$(curl -ks -w '\n%{http_code}' "$@")
  # shellcheck disable=SC2053 # $pattern is intentionally matched as a glob
  if [[ ${response##*$'\n'} != "$status" || ${response%$'\n'*} != $pattern ]]; then
    echo "expected $status $pattern for $*, got: $response"
    exit 1
  fi
  echo "ok $status $*"
}

auth='authorization: Bearer new-token'
type='content-type: application/json'
route=$base/v1/routes/bearer
expect 200 '{"status":"ok"}' "$base/healthz"
expect 405 '*method_not_allowed*' -X POST "$base/healthz"
expect 405 '' -I "$route" -o /dev/null
expect 404 '*route_not_found*' "$base/v1/routes/%62earer"
expect 202 '{"delivery_id":"????????-????-7???-????-????????????"}' -H "$auth" -H "$type" -d '{}' "$route"
expect 401 '*unauthorized*' -H "$type" -d '{}' "$route"
expect 401 '*unauthorized*' -H "$auth" -H "$auth" -H "$type" -d '{}' "$route"
expect 400 '*bad_request*' -H "$auth" -H "$type" -H 'x-event-id: a' -H 'x-event-id: b' -d '{}' "$route"
expect 415 '*unsupported_media_type*' -H "$auth" -H 'content-type: text/plain' -d '{}' "$route"
expect 413 '*payload_too_large*' -H "$auth" -H "$type" -d '"0123456789abcdef"' "$route"
expect 413 '*payload_too_large*' -H "$auth" -H "$type" -H 'transfer-encoding: chunked' -d '"0123456789abcdef"' "$route"
grep -q '"event":"ingress_accepted"' "$log"
grep '"event":"ingress_rejected"' "$log" | grep '"error_code":"unauthorized"' | grep -q '"route_id":"bearer"'
if grep -qE 'new-token|synthetic-mac' "$log"; then
  echo 'credentials leaked into the Worker log'
  exit 1
fi
