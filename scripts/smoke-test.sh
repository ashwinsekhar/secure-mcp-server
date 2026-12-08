#!/usr/bin/env bash
# End-to-end smoke test: start the local stack, then call every tool over HTTP the way a
# 2026-07-28 client does, with tokens from the dev issuer, and check the authorization
# rules (docs/adr/0007). Fails (non-zero exit) on the first wrong answer.
#
#   cp .env.example .env    # once
#   scripts/smoke-test.sh
#
# Needs docker (with compose), curl and jq. Environment:
#   MCP_URL       server to test (default http://127.0.0.1:8080/mcp)
#   ISSUER_URL    dev token issuer (default http://127.0.0.1:9000)
#   SKIP_COMPOSE  set to 1 to test an already running stack without starting compose
#
# Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
# demo seed). To start from fresh demo data: docker compose down -v
set -euo pipefail

MCP_URL="${MCP_URL:-http://127.0.0.1:8080/mcp}"
ISSUER_URL="${ISSUER_URL:-http://127.0.0.1:9000}"
BASE_URL="${MCP_URL%/mcp}"
PROTOCOL_VERSION="2026-07-28"
# What docker-compose.yml configures: the canonical resource and the issuer, as tokens and
# metadata must state them (not the 127.0.0.1 address this script happens to use).
RESOURCE="http://localhost:8080/mcp"
ISSUER="http://dev-issuer:9000"
METADATA_URL="http://localhost:8080/.well-known/oauth-protected-resource/mcp"
SKU="FST-1006"
WAREHOUSE="CENTRAL"
RUN="$(date +%s)-$RANDOM"
KEY="smoke-$RUN"
USER_ID="smoke-user-$RUN"
REQUEST_ID=0

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

for tool in curl jq; do
  command -v "$tool" >/dev/null || fail "$tool is required (on Windows, use scripts/smoke-test.ps1)"
done

cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ "${SKIP_COMPOSE:-0}" != 1 ]]; then
  command -v docker >/dev/null || fail "docker is required"
  [[ -f .env ]] || fail ".env not found: run  cp .env.example .env"
  echo "Starting the stack (docker compose up -d --build --wait)..."
  # --wait returns once every service's healthcheck passes, and fails if one never does.
  docker compose up -d --build --wait --wait-timeout 180 \
    || { docker compose logs --tail 50 mcp-server dev-issuer >&2 || true; fail "stack did not become healthy"; }
fi

health="$(curl -sf "$BASE_URL/actuator/health")" || fail "health endpoint not reachable at $BASE_URL/actuator/health"
[[ "$(jq -r .status <<<"$health")" == UP ]] || fail "server health is not UP: $health"
pass "health is UP"

# --- tokens from the dev issuer ---------------------------------------------------------------

# mint SUBJECT SCOPE [extra curl args]: prints an access token.
mint() {
  local response
  response="$(curl -sf -X POST "$ISSUER_URL/token" --data-urlencode "sub=$1" --data-urlencode "scope=$2" \
    --data-urlencode "client_id=smoke-test" "${@:3}")" || fail "dev issuer at $ISSUER_URL refused a token for $1"
  jq -er .access_token <<<"$response"
}

# claims TOKEN: the JWT payload as JSON (base64url, padding restored).
claims() {
  jq -R 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/") | (length) as $n
         | . + ("===" | .[0:((4 - $n % 4) % 4)]) | @base64d | fromjson' <<<"$1"
}

TOKEN="$(mint "$USER_ID" "inventory:write audit:read")"
READ_TOKEN="$(mint "$USER_ID-reader" "inventory:read")"
WRITE_TOKEN="$(mint "$USER_ID-writer" "inventory:write")"

# iss and aud come from the issuer's configuration, never from how it was reached.
reference="$(claims "$TOKEN" | jq -c '{iss, aud}')"
[[ "$reference" == "$(jq -cn --arg i "$ISSUER" --arg a "$RESOURCE" '{iss: $i, aud: $a}')" ]] \
  || fail "token iss/aud are not the configured ones: $reference"
checked="via $ISSUER_URL, with a spoofed Host header"
spoofed="$(claims "$(mint "$USER_ID" "" -H "Host: attacker.example:9000")" | jq -c '{iss, aud}')"
[[ "$spoofed" == "$reference" ]] || fail "a spoofed Host header changed the token: $spoofed"
if [[ "${SKIP_COMPOSE:-0}" != 1 ]]; then
  # Inside the compose network, by its service name (busybox wget in the mcp-server image).
  internal="$(docker compose exec -T mcp-server wget -qO- --post-data "sub=$USER_ID&scope=" \
    http://dev-issuer:9000/token | jq -er .access_token)" || fail "could not reach dev-issuer:9000 from mcp-server"
  [[ "$(claims "$internal" | jq -c '{iss, aud}')" == "$reference" ]] \
    || fail "token fetched as dev-issuer:9000 differs: $(claims "$internal" | jq -c '{iss, aud}')"
  checked="$checked, and via dev-issuer:9000 inside the compose network"
fi
pass "tokens carry the configured iss and aud whichever way they are fetched ($checked)"

# --- protected resource metadata (RFC 9728) --------------------------------------------------

for path in /.well-known/oauth-protected-resource/mcp /.well-known/oauth-protected-resource; do
  status="$(curl -s -D "$WORK/h" -o "$WORK/b" -w '%{http_code}' -H "Host: attacker.example" "$BASE_URL$path")"
  [[ "$status" == 200 ]] || fail "GET $path: HTTP $status"
  grep -qi '^content-type: application/json' "$WORK/h" || fail "GET $path: not JSON: $(cat "$WORK/h")"
  grep -qi '^cache-control:.*public' "$WORK/h" || fail "GET $path: not cacheable: $(cat "$WORK/h")"
  jq -e --arg r "$RESOURCE" --arg i "$ISSUER" '. == {resource: $r, authorization_servers: [$i],
      scopes_supported: ["inventory:read"], bearer_methods_supported: ["header"],
      resource_name: "secure-mcp-server inventory"}' "$WORK/b" >/dev/null \
    || fail "GET $path: unexpected metadata (or it followed the Host header): $(cat "$WORK/b")"
done
pass "protected resource metadata at both paths, public, cacheable, independent of the Host header"

# --- JSON-RPC over HTTP ----------------------------------------------------------------------

# body METHOD [PARAMS_JSON]
body() {
  local params="${2:-}"
  [[ -n "$params" ]] || params="{}"
  REQUEST_ID=$((REQUEST_ID + 1))
  jq -cn --arg m "$1" --argjson id "$REQUEST_ID" --argjson p "$params" --arg v "$PROTOCOL_VERSION" \
    '{jsonrpc: "2.0", id: $id, method: $m, params: ($p + {_meta: {
        "io.modelcontextprotocol/protocolVersion": $v,
        "io.modelcontextprotocol/clientCapabilities": {}}})}'
}

# send TOKEN METHOD NAME BODY: POSTs to /mcp; status in $WORK/status, headers in $WORK/h, body in $WORK/b.
send() {
  local headers=(-H "Content-Type: application/json" -H "Accept: application/json, text/event-stream"
                 -H "MCP-Protocol-Version: $PROTOCOL_VERSION" -H "Mcp-Method: $2")
  [[ -n "$1" ]] && headers+=(-H "Authorization: Bearer $1")
  [[ -n "$3" ]] && headers+=(-H "Mcp-Name: $3")
  curl -s -D "$WORK/h" -o "$WORK/b" -w '%{http_code}' -X POST "$MCP_URL" "${headers[@]}" --data "$4" \
    >"$WORK/status" || fail "$2 $3: request failed (is the server running at $MCP_URL?)"
}

# rpc METHOD [TOOL_NAME] [PARAMS_JSON]: with the full token; prints the result, fails on errors.
rpc() {
  send "$TOKEN" "$1" "${2:-}" "$(body "$1" "${3:-}")"
  [[ "$(cat "$WORK/status")" == 200 ]] || fail "$1 ${2:-}: HTTP $(cat "$WORK/status"): $(cat "$WORK/b")"
  jq -e 'has("result")' "$WORK/b" >/dev/null || fail "$1 ${2:-}: no result: $(cat "$WORK/b")"
  jq -c .result "$WORK/b"
}

tool_body() { body tools/call "$(jq -cn --arg n "$1" --argjson a "$2" '{name: $n, arguments: $a}')"; }

# call TOOL ARGUMENTS_JSON: tools/call that must succeed; prints structuredContent.
call() {
  local result
  result="$(rpc tools/call "$1" "$(jq -cn --arg n "$1" --argjson a "$2" '{name: $n, arguments: $a}')")" || exit 1
  [[ "$(jq -r '.isError // false' <<<"$result")" == false ]] || fail "$1 returned a tool error: $result"
  jq -c .structuredContent <<<"$result"
}

# check DESCRIPTION JSON JQ_FILTER: the filter must evaluate to true.
check() {
  jq -e "$3" >/dev/null <<<"$2" || fail "$1: expected ($3) in $2"
  pass "$1"
}

# challenge: the one WWW-Authenticate header of the last response.
challenge() {
  local values
  values="$(grep -i '^www-authenticate:' "$WORK/h" | sed 's/^[^:]*: *//; s/\r$//')"
  [[ "$(grep -c . <<<"$values")" == 1 ]] || fail "expected exactly one WWW-Authenticate header, got: $values"
  echo "$values"
}

# --- authorization: refusals ---------------------------------------------------------------

search_args='{"query": "wall plug"}'

send "" tools/call search_items "$(tool_body search_items "$search_args")"
[[ "$(cat "$WORK/status")" == 401 ]] || fail "no token: expected 401, got $(cat "$WORK/status")"
[[ "$(challenge)" == "Bearer resource_metadata=\"$METADATA_URL\", scope=\"inventory:read\"" ]] \
  || fail "no token: unexpected challenge: $(challenge)"
pass "no token: 401 with resource_metadata and scope, no error code"

send "not-a-valid-token" tools/call search_items "$(tool_body search_items "$search_args")"
[[ "$(cat "$WORK/status")" == 401 && "$(challenge)" == *'error="invalid_token"'* ]] \
  || fail "invalid token: expected 401 invalid_token, got $(cat "$WORK/status"): $(challenge)"
pass "invalid token: 401 invalid_token"

reserve_args="{\"sku\": \"$SKU\", \"warehouse\": \"$WAREHOUSE\", \"quantity\": 1, \"idempotency_key\": \"$KEY\"}"

send "$READ_TOKEN" tools/call reserve_stock "$(tool_body reserve_stock "$reserve_args")"
[[ "$(cat "$WORK/status")" == 403 ]] || fail "read token, reserve_stock: expected 403, got $(cat "$WORK/status")"
[[ "$(challenge)" == "Bearer error=\"insufficient_scope\", scope=\"inventory:write\", resource_metadata=\"$METADATA_URL\""* ]] \
  || fail "read token, reserve_stock: unexpected challenge: $(challenge)"
pass "inventory:read token cannot reserve: 403 insufficient_scope, scope=\"inventory:write\""

send "$WRITE_TOKEN" tools/call list_audit_events "$(tool_body list_audit_events '{"limit": 1}')"
[[ "$(cat "$WORK/status")" == 403 && "$(challenge)" == *'scope="audit:read"'* ]] \
  || fail "write token, list_audit_events: expected 403 for audit:read, got $(cat "$WORK/status"): $(challenge)"
pass "inventory:write token cannot read the audit log: 403, scope=\"audit:read\""

# The header says a read tool, the body asks for a write: the body decides, the mismatch is refused.
send "$READ_TOKEN" tools/call search_items "$(tool_body reserve_stock "$reserve_args")"
[[ "$(cat "$WORK/status")" == 400 ]] || fail "Mcp-Name/body mismatch: expected 400, got $(cat "$WORK/status")"
pass "Mcp-Name: search_items with a reserve_stock body is rejected (400)"

# --- the tools, with a token that has every scope --------------------------------------------

discover="$(rpc server/discover)" || exit 1
check "server/discover offers $PROTOCOL_VERSION and tools" "$discover" \
  "(.supportedVersions | index(\"$PROTOCOL_VERSION\")) != null and (.capabilities | has(\"tools\"))"

tools="$(rpc tools/list)" || exit 1
check "tools/list has exactly the four tools, each with an output schema" "$tools" \
  '([.tools[].name] | sort) == ["get_stock_level", "list_audit_events", "reserve_stock", "search_items"]
   and all(.tools[]; has("outputSchema"))'

search="$(call search_items "$search_args")" || exit 1
check "search_items finds $SKU" "$search" "any(.items[]; .sku == \"$SKU\")"

level() { call get_stock_level "{\"sku\": \"$SKU\", \"warehouse\": \"$WAREHOUSE\"}"; }
before="$(level)" || exit 1
check "get_stock_level reports $SKU in $WAREHOUSE" "$before" \
  "(.levels | length) == 1 and .levels[0].warehouse == \"$WAREHOUSE\" and .levels[0].available >= 0"
[[ "$(jq '.levels[0].available' <<<"$before")" -ge 1 ]] \
  || fail "no $SKU left in $WAREHOUSE after many runs; reset with: docker compose down -v"

first="$(call reserve_stock "$reserve_args")" || exit 1
check "reserve_stock reserves 1 (first call, not a replay)" "$first" \
  '.status == "RESERVED" and .quantity == 1 and .replayed == false'

second="$(call reserve_stock "$reserve_args")" || exit 1
check "reserve_stock with the same key is a replay of the first" "$second" \
  ".status == \"RESERVED\" and .replayed == true and .reserved_at == $(jq '.reserved_at' <<<"$first")"

after="$(level)" || exit 1
expected=$(( $(jq '.levels[0].reserved' <<<"$before") + 1 ))
check "stock was reserved once, not twice (the refused calls reserved nothing)" "$after" \
  ".levels[0].reserved == $expected"

audit="$(call list_audit_events "{\"actor\": \"$USER_ID\", \"limit\": 2}")" || exit 1
check "list_audit_events shows the call and its replay under the token's user and client" "$audit" \
  "[.events[] | select(.action == \"reserve_stock\" and .details.idempotency_key == \"$KEY\")
   | [.details.replayed, .actor, .client_id]] == [[true, \"$USER_ID\", \"smoke-test\"], [false, \"$USER_ID\", \"smoke-test\"]]"

denied="$(call list_audit_events "{\"actor\": \"$USER_ID-reader\", \"limit\": 1}")" || exit 1
check "the refused reservation is in the audit log as DENIED, without the token" "$denied" \
  ".events[0] | .outcome == \"DENIED\" and .action == \"reserve_stock\"
   and .details.reason == \"insufficient_scope\" and (tostring | contains(\"$READ_TOKEN\") | not)"

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$MCP_URL" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" -H "Mcp-Method: tools/list" -H "Authorization: Bearer $TOKEN" \
  --data '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}')"
[[ "$status" == 400 ]] || fail "request without MCP-Protocol-Version: expected HTTP 400, got $status"
pass "request without MCP-Protocol-Version is rejected (400)"

echo "Smoke test passed against $MCP_URL"
