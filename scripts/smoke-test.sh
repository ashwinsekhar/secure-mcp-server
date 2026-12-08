#!/usr/bin/env bash
# End-to-end smoke test: start the local stack, then call every tool over HTTP the way a
# 2026-07-28 client does, and fail (non-zero exit) on the first wrong answer.
#
#   cp .env.example .env    # once
#   scripts/smoke-test.sh
#
# Needs docker (with compose), curl and jq. Environment:
#   MCP_URL       server to test (default http://127.0.0.1:8080/mcp)
#   SKIP_COMPOSE  set to 1 to test an already running server without starting compose
#
# Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
# demo seed). To start from fresh demo data: docker compose down -v
set -euo pipefail

MCP_URL="${MCP_URL:-http://127.0.0.1:8080/mcp}"
BASE_URL="${MCP_URL%/mcp}"
PROTOCOL_VERSION="2026-07-28"
SKU="FST-1006"
WAREHOUSE="CENTRAL"
KEY="smoke-$(date +%s)-$RANDOM"
REQUEST_ID=0

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

for tool in curl jq; do
  command -v "$tool" >/dev/null || fail "$tool is required (on Windows, use scripts/smoke-test.ps1)"
done

cd "$(dirname "$0")/.."

if [[ "${SKIP_COMPOSE:-0}" != 1 ]]; then
  command -v docker >/dev/null || fail "docker is required"
  [[ -f .env ]] || fail ".env not found: run  cp .env.example .env"
  echo "Starting the stack (docker compose up -d --build --wait)..."
  # --wait returns once every service's healthcheck passes, and fails if one never does.
  docker compose up -d --build --wait --wait-timeout 180 \
    || { docker compose logs --tail 50 mcp-server >&2 || true; fail "stack did not become healthy"; }
fi

health="$(curl -sf "$BASE_URL/actuator/health")" || fail "health endpoint not reachable at $BASE_URL/actuator/health"
[[ "$(jq -r .status <<<"$health")" == UP ]] || fail "server health is not UP: $health"
pass "health is UP"

# rpc METHOD [TOOL_NAME] [PARAMS_JSON]: one JSON-RPC request with the 2026-07-28 headers.
# Prints the result object; fails on a non-200 status or a JSON-RPC error.
rpc() {
  local method="$1" name="${2:-}" params="${3:-}" body response status
  [[ -n "$params" ]] || params="{}"
  REQUEST_ID=$((REQUEST_ID + 1))
  body="$(jq -cn --arg m "$method" --argjson id "$REQUEST_ID" --argjson p "$params" --arg v "$PROTOCOL_VERSION" \
    '{jsonrpc: "2.0", id: $id, method: $m, params: ($p + {_meta: {
        "io.modelcontextprotocol/protocolVersion": $v,
        "io.modelcontextprotocol/clientCapabilities": {}}})}')"
  local headers=(-H "Content-Type: application/json" -H "Accept: application/json, text/event-stream"
                 -H "MCP-Protocol-Version: $PROTOCOL_VERSION" -H "Mcp-Method: $method")
  [[ -n "$name" ]] && headers+=(-H "Mcp-Name: $name")
  response="$(curl -s -w '\n%{http_code}' -X POST "$MCP_URL" "${headers[@]}" --data "$body")" \
    || fail "$method: request failed (is the server running at $MCP_URL?)"
  status="${response##*$'\n'}"
  response="${response%$'\n'*}"
  [[ "$status" == 200 ]] || fail "$method ${name}: HTTP $status: $response"
  jq -e 'has("result")' >/dev/null <<<"$response" || fail "$method ${name}: no result: $response"
  jq -c .result <<<"$response"
}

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

discover="$(rpc server/discover)" || exit 1
check "server/discover offers $PROTOCOL_VERSION and tools" "$discover" \
  "(.supportedVersions | index(\"$PROTOCOL_VERSION\")) != null and (.capabilities | has(\"tools\"))"

tools="$(rpc tools/list)" || exit 1
check "tools/list has exactly the four tools, each with an output schema" "$tools" \
  '([.tools[].name] | sort) == ["get_stock_level", "list_audit_events", "reserve_stock", "search_items"]
   and all(.tools[]; has("outputSchema"))'

search="$(call search_items '{"query": "wall plug"}')" || exit 1
check "search_items finds $SKU" "$search" "any(.items[]; .sku == \"$SKU\")"

level() { call get_stock_level "{\"sku\": \"$SKU\", \"warehouse\": \"$WAREHOUSE\"}"; }
before="$(level)" || exit 1
check "get_stock_level reports $SKU in $WAREHOUSE" "$before" \
  "(.levels | length) == 1 and .levels[0].warehouse == \"$WAREHOUSE\" and .levels[0].available >= 0"
[[ "$(jq '.levels[0].available' <<<"$before")" -ge 1 ]] \
  || fail "no $SKU left in $WAREHOUSE after many runs; reset with: docker compose down -v"

reserve_args="{\"sku\": \"$SKU\", \"warehouse\": \"$WAREHOUSE\", \"quantity\": 1, \"idempotency_key\": \"$KEY\"}"
first="$(call reserve_stock "$reserve_args")" || exit 1
check "reserve_stock reserves 1 (first call, not a replay)" "$first" \
  '.status == "RESERVED" and .quantity == 1 and .replayed == false'

second="$(call reserve_stock "$reserve_args")" || exit 1
check "reserve_stock with the same key is a replay of the first" "$second" \
  ".status == \"RESERVED\" and .replayed == true and .reserved_at == $(jq '.reserved_at' <<<"$first")"

after="$(level)" || exit 1
expected=$(( $(jq '.levels[0].reserved' <<<"$before") + 1 ))
check "stock was reserved once, not twice" "$after" ".levels[0].reserved == $expected"

audit="$(call list_audit_events '{"actor": "anonymous", "limit": 2}')" || exit 1
check "list_audit_events shows the call and its replay, newest first" "$audit" \
  "[.events[] | select(.action == \"reserve_stock\" and .details.idempotency_key == \"$KEY\") | .details.replayed]
   == [true, false]"

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$MCP_URL" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" -H "Mcp-Method: tools/list" \
  --data '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}')"
[[ "$status" == 400 ]] || fail "request without MCP-Protocol-Version: expected HTTP 400, got $status"
pass "request without MCP-Protocol-Version is rejected (400)"

echo "Smoke test passed against $MCP_URL"
