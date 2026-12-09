#!/usr/bin/env bash
# End-to-end smoke test: start the local stack, sign in the way a browser does, get tokens
# from the authorization server with the code flow (PKCE, consent, resource indicator),
# then call every tool over HTTP the way a 2026-07-28 client does and check the
# authorization rules (docs/adr/0007, 0008). Fails (non-zero exit) on the first wrong answer.
#
#   cp .env.example .env    # once
#   scripts/smoke-test.sh
#
# Needs docker (with compose), curl, jq and openssl. Environment:
#   MCP_URL       server to test (default http://127.0.0.1:8080/mcp)
#   AUTH_URL      authorization server (default http://127.0.0.1:9000)
#   SKIP_COMPOSE  set to 1 to test an already running stack without starting compose
#   DEMO_CLERK_PASSWORD, DEMO_AUDITOR_PASSWORD  default: read from .env
#
# Data is kept between runs: each run reserves 1 unit of FST-1006 in CENTRAL (450 in the
# demo seed). To start from fresh demo data: docker compose down -v
set -euo pipefail

MCP_URL="${MCP_URL:-http://127.0.0.1:8080/mcp}"
AUTH_URL="${AUTH_URL:-http://127.0.0.1:9000}"
BASE_URL="${MCP_URL%/mcp}"
PROTOCOL_VERSION="2026-07-28"
# What docker-compose.yml configures: the canonical resource and the issuer, as tokens and
# metadata must state them (not the 127.0.0.1 addresses this script happens to use).
RESOURCE="http://localhost:8080/mcp"
ISSUER="http://localhost:9000"
METADATA_URL="http://localhost:8080/.well-known/oauth-protected-resource/mcp"
# The client docker-compose.yml pre-registers for this test.
CLIENT_ID="smoke-test"
REDIRECT_URI="http://127.0.0.1:1/callback"
SKU="FST-1006"
WAREHOUSE="CENTRAL"
RUN="$(date +%s)-$RANDOM"
KEY="smoke-$RUN"
REQUEST_ID=0

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

for tool in curl jq openssl; do
  command -v "$tool" >/dev/null || fail "$tool is required (on Windows, use scripts/smoke-test.ps1)"
done

cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The demo passwords: from the environment, else from .env.
env_value() { sed -n "s/^$1=//p" .env 2>/dev/null | tail -1; }
CLERK_PASSWORD="${DEMO_CLERK_PASSWORD:-$(env_value DEMO_CLERK_PASSWORD)}"
AUDITOR_PASSWORD="${DEMO_AUDITOR_PASSWORD:-$(env_value DEMO_AUDITOR_PASSWORD)}"
[[ -n "$CLERK_PASSWORD" && -n "$AUDITOR_PASSWORD" ]] || fail "demo passwords not found: copy .env.example to .env"

if [[ "${SKIP_COMPOSE:-0}" != 1 ]]; then
  command -v docker >/dev/null || fail "docker is required"
  [[ -f .env ]] || fail ".env not found: run  cp .env.example .env"
  echo "Starting the stack (docker compose up -d --build --wait)..."
  # --wait returns once every service's healthcheck passes, and fails if one never does.
  docker compose up -d --build --wait --wait-timeout 240 \
    || { docker compose logs --tail 50 auth-server mcp-server >&2 || true; fail "stack did not become healthy"; }
fi

for url in "$BASE_URL" "$AUTH_URL"; do
  health="$(curl -sf "$url/actuator/health")" || fail "health endpoint not reachable at $url/actuator/health"
  [[ "$(jq -r .status <<<"$health")" == UP ]] || fail "health at $url is not UP: $health"
done
pass "health is UP on mcp-server and auth-server"

# --- authorization server metadata (RFC 8414) --------------------------------------------------

as_metadata="$(curl -sf -H "Host: attacker.example:9000" "$AUTH_URL/.well-known/oauth-authorization-server")" \
  || fail "authorization server metadata not reachable"
check_metadata() {
  jq -e --arg i "$ISSUER" '.issuer == $i and .authorization_endpoint == "\($i)/oauth2/authorize"
      and .token_endpoint == "\($i)/oauth2/token" and .jwks_uri == "\($i)/oauth2/jwks"
      and .revocation_endpoint == "\($i)/oauth2/revoke" and .registration_endpoint == "\($i)/oauth2/register"
      and .code_challenge_methods_supported == ["S256"] and .response_types_supported == ["code"]
      and .token_endpoint_auth_methods_supported == ["none"]
      and .authorization_response_iss_parameter_supported == true
      and .client_id_metadata_document_supported == true' >/dev/null <<<"$1"
}
check_metadata "$as_metadata" || fail "unexpected authorization server metadata (or it followed the Host header): $as_metadata"
checked="with a spoofed Host header"
if [[ "${SKIP_COMPOSE:-0}" != 1 ]]; then
  # Inside the compose network, by its service name (busybox wget in the mcp-server image).
  internal="$(docker compose exec -T mcp-server wget -qO- http://auth-server:9000/.well-known/oauth-authorization-server)" \
    || fail "could not reach auth-server:9000 from mcp-server"
  check_metadata "$internal" || fail "metadata fetched as auth-server:9000 differs: $internal"
  checked="$checked, and as auth-server:9000 inside the compose network"
fi
pass "authorization server metadata names the configured issuer whichever way it is fetched ($checked)"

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

# --- a scripted browser: sign-in, consent, code flow -------------------------------------------

enc() { jq -rn --arg v "$1" '$v | @uri'; }
# param NAME URL: a query parameter of a URL, percent-decoded.
param() {
  local v
  v="$(sed -n "s/.*[?&]$1=\([^&]*\).*/\1/p" <<<"$2")"
  v="${v//+/ }"
  printf '%b' "${v//%/\\x}"
}
# field NAME HTML: the value of the first form field with that name.
field() { grep -o "name=\"$1\" value=\"[^\"]*\"" <<<"$2" | head -1 | sed 's/.*value="//; s/"$//'; }
# browser JAR ARGS...: curl with that user's cookies, never following redirects.
browser() { local jar="$1"; shift; curl -s -c "$jar" -b "$jar" "$@"; }
verifier() { openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n'; }
challenge() { printf %s "$1" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n'; }

# sign_in JAR USERNAME PASSWORD: fills in the sign-in form as a person would.
sign_in() {
  local page csrf location
  page="$(browser "$1" "$AUTH_URL/login")" || fail "sign-in page not reachable"
  csrf="$(field _csrf "$page")"
  [[ -n "$csrf" ]] || fail "no CSRF token on the sign-in page"
  location="$(browser "$1" -o /dev/null -w '%{redirect_url}' --data-urlencode "username=$2" \
    --data-urlencode "password=$3" --data-urlencode "_csrf=$csrf" "$AUTH_URL/login")"
  [[ -n "$location" && "$location" != *"/login"* ]] || fail "sign-in as $2 failed: redirected to $location"
}

# authorize JAR SCOPE VERIFIER [RESOURCE]: the authorization request; on the consent page,
# allows everything offered. Prints where the user ends up: the redirect back to the client.
authorize() {
  local query location page state csrf scopes=()
  query="response_type=code&client_id=$CLIENT_ID&redirect_uri=$(enc "$REDIRECT_URI")&scope=$(enc "$2")"
  query+="&state=state-$RANDOM&code_challenge=$(challenge "$3")&code_challenge_method=S256&resource=$(enc "${4:-$RESOURCE}")"
  location="$(browser "$1" -o /dev/null -w '%{redirect_url}' -H "Accept: text/html" "$AUTH_URL/oauth2/authorize?$query")"
  if [[ "$location" == *"/oauth2/consent"* ]]; then
    page="$(browser "$1" "$location")"
    state="$(field state "$page")" csrf="$(field _csrf "$page")"
    while read -r scope; do
      [[ -n "$scope" ]] && scopes+=(--data-urlencode "scope=$scope")
    done < <(grep -o 'type="checkbox" name="scope" value="[^"]*"' <<<"$page" | sed 's/.*value="//; s/"$//')
    location="$(browser "$1" -o /dev/null -w '%{redirect_url}' --data-urlencode "client_id=$CLIENT_ID" \
      --data-urlencode "state=$state" --data-urlencode "_csrf=$csrf" ${scopes[@]+"${scopes[@]}"} \
      "$AUTH_URL/oauth2/authorize")"
  fi
  echo "$location"
}

# tokens JAR SCOPE: the whole code flow; prints the token response.
tokens() {
  local v location code
  v="$(verifier)"
  location="$(authorize "$1" "$2" "$v")"
  [[ "$location" == "$REDIRECT_URI?"* ]] || fail "authorization for '$2' did not return to the client: $location"
  [[ "$(param iss "$location")" == "$ISSUER" ]] || fail "the authorization response has no iss=$ISSUER (RFC 9207): $location"
  code="$(param code "$location")"
  [[ -n "$code" ]] || fail "no code in $location"
  curl -s "$AUTH_URL/oauth2/token" --data-urlencode grant_type=authorization_code --data-urlencode "code=$code" \
    --data-urlencode "redirect_uri=$REDIRECT_URI" --data-urlencode "client_id=$CLIENT_ID" \
    --data-urlencode "code_verifier=$v" --data-urlencode "resource=$RESOURCE"
}

# refresh REFRESH_TOKEN: prints the token response.
refresh() {
  curl -s "$AUTH_URL/oauth2/token" --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$1" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "resource=$RESOURCE"
}

# claims TOKEN / header TOKEN: the JWT payload or header as JSON (base64url, padding restored).
jwt_part() {
  jq -R --argjson i "$2" 'split(".")[$i] | gsub("-"; "+") | gsub("_"; "/") | (length) as $n
         | . + ("===" | .[0:((4 - $n % 4) % 4)]) | @base64d | fromjson' <<<"$1"
}
claims() { jwt_part "$1" 1; }
header() { jwt_part "$1" 0; }

location="$(authorize "$WORK/anonymous.cookies" "inventory:read" "$(verifier)")"
[[ "$location" == *"/login" ]] || fail "a request without a session was not sent to sign in: $location"
CLERK="$WORK/clerk.cookies" AUDITOR="$WORK/auditor.cookies"
location="$(browser "$CLERK" -o /dev/null -w '%{redirect_url}' --data-urlencode "username=demo-clerk" \
  --data-urlencode "password=wrong-password-$RUN" --data-urlencode "_csrf=$(field _csrf "$(browser "$CLERK" "$AUTH_URL/login")")" \
  "$AUTH_URL/login")"
[[ "$location" == *"/login?error"* ]] || fail "a wrong password was not refused: $location"
pass "no session: sent to sign in; a wrong password is refused"

sign_in "$CLERK" demo-clerk "$CLERK_PASSWORD"
sign_in "$AUDITOR" demo-auditor "$AUDITOR_PASSWORD"
pass "demo-clerk and demo-auditor signed in through the form, with its CSRF token"

FULL="$(tokens "$AUDITOR" "inventory:read inventory:write audit:read")"
READ="$(tokens "$CLERK" "inventory:read")"
WRITE="$(tokens "$AUDITOR" "inventory:write")"
for response in "$FULL" "$READ" "$WRITE"; do
  jq -e '.access_token and .refresh_token and .token_type == "Bearer"' >/dev/null <<<"$response" \
    || fail "token request failed: $response"
done
TOKEN="$(jq -r .access_token <<<"$FULL")"
READ_TOKEN="$(jq -r .access_token <<<"$READ")"
WRITE_TOKEN="$(jq -r .access_token <<<"$WRITE")"
pass "code flow with PKCE, consent and the resource indicator issued access and refresh tokens"

token_ok="$(jq -n --argjson h "$(header "$TOKEN")" --argjson c "$(claims "$TOKEN")" \
  --arg i "$ISSUER" --arg r "$RESOURCE" --arg client "$CLIENT_ID" \
  '$h.typ == "at+jwt" and $h.alg == "RS256" and ($h.kid | length > 0)
   and $c.iss == $i and $c.aud == $r and $c.client_id == $client
   and ($c.scope | split(" ") | sort) == ["audit:read", "inventory:read", "inventory:write"]
   and ($c.sub | test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))
   and ($c.exp - $c.iat) == 600')"
[[ "$token_ok" == true ]] || fail "unexpected access token: $(header "$TOKEN") $(claims "$TOKEN")"
pass "access token: typ at+jwt, RS256 with a kid, iss and aud as configured, sub is a user id, 10 minutes"
AUDITOR_SUB="$(claims "$TOKEN" | jq -r .sub)"
CLERK_SUB="$(claims "$READ_TOKEN" | jq -r .sub)"

# A clerk may not grant audit:read: it is dropped, not refused, and never in the token.
clerk_audit="$(tokens "$CLERK" "inventory:read audit:read")"
[[ "$(jq -r .scope <<<"$clerk_audit")" == "inventory:read" \
   && "$(claims "$(jq -r .access_token <<<"$clerk_audit")" | jq -r .scope)" == "inventory:read" ]] \
  || fail "a clerk's request for audit:read was not narrowed to inventory:read: $clerk_audit"
pass "demo-clerk asking for audit:read gets inventory:read only (role rule)"

# A token for some other resource is refused at the authorization endpoint (RFC 8707).
location="$(authorize "$CLERK" "inventory:read" "$(verifier)" "https://elsewhere.example/mcp")"
[[ "$(param error "$location")" == invalid_target && "$(param iss "$location")" == "$ISSUER" ]] \
  || fail "a request for another resource was not refused with invalid_target: $location"
pass "a token for another resource is refused: invalid_target, with iss"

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

# challenge_header: the one WWW-Authenticate header of the last response.
challenge_header() {
  local values
  values="$(grep -i '^www-authenticate:' "$WORK/h" | sed 's/^[^:]*: *//; s/\r$//')"
  [[ "$(grep -c . <<<"$values")" == 1 ]] || fail "expected exactly one WWW-Authenticate header, got: $values"
  echo "$values"
}

# --- authorization at mcp-server: refusals -----------------------------------------------------

search_args='{"query": "wall plug"}'

send "" tools/call search_items "$(tool_body search_items "$search_args")"
[[ "$(cat "$WORK/status")" == 401 ]] || fail "no token: expected 401, got $(cat "$WORK/status")"
[[ "$(challenge_header)" == "Bearer resource_metadata=\"$METADATA_URL\", scope=\"inventory:read\"" ]] \
  || fail "no token: unexpected challenge: $(challenge_header)"
pass "no token: 401 with resource_metadata and scope, no error code"

send "not-a-valid-token" tools/call search_items "$(tool_body search_items "$search_args")"
[[ "$(cat "$WORK/status")" == 401 && "$(challenge_header)" == *'error="invalid_token"'* ]] \
  || fail "invalid token: expected 401 invalid_token, got $(cat "$WORK/status"): $(challenge_header)"
pass "invalid token: 401 invalid_token"

reserve_args="{\"sku\": \"$SKU\", \"warehouse\": \"$WAREHOUSE\", \"quantity\": 1, \"idempotency_key\": \"$KEY\"}"

send "$READ_TOKEN" tools/call reserve_stock "$(tool_body reserve_stock "$reserve_args")"
[[ "$(cat "$WORK/status")" == 403 ]] || fail "read token, reserve_stock: expected 403, got $(cat "$WORK/status")"
[[ "$(challenge_header)" == "Bearer error=\"insufficient_scope\", scope=\"inventory:write\", resource_metadata=\"$METADATA_URL\""* ]] \
  || fail "read token, reserve_stock: unexpected challenge: $(challenge_header)"
pass "inventory:read token cannot reserve: 403 insufficient_scope, scope=\"inventory:write\""

send "$WRITE_TOKEN" tools/call list_audit_events "$(tool_body list_audit_events '{"limit": 1}')"
[[ "$(cat "$WORK/status")" == 403 && "$(challenge_header)" == *'scope="audit:read"'* ]] \
  || fail "write token, list_audit_events: expected 403 for audit:read, got $(cat "$WORK/status"): $(challenge_header)"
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

audit="$(call list_audit_events "{\"actor\": \"$AUDITOR_SUB\", \"limit\": 2}")" || exit 1
check "list_audit_events shows the call and its replay under the token's user and client" "$audit" \
  "[.events[] | select(.action == \"reserve_stock\" and .details.idempotency_key == \"$KEY\")
   | [.details.replayed, .actor, .client_id]] == [[true, \"$AUDITOR_SUB\", \"$CLIENT_ID\"], [false, \"$AUDITOR_SUB\", \"$CLIENT_ID\"]]"

denied="$(call list_audit_events "{\"actor\": \"$CLERK_SUB\", \"limit\": 1}")" || exit 1
check "the refused reservation is in the audit log as DENIED, without the token" "$denied" \
  ".events[0] | .outcome == \"DENIED\" and .action == \"reserve_stock\"
   and .details.reason == \"insufficient_scope\" and (tostring | contains(\"$READ_TOKEN\") | not)"

# The protocol headers are not optional: without MCP-Protocol-Version the server must refuse.
status="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$MCP_URL" -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" -H "Mcp-Method: tools/list" -H "Authorization: Bearer $TOKEN" \
  --data '{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}')"
[[ "$status" == 400 ]] || fail "request without MCP-Protocol-Version: expected HTTP 400, got $status"
pass "request without MCP-Protocol-Version is rejected (400)"

# --- refresh tokens: rotation, reuse detection, revocation --------------------------------------

old_refresh="$(jq -r .refresh_token <<<"$FULL")"
rotated="$(refresh "$old_refresh")"
jq -e '.access_token and .refresh_token' >/dev/null <<<"$rotated" || fail "refresh failed: $rotated"
new_refresh="$(jq -r .refresh_token <<<"$rotated")"
[[ "$new_refresh" != "$old_refresh" ]] || fail "the refresh token was not rotated"
TOKEN="$(jq -r .access_token <<<"$rotated")"
rpc tools/list >/dev/null
pass "refresh rotates the refresh token, and the new access token works at mcp-server"

[[ "$(refresh "$old_refresh" | jq -r .error)" == invalid_grant ]] || fail "a spent refresh token was accepted"
[[ "$(refresh "$new_refresh" | jq -r .error)" == invalid_grant ]] \
  || fail "reusing a spent refresh token did not end its family: the newer token still works"
pass "a spent refresh token is refused and ends its whole family"

family="$(tokens "$CLERK" "inventory:read")"
revocable="$(jq -r .refresh_token <<<"$family")"
status="$(curl -s -o /dev/null -w '%{http_code}' "$AUTH_URL/oauth2/revoke" --data-urlencode "token=$revocable" \
  --data-urlencode "client_id=$CLIENT_ID")"
[[ "$status" == 200 && "$(refresh "$revocable" | jq -r .error)" == invalid_grant ]] \
  || fail "revoking a refresh token (HTTP $status) did not stop it"
status="$(curl -s -o /dev/null -w '%{http_code}' "$AUTH_URL/oauth2/revoke" --data-urlencode "token=unknown-$RUN" \
  --data-urlencode "client_id=$CLIENT_ID")"
[[ "$status" == 200 ]] || fail "revoking an unknown token: expected 200 (RFC 7009), got $status"
pass "revocation (RFC 7009): a revoked refresh token stops working; an unknown token gets 200"

echo "Smoke test passed against $MCP_URL and $AUTH_URL"
