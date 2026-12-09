#!/usr/bin/env bash
# MCP Inspector end to end: an unmodified MCP Inspector CLI connects to mcp-server with no
# token, reads the 401, discovers the authorization server, registers itself, and runs the
# code flow with PKCE. This script plays only the person at the browser: it signs in as
# demo-clerk and allows the consent page. Inspector then exchanges the code and calls tools.
#
#   docker compose up -d --build --wait    # the local stack, first
#   scripts/inspector-e2e.sh
#
# KEEP_WORK=1 keeps the temp directory (Inspector output and its OAuth trace) for debugging.
#
# Needs node (npx), curl, and the local stack running. Inspector's state goes to a temp
# directory (secrets too: never the OS keychain or ~/.mcp-inspector), and it is told not
# to open a browser.
set -euo pipefail

INSPECTOR="@modelcontextprotocol/inspector@${INSPECTOR_VERSION:-2.18.0}"
MCP_URL="${MCP_URL:-http://localhost:8080/mcp}"
AUTH_URL="${AUTH_URL:-http://127.0.0.1:9000}"
CALLBACK_URL="http://127.0.0.1:6276/oauth/callback"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

cd "$(dirname "$0")/.."
for tool in npx node curl; do command -v "$tool" >/dev/null || fail "$tool is required"; done
CLERK_PASSWORD="${DEMO_CLERK_PASSWORD:-$(sed -n 's/^DEMO_CLERK_PASSWORD=//p' .env 2>/dev/null | tail -1)}"
[[ -n "$CLERK_PASSWORD" ]] || fail "DEMO_CLERK_PASSWORD not found: copy .env.example to .env"

WORK="$(mktemp -d)"
trap 'kill "${inspector_pid:-}" 2>/dev/null || true; [[ -n "${KEEP_WORK:-}" ]] || rm -rf "$WORK"; [[ -z "${KEEP_WORK:-}" ]] || echo "kept $WORK" >&2' EXIT
export MCP_STORAGE_DIR="$WORK/storage" MCP_CATALOG_PATH="$WORK/catalog.json" \
  MCP_CLIENT_CONFIG_PATH="$WORK/client.json" MCP_INSPECTOR_OAUTH_STATE_PATH="$WORK/oauth.json" \
  MCP_OAUTH_CALLBACK_URL="$CALLBACK_URL" MCP_AUTO_OPEN_ENABLED=false NO_COLOR=1 \
  MCP_INSPECTOR_SECRET_STORE=file

# Inspector only starts an interactive login on a terminal. This wrapper says stderr is one,
# so it prints the authorization URL (and, with auto-open off, opens nothing), then runs
# Inspector's own CLI entry point with the arguments given.
cat >"$WORK/inspector.mjs" <<'EOF'
import { delimiter, join } from 'node:path';
import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
const cli = process.env.PATH.split(delimiter).map(dir =>
    join(dir, '..', '@modelcontextprotocol', 'inspector', 'clients', 'cli', 'build', 'index.js')).find(existsSync);
if (!cli) { console.error('Inspector CLI not found on the npx PATH'); process.exit(2); }
process.stderr.isTTY = true;
const { runCli, handleError } = await import(pathToFileURL(cli).href);
await runCli(['node', 'inspector-cli', ...process.argv.slice(2)]).then(() => process.exit(0)).catch(handleError);
EOF

# The server entry: protocol 2026-07-28, and on 403 insufficient_scope a new authorization
# for the wider scope (the step-up the MCP spec describes).
cat >"$WORK/servers.json" <<JSON
{ "mcpServers": { "inventory": { "type": "http", "url": "$MCP_URL", "protocolEra": "modern",
    "oauth": { "onInsufficientScope": "reauthorize", "scopeOnRefresh": true } } } }
JSON

# inspector ARGS...: one Inspector CLI run against mcp-server, output in $WORK/out and $WORK/err.
inspector() {
  npx -y -p "$INSPECTOR" node "$WORK/inspector.mjs" --cli --config "$WORK/servers.json" --server inventory \
    --oauth-debug "$@" >"$WORK/out" 2>"$WORK/err"
}

# --- the scripted person at the browser ------------------------------------------------------

field() { grep -o "name=\"$1\" value=\"[^\"]*\"" <<<"$2" | head -1 | sed 's/.*value="//; s/"$//'; }
browser() { curl -s -c "$WORK/cookies" -b "$WORK/cookies" "$@"; }

sign_in() {
  local csrf location
  csrf="$(field _csrf "$(browser "$AUTH_URL/login")")"
  [[ -n "$csrf" ]] || fail "no CSRF token on the sign-in page"
  location="$(browser -o /dev/null -w '%{redirect_url}' --data-urlencode "username=demo-clerk" \
    --data-urlencode "password=$CLERK_PASSWORD" --data-urlencode "_csrf=$csrf" "$AUTH_URL/login")"
  [[ -n "$location" && "$location" != *"/login"* ]] || fail "sign-in as demo-clerk failed: $location"
}

# answer URL: the person at the browser. Opens Inspector's authorization URL and, on the
# consent page, allows everything it offers (nothing, if the role allows nothing: a denial).
# Then follows the redirect back to Inspector's loopback callback, as the browser would.
# Sets OFFERED (the scopes the consent page offered) and REDIRECT (the redirect to Inspector).
answer() {
  local page scopes=()
  OFFERED=""
  # Same host as the sign-in, so the session cookie goes along.
  REDIRECT="$(browser -o /dev/null -w '%{redirect_url}' -H "Accept: text/html" "${1/http:\/\/localhost:9000/$AUTH_URL}")"
  if [[ "$REDIRECT" == *"/oauth2/consent"* ]]; then
    page="$(browser "$REDIRECT")"
    grep -q "MCP Inspector" <<<"$page" || fail "the consent page does not name the client"
    OFFERED="$(grep -o 'type="checkbox" name="scope" value="[^"]*"' <<<"$page" | sed 's/.*value="//; s/"$//' | tr '\n' ' ')"
    OFFERED="${OFFERED% }"
    for scope in $OFFERED; do scopes+=(--data-urlencode "scope=$scope"); done
    REDIRECT="$(browser -o /dev/null -w '%{redirect_url}' --data-urlencode "client_id=$(field client_id "$page")" \
      --data-urlencode "state=$(field state "$page")" --data-urlencode "_csrf=$(field _csrf "$page")" \
      ${scopes[@]+"${scopes[@]}"} "$AUTH_URL/oauth2/authorize")"
  fi
  [[ "$REDIRECT" == "$CALLBACK_URL?"* ]] || fail "the authorization did not return to Inspector: $REDIRECT"
  [[ "$REDIRECT" == *"iss=http%3A%2F%2Flocalhost%3A9000"* ]] || fail "no iss in the authorization response: $REDIRECT"
  curl -s -o /dev/null "$REDIRECT" || fail "Inspector's callback at $CALLBACK_URL did not answer"
}

# with_login ARGS...: runs Inspector, which must start a login; answers it; returns
# Inspector's exit code. URL is the authorization request Inspector made.
with_login() {
  local pid
  : >"$WORK/err"
  # Inspector asks before a step-up ("Proceed with step-up authorization? [y/N]"): the person says yes.
  inspector "$@" <<<"y" &
  pid=$!
  inspector_pid=$pid
  URL=""
  for _ in $(seq 1 120); do
    URL="$(grep -o 'http://localhost:9000/oauth2/authorize?[^[:space:]]*' "$WORK/err" 2>/dev/null | head -1 || true)"
    [[ -n "$URL" ]] && break
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.5
  done
  [[ -n "$URL" ]] || { cat "$WORK/out" "$WORK/err" >&2; fail "Inspector did not start a login for: $*"; }
  answer "$URL"
  local code=0
  wait "$pid" || code=$?
  inspector_pid=""
  return "$code"
}

requested() { sed -n 's/.*[?&]scope=\([^&]*\).*/\1/p' <<<"$1" | sed 's/%3A/:/g; s/+/ /g; s/%20/ /g'; }

# --- 1. no token yet: Inspector discovers, registers and logs in; search_items ------------------

sign_in
with_login --method tools/call --tool-name search_items --tool-arg query=hammer \
  || { cat "$WORK/err" >&2; fail "Inspector failed after the login"; }
grep -q "client registration: POST http://localhost:9000/oauth2/register" "$WORK/err" \
  || fail "Inspector did not register through DCR: $(cat "$WORK/err")"
grep -q "resource=http%3A%2F%2Flocalhost%3A8080%2Fmcp" <<<"$URL" || fail "Inspector's request has no resource indicator: $URL"
grep -q "code_challenge_method=S256" <<<"$URL" || fail "Inspector's request has no S256 PKCE: $URL"
grep -q '"sku"' "$WORK/out" || { cat "$WORK/out" "$WORK/err" >&2; fail "search_items returned no items"; }
pass "401 -> metadata -> DCR -> sign-in -> consent ($OFFERED) -> code with PKCE and resource -> search_items returned items"

# --- 2. the stored token is reused ---------------------------------------------------------------

inspector --stored-auth-only --method tools/call --tool-name get_stock_level \
  --tool-arg sku=FST-1006 --tool-arg warehouse=CENTRAL || { cat "$WORK/err" >&2; fail "get_stock_level with the stored token failed"; }
grep -q '"levels"' "$WORK/out" || { cat "$WORK/out" >&2; fail "get_stock_level returned no levels"; }
pass "the stored token is reused: get_stock_level returned stock levels without a new login"

# --- 3. step-up: the 403 names inventory:write; consent asks only for what is new ----------------

with_login --method tools/call --tool-name reserve_stock --tool-arg sku=FST-1006 --tool-arg warehouse=CENTRAL \
    --tool-arg quantity=1 --tool-arg "idempotency_key=inspector-$(date +%s)-$RANDOM" \
  || { cat "$WORK/out" "$WORK/err" >&2; fail "reserve_stock failed after stepping up"; }
[[ "$(requested "$URL")" == *"inventory:write"* ]] || fail "Inspector did not ask for inventory:write: $URL"
[[ "$OFFERED" == "inventory:write" ]] || fail "the consent page should ask only for the new scope, offered: $OFFERED"
grep -q '"RESERVED"' "$WORK/out" || { cat "$WORK/out" >&2; fail "reserve_stock did not reserve"; }
pass "step-up: 403 insufficient_scope -> new login for '$(requested "$URL")' -> consent asked only for inventory:write -> RESERVED"

# --- 4. a clerk cannot step up to audit:read -------------------------------------------------------

if with_login --method tools/call --tool-name list_audit_events --tool-arg limit=1; then
  cat "$WORK/out" >&2
  fail "demo-clerk read the audit log"
fi
[[ "$(requested "$URL")" == *"audit:read"* ]] || fail "Inspector did not ask for audit:read: $URL"
# A clerk may not grant audit:read: it is dropped, not refused (docs/adr/0008). The consent
# page has nothing new to offer, and the token carries only what was granted before.
[[ -z "${OFFERED// /}" ]] || fail "the consent page offered a clerk: $OFFERED"
issued="$(grep -o '"scope":"[^"]*"' "$WORK/err" || true)"
[[ -n "$issued" && "$issued" != *"audit:read"* ]] || fail "unexpected token scopes after asking for audit:read: $issued"
grep -q '"events"' "$WORK/out" && fail "demo-clerk got audit events"
pass "a clerk asking for audit:read is offered nothing, gets a token without it ($issued), and the tool stays refused"

echo "MCP Inspector ($INSPECTOR) end to end passed against $MCP_URL"
