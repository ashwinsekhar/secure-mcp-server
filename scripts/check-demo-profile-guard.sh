#!/usr/bin/env bash
# The demo profile creates users whose passwords are in .env.example and turns off secure
# cookies, so it must never be what a deployment runs (docs/adr/0008). This checks both
# halves of that:
#   1. neither image enables a profile by default (environment or packaged configuration);
#   2. auth-server started with the demo profile and an https issuer refuses to start,
#      with the guard's message, rather than serving anything.
#
#   scripts/check-demo-profile-guard.sh
#
# Needs docker, and the compose stack's database running (docker compose up), because the
# guard must be what stops startup, not a missing database. Reads the local values in .env.
set -euo pipefail

AUTH_IMAGE="${AUTH_IMAGE:-secure-mcp-auth:local}"
MCP_IMAGE="${MCP_IMAGE:-secure-mcp-server:local}"
NETWORK="${NETWORK:-secure-mcp-server_default}"
GUARD_MESSAGE="The demo profile is for the local stack only"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   $*"; }

cd "$(dirname "$0")/.."
[[ -f .env ]] || fail ".env not found: run  cp .env.example .env"
env_value() { sed -n "s/^$1=//p" .env | tail -1; }

# --- 1. no profile by default ----------------------------------------------------------------

# Spring itself says which profiles are active, whatever enabled them (environment, packaged
# configuration, arguments). Started with no configuration, each image logs that before it
# stops for lack of settings.
for image in "$AUTH_IMAGE" "$MCP_IMAGE"; do
  docker image inspect "$image" >/dev/null 2>&1 || fail "no image $image: build it first (docker compose build)"
  container="$(docker run -d "$image")"
  timeout 120 docker wait "$container" >/dev/null || true
  logs="$(docker logs "$container" 2>&1)"
  docker rm -f "$container" >/dev/null
  grep -q 'No active profile set, falling back to 1 default profile: "default"' <<<"$logs" \
    || fail "$image does not start with the default profile only:"$'\n'"$(grep -i "profile" <<<"$logs" | head -5)"
  ! grep -q "Tomcat started on port" <<<"$logs" || fail "$image started without any configuration"
done
pass "neither image enables a Spring profile by default ($AUTH_IMAGE, $MCP_IMAGE)"

# --- 2. the demo profile with a real issuer refuses to start -------------------------------------

db="$(env_value POSTGRES_DB)" user="$(env_value POSTGRES_USER)" password="$(env_value POSTGRES_PASSWORD)"
container="$(docker run -d --network "$NETWORK" \
  -e SPRING_PROFILES_ACTIVE=demo \
  -e SECUREMCP_AUTHORIZATION_ISSUER=https://auth.example.com \
  -e SECUREMCP_AUTHORIZATION_RESOURCES=https://mcp.example.com/mcp \
  -e SPRING_DATASOURCE_URL="jdbc:postgresql://postgres:5432/$db" \
  -e SPRING_DATASOURCE_USERNAME="$user" -e SPRING_DATASOURCE_PASSWORD="$password" \
  -e SECUREMCP_SIGNINGKEYS_ENCRYPTIONKEY="$(env_value SIGNING_KEYS_ENCRYPTION_KEY)" \
  -e DEMO_CLERK_PASSWORD="$(env_value DEMO_CLERK_PASSWORD)" -e DEMO_AUDITOR_PASSWORD="$(env_value DEMO_AUDITOR_PASSWORD)" \
  "$AUTH_IMAGE")"
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
# A started server never exits by itself: still running after the timeout means the guard failed.
exit_code="$(timeout 120 docker wait "$container")" \
  || fail "auth-server with the demo profile and an https issuer was still running after 120 s"
logs="$(docker logs "$container" 2>&1)"
[[ "$exit_code" != 0 ]] || fail "auth-server exited with 0 instead of refusing to start"
grep -q "$GUARD_MESSAGE" <<<"$logs" \
  || fail "auth-server stopped (exit $exit_code), but not because of the demo guard:"$'\n'"$(tail -30 <<<"$logs")"
! grep -q "Tomcat started on port" <<<"$logs" || fail "auth-server served HTTP before the guard stopped it"
pass "auth-server with the demo profile and issuer https://auth.example.com refuses to start (exit $exit_code), before serving anything"
