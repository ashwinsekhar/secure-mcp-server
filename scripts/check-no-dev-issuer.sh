#!/usr/bin/env bash
# Fails if the dev-only token issuer (dev/token-issuer, docs/adr/0007) or anything naming it
# ended up in what we ship. It signs tokens for anyone, so it must never be deployable.
#
#   scripts/check-no-dev-issuer.sh jar   mcp-server/target/mcp-server-0.1.0-SNAPSHOT.jar
#   scripts/check-no-dev-issuer.sh image secure-mcp-server:local
#
# Checks file names (including the entries of nested jars) and file contents (classes,
# config, manifests). Needs unzip or the JDK's jar tool, and docker for images.
set -euo pipefail

# The class, its consent variable and env prefix, the compose service, its source directory.
PATTERN='DevTokenIssuer|DEV_ISSUER|dev-issuer|token-issuer'

fail() { echo "FAIL: $*" >&2; exit 1; }

entries() { if command -v unzip >/dev/null; then unzip -Z1 "$1"; else jar tf "$1"; fi; }
extract() { if command -v unzip >/dev/null; then unzip -q "$1" -d "$2"; else (cd "$2" && jar xf "$1"); fi; }

[[ $# -eq 2 ]] || fail "usage: $0 jar FILE | image NAME"
mode="$1" target="$2"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

case "$mode" in
  jar)
    [[ -f "$target" ]] || fail "no such jar: $target"
    extract "$(cd "$(dirname "$target")" && pwd)/$(basename "$target")" "$work"
    ;;
  image)
    # Copy the whole application out of the image; the checks then run with the host's tools.
    container="$(docker create "$target")"
    docker cp -q "$container:/app" "$work/app" >/dev/null || { docker rm -f "$container" >/dev/null; fail "no /app in $target"; }
    docker rm -f "$container" >/dev/null
    ;;
  *)
    fail "unknown mode '$mode': expected jar or image"
    ;;
esac

names="$(cd "$work" && find . -type f && for nested in $(find . -name '*.jar'); do
  entries "$nested" | sed "s|^|$nested!/|"; done)"
[[ -n "$names" ]] || fail "found no files in $mode $target: the check itself is broken"

bad_names="$(grep -E "$PATTERN" <<<"$names" || true)"
[[ -z "$bad_names" ]] || fail "dev issuer files in $mode $target:"$'\n'"$bad_names"

# Contents of everything except third-party jars, whose names were checked above.
bad_contents="$(grep -r -l -a -E "$PATTERN" --exclude='*.jar' "$work" || true)"
[[ -z "$bad_contents" ]] || fail "files in $mode $target mention the dev issuer:"$'\n'"${bad_contents//$work\//}"

echo "ok   no trace of the dev issuer in $mode $target ($(wc -l <<<"$names") files and entries checked)"
