#!/usr/bin/env bash
set -euo pipefail

# Check the consumer path with a fresh store, not just an S3 GET. Upstream
# fallback is desirable during builds but must never make this check pass.
: "${CORGI_TOOLCHAIN_CACHE:?}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CORGI_STORE="$work/store"
corgi=${CORGI_BIN:-corgi}
for component in windows-sdk macos-sdk zig; do
  digest=$("$corgi" toolchain "--$component" --sha256)
  expected=$("$corgi" toolchain "--$component" --path-only)
  "$corgi" toolchain "--$component" > "$work/path" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }
  cat "$work/log"
  test "$(cat "$work/path")" = "$expected"
  test -d "$expected"
  grep -Fq "$component archive $digest from toolchain cache" "$work/log" || {
    echo "$component did not restore the pinned archive from the toolchain cache" >&2
    exit 1
  }
done
