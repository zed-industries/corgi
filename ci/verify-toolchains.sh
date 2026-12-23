#!/usr/bin/env bash
set -euo pipefail

# Check the consumer path with a fresh store, not just an S3 GET. Upstream
# fallback is desirable during builds but must never make this check pass.
mirror=${1:?usage: verify-toolchains.sh PREPARED_DIR}
: "${CORGI_TOOLCHAIN_MIRROR:?}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CORGI_STORE="$work/store"
corgi=${CORGI_BIN:-corgi}
unset CORGI_WINDOWS_SDK_ARCHIVE
windows_pin=$(cat "$mirror/windows-sdk.pin")
# The first mirror-capable release predates the embedded Windows pin.
if [[ $("$corgi" --version) == 'corgi 0.1.145' ]]; then
  export CORGI_WINDOWS_SDK_ARCHIVE="$windows_pin"
fi
for component in windows-sdk macos-sdk zig; do
  if [[ $component == windows-sdk ]]; then
    digest=${windows_pin#*:}
  else
    digest=$(cat "$mirror/$component.sha256")
  fi
  expected=$("$corgi" toolchain "--$component" --path-only)
  "$corgi" toolchain "--$component" > "$work/path" 2> "$work/log" || { cat "$work/log" >&2; exit 1; }
  cat "$work/log"
  test "$(cat "$work/path")" = "$expected"
  test -d "$expected"
  grep -Fq "toolchain archive $digest from mirror" "$work/log" || {
    echo "$component did not restore the prepared archive from the mirror" >&2
    exit 1
  }
done
