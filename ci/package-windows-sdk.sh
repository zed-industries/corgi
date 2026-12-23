#!/usr/bin/env bash
set -euo pipefail

# The publisher and Linux smoke test must produce identical bytes from xwin.
sdk=${1:?usage: package-windows-sdk.sh SDK_DIR OUTPUT}
archive=${2:?missing output archive}
tar --sort=name --mtime=@0 --numeric-owner --owner=0 --group=0 \
  --zstd -cf "$archive" -C "$sdk" crt sdk
