#!/usr/bin/env bash
set -euo pipefail

# Produces a local mirror without any storage credentials. Run on Linux x64
# with the published Corgi. The output directory must be new.
out=$(realpath -m "${1:?usage: prepare-toolchains.sh OUTPUT_DIR}")
mkdir "$out"
mkdir "$out/sha256"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CORGI_STORE="$work/store"
unset CORGI_TOOLCHAIN_MIRROR CORGI_WINDOWS_SDK_ARCHIVE
corgi=${CORGI_BIN:-corgi}

record() {
  local file=$1 receipt=$2 prefix=${3:-} digest
  digest=$(sha256sum "$file")
  digest=${digest%% *}
  mv "$file" "$out/sha256/$digest"
  echo "$prefix$digest" > "$out/$receipt"
}

# Unlike single upstream archives, xwin assembles a tree from many packages.
# Normalize tar metadata so reruns can reuse the same content-addressed object.
sdk=$(XWIN_HTTP_RETRY=3 "$corgi" toolchain --windows-sdk)
tar --sort=name --mtime=@0 --numeric-owner --owner=0 --group=0 \
  --zstd -cf "$work/windows.tar.zst" -C "$sdk" crt sdk
record "$work/windows.tar.zst" windows-sdk.pin "${sdk##*/}:"

# Corgi pins the original bytes, not a repacked tree. Preserve curl's actual
# output before Corgi removes its staging area, then keep it only if Corgi
# successfully verified and installed the tool. Zig may try several sources.
cat > "$work/capture" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
archive=$(curl -q --retry 2 --write-out '%{filename_effective}' "$@")
cp "$archive" "$CAPTURE"
SH
chmod +x "$work/capture"
for component in macos-sdk zig; do
  CORGI_CURL="$work/capture" CAPTURE="$work/archive" "$corgi" toolchain "--$component"
  record "$work/archive" "$component.sha256"
done
