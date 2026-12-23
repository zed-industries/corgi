#!/usr/bin/env bash
set -euo pipefail

# Prepares toolchain cache objects without storage credentials. Run on Linux x64
# with the published Corgi. The output directory must be new.
out=$(realpath -m "${1:?usage: prepare-toolchains.sh OUTPUT_DIR}")
mkdir "$out"
mkdir "$out/sha256"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CORGI_STORE="$work/store"
unset CORGI_TOOLCHAIN_CACHE
corgi=${CORGI_BIN:-corgi}

record() {
  local component=$1 file=$2 digest
  # Get the expected hash from the release, never from the file being uploaded.
  digest=$("$corgi" toolchain "--$component" --sha256)
  [[ $digest =~ ^[0-9a-f]{64}$ ]]
  echo "$digest  $file" | sha256sum --check -
  mv "$file" "$out/sha256/$digest"
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "$component=$digest" >> "$GITHUB_OUTPUT"
  fi
}

sdk=$(XWIN_HTTP_RETRY=3 "$corgi" toolchain --windows-sdk)
bash "$(dirname "$0")/package-windows-sdk.sh" "$sdk" "$work/windows.tar.zst"
record windows-sdk "$work/windows.tar.zst"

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
  record "$component" "$work/archive"
done
