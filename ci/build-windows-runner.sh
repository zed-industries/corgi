#!/usr/bin/env bash
set -euo pipefail

corgi=$1
out=$2
target=x86_64-pc-windows-msvc
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

"$corgi" build --locked --release --bin corgi --target "$target" --target-dir "$work/target"
mkdir -p "$out"
cp "$work/target/$target/release/corgi.exe" "$out/"
(cd "$out" && sha256sum corgi.exe > corgi.exe.sha256)
"$corgi" --version > "$out/version.txt"

# Exercise the release executable with a real shard, without installing Rust on Windows.
mkdir -p "$work/fixture/src"
cp rust-toolchain.toml "$work/fixture/"
cat > "$work/fixture/Cargo.toml" <<'EOF'
[package]
name = "windows-runner-smoke"
version = "0.1.0"
edition = "2021"
EOF
cat > "$work/fixture/src/lib.rs" <<'EOF'
#[test]
fn runs_in_package_directory() {
    assert!(std::path::Path::new("Cargo.toml").is_file());
    assert_eq!(std::env::consts::OS, "windows");
}
EOF
"$corgi" test -C "$work/fixture" --lib --target "$target" --no-cache-binaries \
  --export-tests "$work/shards" --force
cp "$work/fixture/Cargo.toml" "$work/shards/1.tar.zst" ci/windows-smoke.ps1 "$out/"
