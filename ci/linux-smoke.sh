#!/usr/bin/env bash
set -euo pipefail

temp_root="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/corgi-linux-smoke.XXXXXX")"
# On an early failure, let outstanding work finish before removing its store.
trap 'wait; rm -rf "$temp_root"' EXIT
unset CORGI_RUST_TOOLCHAIN CORGI_CC CORGI_NATIVE_RUNTIME_ROOTS
unset CORGI_TOOLCHAIN_MIRROR CORGI_WINDOWS_SDK_ARCHIVE

# Reuse bootstrap dependencies, but make the checkout compile its own binary.
self_target="$temp_root/self-target"
CORGI_STORE="${CORGI_STORE:-$temp_root/self-store}" ./target/debug/corgi build \
  --locked -p corgi-build --bin corgi --no-cache-binaries --target-dir "$self_target"
self_bin="$self_target/debug/corgi"
test "$("$self_bin" --version)" = "$(./target/debug/corgi --version)"

# Sandbox probes and SDK checks must still start with an empty fixture store.
export CORGI_STORE="$temp_root/store"

# Fetch the SDK outside the checkout in a separate store while the first
# native build installs Rust and Zig. Mirror only the SDK, not xwin.
seed="$temp_root/seed"
(cd "$temp_root" && CORGI_STORE="$seed" XWIN_HTTP_RETRY=3 "$self_bin" toolchain --windows-sdk > sdk-path) &
sdk_pid=$!

fixture="$temp_root/native-fixture"
mkdir -p "$fixture/src"
cp rust-toolchain.toml "$fixture/"
cat > "$fixture/Cargo.toml" <<'EOF'
[package]
name = "native-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "$fixture/corgi.toml" <<'EOF'
[extra-inputs]
native-fixture = ["answer.c"]
EOF
cat > "$fixture/answer.c" <<'EOF'
#include <features.h>
int answer(void) { return 42; }
int glibc_minor(void) { return __GLIBC_MINOR__; }
EOF
cat > "$fixture/build.rs" <<'EOF'
use std::{env, fs, path::Path, path::PathBuf, process::Command};

fn main() {
    assert!(!Path::new("/etc").exists(), "sandbox must hide /etc");
    assert!(
        fs::write("/sandbox-escape-test", "bad").is_err(),
        "sandbox root / must be read-only"
    );
    assert!(
        fs::write("answer.c", "bad").is_err(),
        "sandbox source inputs must be read-only"
    );
    assert!(
        std::net::TcpListener::bind("127.0.0.1:0").is_err(),
        "sandbox must deny sockets via seccomp"
    );
    for shell in ["sh", "/bin/sh", "/usr/bin/sh"] {
        assert!(Command::new(shell).args(["-c", "true"]).status().unwrap().success());
    }
    let object = PathBuf::from(env::var("OUT_DIR").unwrap()).join("answer.o");
    assert!(Command::new(env::var("CC").unwrap())
        .args(["-c", "answer.c", "-o"])
        .arg(&object)
        .status()
        .unwrap()
        .success());
    println!("cargo::rustc-link-arg={}", object.display());
}
EOF
cat > "$fixture/src/main.rs" <<'EOF'
unsafe extern "C" {
    fn answer() -> i32;
    fn glibc_minor() -> i32;
}

fn main() {
    let value = if std::env::args().any(|arg| arg == "glibc") {
        unsafe { glibc_minor() }
    } else {
        unsafe { answer() }
    };
    println!("{value}");
}
EOF

cargo generate-lockfile --offline --manifest-path "$fixture/Cargo.toml"
# A different host sh must neither enter the sandbox nor invalidate its actions.
mkdir "$temp_root/host-bin"
ln -s /usr/bin/false "$temp_root/host-bin/sh"
result="$(cd "$fixture" && PATH="$temp_root/host-bin:$PATH" "$self_bin" run --target-dir "$temp_root/fixture-target")"
test "$result" = "42"

# Rust and Zig are now installed. Keep the cache probes ordered, but run
# the Unix checks alongside Windows, which has its own workspaces and targets.
(
  result="$(cd "$fixture" && "$self_bin" run --target-dir "$temp_root/fixture-target" 2>"$temp_root/warm.log")"
  test "$result" = "42"
  grep -F '— 0 executed,' "$temp_root/warm.log"

  # The Rust triple is unchanged, but both native headers and linking must honor
  # the requested glibc version rather than reusing the host's Zig runtime.
  for minor in 31 28 31; do
    result="$(cd "$fixture" && "$self_bin" run \
      --target "x86_64-unknown-linux-gnu.2.$minor" \
      --target-dir "$temp_root/fixture-target" -- glibc)"
    test "$result" = "$minor"
  done

  # Build scripts must remain host executables when the target architecture changes.
  (cd "$fixture" && "$self_bin" build \
    --target aarch64-unknown-linux-gnu.2.31 \
    --target-dir "$temp_root/cross-target")
  readelf -h "$temp_root/cross-target/aarch64-unknown-linux-gnu/debug/native-fixture" \
    | grep -q 'Machine:.*AArch64'

  # A generic function is emitted in the caller's compilation unit, but its
  # line table must still point to the defining crate, not app/dep/src/lib.rs.
  symbols="$temp_root/symbols"
  mkdir -p "$symbols"/{app,dep}/src
  cp rust-toolchain.toml "$symbols/"
  cat > "$symbols/Cargo.toml" <<'EOF'
[workspace]
members = ["app", "dep"]
resolver = "2"
EOF
  for package in app dep; do
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$package" > "$symbols/$package/Cargo.toml"
  done
  printf '[dependencies]\ndep = { path = "../dep" }\n' >> "$symbols/app/Cargo.toml"
  echo 'fn main() { dep::symbol_probe(42); }' > "$symbols/app/src/main.rs"
  echo '#[inline(never)] pub fn symbol_probe<T: std::fmt::Debug>(value: T) { println!("{value:?}"); }' > "$symbols/dep/src/lib.rs"
  (
    cd "$symbols"
    cargo generate-lockfile --offline
    "$self_bin" build -p app
    address=$(nm target/debug/app | awk '/symbol_probe/ {print $1}')
    location=$(addr2line -e target/debug/app "$address")
    test "$(realpath "${location%:*}")" = "$symbols/dep/src/lib.rs" || {
      echo "unexpected source location for dep::symbol_probe: $location" >&2
      exit 1
    }
  )

  # Cross-compiling from Linux to macOS uses the pinned macOS SDK, Zig clang,
  # Rust's ld64.lld, and Darwin compiler-rt without host Xcode or Metal.
  darwin_fixture="$temp_root/darwin-fixture"
  mkdir -p "$darwin_fixture/src"
  cp rust-toolchain.toml "$darwin_fixture/"
  cat > "$darwin_fixture/Cargo.toml" <<'EOF'
[package]
name = "darwin-fixture"
version = "0.1.0"
edition = "2021"

[profile.release]
strip = "symbols"
EOF
  cat > "$darwin_fixture/corgi.toml" <<'EOF'
[extra-inputs]
darwin-fixture = ["answer.c"]
EOF
  cat > "$darwin_fixture/answer.c" <<'EOF'
#include <stdint.h>
int32_t darwin_answer(void) { return 42; }
EOF
  cat > "$darwin_fixture/build.rs" <<'EOF'
use std::{env, path::PathBuf, process::Command};

fn main() {
    assert!(env::var_os("SDKROOT").is_some());
    let sdk = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-version"])
        .output()
        .unwrap();
    assert!(sdk.status.success(), "{}", String::from_utf8_lossy(&sdk.stderr));
    let object = PathBuf::from(env::var("OUT_DIR").unwrap()).join("answer.o");
    assert!(Command::new(env::var("CC").unwrap())
        .args(["-c", "answer.c", "-o"])
        .arg(&object)
        .status()
        .unwrap()
        .success());
    println!("cargo::rustc-link-arg={}", object.display());
}
EOF
  cat > "$darwin_fixture/src/main.rs" <<'EOF'
unsafe extern "C" {
    fn darwin_answer() -> i32;
}

fn main() {
    println!("{}", unsafe { darwin_answer() });
}
EOF

  cargo generate-lockfile --offline --manifest-path "$darwin_fixture/Cargo.toml"
  for profile_flag in "" "--release"; do
    (cd "$darwin_fixture" && "$self_bin" build \
      --target aarch64-apple-darwin \
      ${profile_flag:+$profile_flag} \
      --target-dir "$temp_root/darwin-target")
  done
  for profile_dir in debug release; do
    python3 - "$temp_root/darwin-target/aarch64-apple-darwin/$profile_dir/darwin-fixture" <<'EOF'
import pathlib, struct, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
magic, cputype = struct.unpack_from("<II", data, 0)
assert magic == 0xFEEDFACF, f"expected 64-bit Mach-O magic, got {magic:#x}"
assert cputype == 0x0100000C, f"expected ARM64 cputype, got {cputype:#x}"
EOF
  done
) &
unix_pid=$!

# Cross-compiling from Linux to Windows MSVC uses xwin's pinned Windows SDK and
# CRT, Zig clang-cl, zig rc, and Rust's lld-link without a Windows host.
windows_fixture="$temp_root/windows-fixture"
mkdir -p "$windows_fixture/src"
cp rust-toolchain.toml "$windows_fixture/"
cat > "$windows_fixture/Cargo.toml" <<'EOF'
[package]
name = "windows-fixture"
version = "0.1.0"
edition = "2021"

[profile.release]
lto = "thin"
debug = "line-tables-only"
EOF
cat > "$windows_fixture/corgi.toml" <<'EOF'
[extra-inputs]
windows-fixture = ["answer.c", "app.rc", "neon.c", "arm64.s"]
EOF
cat > "$windows_fixture/answer.c" <<'EOF'
#include <windows.h>
#include <stdint.h>
int32_t win_answer(void) { return 42; }
EOF
cat > "$windows_fixture/neon.c" <<'EOF'
#include <arm_neon.h>
uint16x8_t add(uint16x8_t a, uint16x8_t b) { return a + b; }
EOF
cat > "$windows_fixture/arm64.s" <<'EOF'
#define RETURN ret
.text
RETURN
EOF
cat > "$windows_fixture/app.rc" <<'EOF'
1 VERSIONINFO
FILEVERSION 1,0,0,0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "ProductName", "windows-fixture"
    END
  END
END
EOF
cat > "$windows_fixture/build.rs" <<'EOF'
use std::{env, path::PathBuf, process::Command};

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let object = out_dir.join("answer.obj");
    assert!(Command::new(env::var("CC").unwrap())
        .args(["/c", "answer.c"])
        .arg(format!("/Fo{}", object.display()))
        .status()
        .unwrap()
        .success());
    println!("cargo::rustc-link-arg={}", object.display());

    if env::var("TARGET").unwrap() == "aarch64-pc-windows-msvc" {
        // cc-rs needs GNU assembly preprocessing and Clang's NEON vector types.
        let cc = env::var("CC_aarch64_pc_windows_msvc").unwrap();
        assert!(!Command::new(&cc).arg("-?").output().unwrap().status.success());
        assert!(Command::new(&cc)
            .args(["-xassembler-with-cpp", "-c", "arm64.s", "-o"])
            .arg(out_dir.join("arm64.obj"))
            .status().unwrap().success());
        assert!(Command::new(&cc).args(["-fsyntax-only", "neon.c"]).status().unwrap().success());
    }

    let rc = env::var("RC").unwrap();
    let probe = Command::new(&rc).args(["-V", "/?"]).output().unwrap();
    let probe_text = String::from_utf8_lossy(&probe.stdout);
    assert!(probe_text.contains("OVERVIEW: LLVM Resource Converter"));
    assert!(probe_text.contains("no-preprocess"));

    let resource = out_dir.join("app.res");
    assert!(Command::new(&rc)
        .args(["/fo"])
        .arg(&resource)
        .args(["/C", "65001", "/no-preprocess", "--", "app.rc"])
        .status()
        .unwrap()
        .success());
    println!("cargo::rustc-link-arg={}", resource.display());
    println!("cargo::rustc-link-arg-bin=windows-fixture=/STACK:8388608");
}
EOF
cat > "$windows_fixture/src/lib.rs" <<'EOF'
pub fn check_answer(value: i32) {
    assert_eq!(value, 42);
}
EOF
cat > "$windows_fixture/src/main.rs" <<'EOF'
unsafe extern "C" {
    fn win_answer() -> i32;
}

fn main() {
    windows_fixture::check_answer(unsafe { win_answer() });
}
EOF

cargo generate-lockfile --offline --manifest-path "$windows_fixture/Cargo.toml"
windows_dll="$temp_root/windows-dll"
mkdir -p "$windows_dll/src"
cp rust-toolchain.toml "$windows_dll/"
cat > "$windows_dll/Cargo.toml" <<'EOF'
[package]
name = "windows-dll"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[profile.release]
debug = "line-tables-only"
EOF
cat > "$windows_dll/src/lib.rs" <<'EOF'
#[no_mangle]
pub extern "system" fn answer() -> u32 { 42 }
EOF
cargo generate-lockfile --offline --manifest-path "$windows_dll/Cargo.toml"
wait "$sdk_pid"
sdk="$(cat "$temp_root/sdk-path")"
dest="$("$self_bin" toolchain --windows-sdk --path-only)"
test ! -e "$dest"
test "${sdk##*/}" = "${dest##*/}"
mkdir -p "$temp_root/mirror/sha256"
bash ci/package-windows-sdk.sh "$sdk" "$temp_root/archive"
digest="$(sha256sum "$temp_root/archive" | cut -d' ' -f1)"
echo "Windows SDK ${sdk##*/} archive SHA-256: $digest"
mv "$temp_root/archive" "$temp_root/mirror/sha256/$digest"
python3 - "$self_bin" "$temp_root/mirror" "$dest" "$digest" <<'EOF'
import functools, http.server, os, pathlib, subprocess, sys, threading
binary, mirror, dest, digest = sys.argv[1:]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=mirror)
with http.server.HTTPServer(("127.0.0.1", 0), handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["CORGI_TOOLCHAIN_MIRROR"] = f"http://127.0.0.1:{server.server_port}"
    archive = pathlib.Path(mirror, "sha256", digest)
    original = archive.rename(archive.with_suffix(".tar"))
    cmd = [binary, "toolchain", "--windows-sdk"]
    # Allow the loopback mirror but fail any upstream download immediately.
    curl = pathlib.Path(mirror, "curl")
    curl.write_text('#!/bin/bash\n[[ "$*" == *http://127.0.0.1:* ]] || exit 1\nexec curl "$@"\n')
    curl.chmod(0o755)
    os.environ["CORGI_CURL"] = str(curl)
    os.environ["GITHUB_ACTIONS"] = "true"
    miss = subprocess.run(cmd, capture_output=True, text=True)
    assert miss.returncode and "::warning::" in miss.stderr and "HTTP 404" in miss.stderr, miss
    assert digest in miss.stderr and "trying upstream" in miss.stderr, (
        f"Check SDK_ARCHIVE_SHA256 in src/windows.rs against {digest}", miss
    )
    archive.write_bytes(b"corrupt")
    failed = subprocess.run(cmd, capture_output=True, text=True)
    assert failed.returncode and "::error::" in failed.stderr and "sha256 mismatch" in failed.stderr, (
        f"Check SDK_ARCHIVE_SHA256 in src/windows.rs against {digest}", failed
    )
    assert "trying upstream" not in failed.stderr, failed
    assert not pathlib.Path(dest).exists()
    del os.environ["CORGI_CURL"]
    original.replace(archive)
    assert subprocess.check_output(cmd, text=True).strip() == dest
    server.shutdown()
EOF
for win_target in x86_64-pc-windows-msvc aarch64-pc-windows-msvc; do
  for profile_flag in "" "--release"; do
    (cd "$windows_fixture" && "$self_bin" build \
      --target "$win_target" \
      ${profile_flag:+$profile_flag} \
      --target-dir "$temp_root/windows-target")
    (cd "$windows_dll" && "$self_bin" build --lib \
      --target "$win_target" \
      ${profile_flag:+$profile_flag} \
      --target-dir "$temp_root/windows-target")
  done
done
if [[ -n "${CORGI_WINDOWS_SMOKE_DIR:-}" ]]; then
  bash ci/build-windows-runner.sh "$self_bin" "$CORGI_WINDOWS_SMOKE_DIR"
fi
if compgen -G "$CORGI_STORE/tools/xwin-*" >/dev/null; then
  echo "Windows build did not reuse the preinstalled SDK" >&2
  exit 1
fi
python3 - "$temp_root/windows-target" "$CORGI_STORE" <<'EOF'
import pathlib, struct, sys
root = pathlib.Path(sys.argv[1])
store = pathlib.Path(sys.argv[2])
# A per-invocation object path in CodeView changes the rlib digest even
# when the machine code is identical. Check the actual cached archives.
libraries = list((store / "pool-link").glob("libwindows_fixture-*.rlib"))
assert libraries, "missing Windows fixture libraries"
for library in libraries:
    data = library.read_bytes()
    assert str(store / "tmp").encode() not in data, f"{library}: leaked staging path"
    assert b"/dc/objects/" in data, f"{library}: missing remapped CodeView object path"
expected = {
    "x86_64-pc-windows-msvc": 0x8664,
    "aarch64-pc-windows-msvc": 0xAA64,
}
def check_image(exe, machine):
    data = exe.read_bytes()
    assert data[:2] == b"MZ", f"{exe}: missing MZ header"
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_offset:pe_offset + 4] == b"PE\0\0", f"{exe}: missing PE signature"
    actual_machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    assert actual_machine == machine, f"{exe}: expected machine {machine:#x}, got {actual_machine:#x}"
    if exe.suffix == ".exe":
        stack = struct.unpack_from("<Q", data, pe_offset + 24 + 72)[0]
        assert stack == 8388608, f"{exe}: binary-specific /STACK ignored: {stack}"
    pdb = exe.with_name(exe.stem.replace("-", "_") + ".pdb")
    assert pdb.is_file(), f"missing PDB at {pdb}"
    assert pdb.read_bytes().startswith(b"Microsoft C/C++ MSF 7.00"), f"{pdb}: invalid MSF PDB header"
    # The CodeView record stores a GUID and age before the NUL-terminated PDB name.
    codeview = data.index(b"RSDS")
    name = data[codeview + 24:].split(b"\0", 1)[0]
    assert name == pdb.name.encode(), f"{exe}: expected {pdb.name}, got {name!r}"

for target, machine in expected.items():
    for profile in ("debug", "release"):
        check_image(root / target / profile / "windows-fixture.exe", machine)
        check_image(root / target / profile / "windows_dll.dll", machine)
EOF

# A declared [libraries] sysroot: the build script finds zlib through Corgi's
# pkg-config and the link resolves -lz from the sysroot. zlib1g-dev's libz.so
# is an absolute symlink, so this also covers rewriting it into the sysroot.
library_fixture="$temp_root/library-fixture"
mkdir -p "$library_fixture/src"
cp rust-toolchain.toml "$library_fixture/"
cat > "$library_fixture/Cargo.toml" <<'EOF'
[package]
name = "library-fixture"
version = "0.1.0"
edition = "2021"
EOF
cat > "$library_fixture/corgi.toml" <<'EOF'
[libraries.zlib1g]
url = "https://snapshot.debian.org/archive/debian/20250601T000000Z/pool/main/z/zlib/zlib1g_1.2.11.dfsg-2+deb11u2_amd64.deb"
sha256 = "03d2ab2174af76df6f517b854b77460fbdafc3dac0dca979317da67538159a3e"
targets = ["x86_64-unknown-linux-gnu"]

[libraries.zlib1g-dev]
url = "https://snapshot.debian.org/archive/debian/20250601T000000Z/pool/main/z/zlib/zlib1g-dev_1.2.11.dfsg-2+deb11u2_amd64.deb"
sha256 = "f49fc849870c4e64fed2794722841ee950c1788f7fe90b3a091e6a098a46cd33"
targets = ["x86_64-unknown-linux-gnu"]
EOF
cat > "$library_fixture/build.rs" <<'EOF'
use std::{env, process::Command};

fn main() {
    let output = Command::new(env::var("PKG_CONFIG").unwrap())
        .args(["--libs", "zlib >= 1.2"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    for flag in String::from_utf8(output.stdout).unwrap().split_whitespace() {
        if let Some(directory) = flag.strip_prefix("-L") {
            println!("cargo::rustc-link-search=native={directory}");
        } else if let Some(library) = flag.strip_prefix("-l") {
            println!("cargo::rustc-link-lib={library}");
        }
    }
}
EOF
cat > "$library_fixture/src/main.rs" <<'EOF'
unsafe extern "C" {
    fn zlibVersion() -> *const std::ffi::c_char;
}

fn main() {
    let version = unsafe { std::ffi::CStr::from_ptr(zlibVersion()) };
    println!("{}", version.to_str().unwrap());
}
EOF

cargo generate-lockfile --offline --manifest-path "$library_fixture/Cargo.toml"
result="$(cd "$library_fixture" && "$self_bin" run --target-dir "$temp_root/library-fixture-target")"
# The host's zlib answers at run time; any 1.x version proves the link worked.
case "$result" in
  1.*) ;;
  *) echo "unexpected zlib version: $result" >&2; exit 1 ;;
esac

wait "$unix_pid"
