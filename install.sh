#!/bin/sh
# Install prebuilt Corgi binaries from GitHub Releases.
#
# Usage:
#   curl -fsSL https://github.com/zed-industries/corgi/releases/latest/download/install.sh | sh
#
# Environment overrides:
#   CORGI_VERSION       Version to install (e.g. "0.1.108" or "v0.1.108"); defaults to latest.
#   CORGI_INSTALL_DIR   Destination directory; replaces an existing Cargo-installed corgi if
#                       present, otherwise uses ~/.local/bin (or ~/.cargo/bin if on PATH).
#   CORGI_RELEASE_REPO  GitHub owner/repo (default: zed-industries/corgi).

set -eu

REPO="${CORGI_RELEASE_REPO:-zed-industries/corgi}"

log() {
    printf '%s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command '$1' was not found on PATH"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Darwin:arm64 | Darwin:aarch64)
            printf '%s\n' "aarch64-apple-darwin"
            ;;
        Linux:x86_64 | Linux:amd64)
            printf '%s\n' "x86_64-unknown-linux-gnu"
            ;;
        Linux:aarch64 | Linux:arm64)
            printf '%s\n' "aarch64-unknown-linux-gnu"
            ;;
        *)
            die "prebuilt corgi binaries are not available for ${os} ${arch}"
            ;;
    esac
}

path_contains() {
    case ":${PATH:-}:" in
        *":$1:"*) return 0 ;;
        *) return 1 ;;
    esac
}

choose_install_dir() {
    if [ -n "${CORGI_INSTALL_DIR:-}" ]; then
        printf '%s\n' "$CORGI_INSTALL_DIR"
        return
    fi

    cargo_bin="${CARGO_HOME:-$HOME/.cargo}/bin"
    local_bin="$HOME/.local/bin"

    # Replace an existing Cargo-installed corgi so an older binary in ~/.cargo/bin
    # does not shadow the newly installed one on PATH.
    if [ -e "$cargo_bin/corgi" ] || [ -L "$cargo_bin/corgi" ]; then
        printf '%s\n' "$cargo_bin"
        return
    fi

    if path_contains "$local_bin"; then
        printf '%s\n' "$local_bin"
    elif [ -d "$cargo_bin" ] && path_contains "$cargo_bin"; then
        printf '%s\n' "$cargo_bin"
    else
        printf '%s\n' "$local_bin"
    fi
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "neither sha256sum nor shasum is available to verify checksums"
    fi
}

download() {
    curl --fail --location --silent --show-error \
        --proto '=https' --proto-redir '=https' \
        --output "$2" "$1"
}

main() {
    need_cmd curl
    need_cmd tar
    need_cmd awk
    need_cmd mktemp

    target="$(detect_target)"
    asset="corgi-${target}.tar.gz"

    if [ -n "${CORGI_VERSION:-}" ]; then
        version="${CORGI_VERSION#v}"
        base_url="https://github.com/${REPO}/releases/download/v${version}"
        label="corgi v${version} (${target})"
    else
        base_url="https://github.com/${REPO}/releases/latest/download"
        label="corgi latest (${target})"
    fi

    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/corgi-install.XXXXXX")"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    archive="$tmp_dir/$asset"
    checksum_file="$tmp_dir/${asset}.sha256"

    log "Downloading ${label} from ${REPO}..."
    download "${base_url}/${asset}" "$archive"
    download "${base_url}/${asset}.sha256" "$checksum_file"

    expected_sha="$(awk 'NR == 1 {print $1}' "$checksum_file" | tr 'A-F' 'a-f')"
    expected_name="$(awk 'NR == 1 {print $2}' "$checksum_file")"
    extra_fields="$(awk 'NR == 1 {print $3} NR > 1 && NF > 0 {print "extra"}' "$checksum_file")"
    if [ -n "$extra_fields" ] || [ "$expected_name" != "$asset" ]; then
        die "unexpected checksum file format for ${asset}"
    fi
    case "$expected_sha" in
        *[!0-9a-f]* | "")
            die "malformed SHA-256 digest in ${asset}.sha256"
            ;;
    esac
    if [ "${#expected_sha}" -ne 64 ]; then
        die "malformed SHA-256 digest length in ${asset}.sha256"
    fi

    actual_sha="$(sha256_file "$archive" | tr 'A-F' 'a-f')"
    if [ "$actual_sha" != "$expected_sha" ]; then
        die "checksum mismatch for ${asset}: expected ${expected_sha}, got ${actual_sha}"
    fi

    mkdir -p "$tmp_dir/bin"
    tar -xzf "$archive" -C "$tmp_dir/bin" corgi
    chmod 0755 "$tmp_dir/bin/corgi"

    # An empty corgi.toml prevents walking up to a parent corgi.toml and self-updating.
    : > "$tmp_dir/bin/corgi.toml"
    installed_version="$(cd "$tmp_dir/bin" && ./corgi --version)"

    install_dir="$(choose_install_dir)"
    mkdir -p "$install_dir"
    staged="$install_dir/.corgi.tmp.$$"
    cp "$tmp_dir/bin/corgi" "$staged"
    chmod 0755 "$staged"
    mv -f "$staged" "$install_dir/corgi"

    log "Installed ${installed_version} to ${install_dir}/corgi"

    resolved="$(command -v corgi 2>/dev/null || true)"
    if [ -z "$resolved" ]; then
        log ""
        log "Add ${install_dir} to your PATH:"
        log "  export PATH=\"${install_dir}:\$PATH\""
    elif [ "$resolved" != "$install_dir/corgi" ]; then
        log ""
        log "warning: 'corgi' on PATH currently resolves to ${resolved}, not ${install_dir}/corgi"
        log "Remove ${resolved} or put ${install_dir} earlier in PATH."
    fi
}

main "$@"
