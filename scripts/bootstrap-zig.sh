#!/usr/bin/env bash
# Bootstrap the EXACT Zig toolchain required to build Ghostty's libghostty-vt (0.17.1).
#
# The pinned Ghostty vt-1.1.0 release requires Zig 0.17.1. This downloads 0.17.1
# to a project-local `.zig/` directory, verifies its pinned SHA-256 checksum, and
# prints the line to put it on PATH.
#
# Usage:
#   scripts/bootstrap-zig.sh              # ensure 0.17.1 is available; print PATH hint
#   eval "$(scripts/bootstrap-zig.sh --export)"   # also export PATH in this shell
#
# Idempotent: if a Zig 0.17.1 is already on PATH or already downloaded, it is reused.
set -euo pipefail

ZIG_VERSION="0.17.1"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST_ROOT="${REPO_ROOT}/.zig"

EXPORT_MODE=0
[ "${1:-}" = "--export" ] && EXPORT_MODE=1

log() { [ "$EXPORT_MODE" -eq 1 ] && echo "$@" >&2 || echo "$@"; }

emit_path() {
    # $1 = directory containing the zig binary
    if [ "$EXPORT_MODE" -eq 1 ]; then
        printf 'export PATH="%s:$PATH"\n' "$1"
    else
        log ""
        log "Zig ${ZIG_VERSION} ready at: $1"
        log "Add it to PATH for this shell:"
        log "    export PATH=\"$1:\$PATH\""
    fi
}

# 1. Already correct on PATH?
if command -v zig >/dev/null 2>&1; then
    have="$(zig version 2>/dev/null || true)"
    if [ "$have" = "$ZIG_VERSION" ]; then
        log "Zig ${ZIG_VERSION} already on PATH ($(command -v zig)). Nothing to do."
        [ "$EXPORT_MODE" -eq 1 ] && printf '\n'
        exit 0
    fi
    log "Note: 'zig' on PATH is ${have:-unknown} (need ${ZIG_VERSION}); installing a project-local copy."
fi

# 2. Determine the ziglang.org target triple (arch-os).
arch="$(uname -m)"
case "$arch" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="aarch64" ;;
    *) log "Unsupported CPU arch: $arch"; exit 1 ;;
esac
case "$(uname -s)" in
    Linux) os="linux" ;;
    Darwin) os="macos" ;;
    *) log "Unsupported OS: $(uname -s). On Windows use scripts/bootstrap-zig.ps1."; exit 1 ;;
esac
triple="${arch}-${os}"
case "$triple" in
    x86_64-linux)  expected_sha256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a" ;;
    aarch64-linux) expected_sha256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795" ;;
    x86_64-macos)  expected_sha256="9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7" ;;
    aarch64-macos) expected_sha256="75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d" ;;
    *) log "Unsupported Zig target triple: $triple"; exit 1 ;;
esac
name="zig-${triple}-${ZIG_VERSION}"
zig_dir="${DEST_ROOT}/${name}"

# 3. Already downloaded?
if [ -x "${zig_dir}/zig" ] && [ "$("${zig_dir}/zig" version 2>/dev/null || true)" = "$ZIG_VERSION" ]; then
    emit_path "$zig_dir"
    exit 0
fi

# 4. Download + verify + extract.
url="https://ziglang.org/download/${ZIG_VERSION}/${name}.tar.xz"
mkdir -p "$DEST_ROOT"
tarball="${DEST_ROOT}/${name}.tar.xz"
log "Downloading ${url} ..."
curl -fsSL --retry 3 -o "$tarball" "$url"

# Verify sha256 against the pinned official ziglang.org checksum.
if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum "$tarball" | cut -d' ' -f1)"
elif command -v shasum >/dev/null 2>&1; then
    got="$(shasum -a 256 "$tarball" | cut -d' ' -f1)"
else
    log "ERROR: neither sha256sum nor shasum is available to verify ${name}.tar.xz"
    rm -f "$tarball"
    exit 1
fi
if [ "$expected_sha256" != "$got" ]; then
    log "ERROR: sha256 mismatch for ${name}.tar.xz"
    log "  expected $expected_sha256"
    log "  got      $got"
    rm -f "$tarball"
    exit 1
fi
log "sha256 verified."

log "Extracting ..."
rm -rf "$zig_dir"
tar -xf "$tarball" -C "$DEST_ROOT"
rm -f "$tarball"

# 5. Confirm and report.
got_ver="$("${zig_dir}/zig" version 2>/dev/null || true)"
if [ "$got_ver" != "$ZIG_VERSION" ]; then
    log "ERROR: extracted Zig reports '${got_ver}', expected ${ZIG_VERSION}."
    exit 1
fi
emit_path "$zig_dir"
