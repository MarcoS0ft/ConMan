#!/usr/bin/env bash
# Fast compile gate for a cross-compiled Linux desktop architecture.
#
# Usage: check-arch-container.sh [ARCH]
#
# Runs `cargo check` for conman/conmanctl inside the cached Bookworm builder
# image used by release packaging. The image carries the arm64 sysroot, cross
# compiler, and Rust target, so local self-hosted runners do not need ARM64 C
# libraries installed on the host.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"

REPO_ROOT=$(linux_package_root)
ARCH=$(normalize_arch "${1:-${ARCH:-aarch64}}")
case "$ARCH" in
    x86_64) RUST_TARGET="" ;;
    aarch64) RUST_TARGET="aarch64-unknown-linux-gnu" ;;
    *) die "unsupported Linux architecture: $ARCH" ;;
esac
ENGINE=${ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else die "podman or docker is required for the cross compile gate"
    fi
fi
need_command "$ENGINE"
CACHE_ROOT=$(linux_package_cache_root)
CONTAINERFILE="${REPO_ROOT}/packaging/linux/Containerfile.bookworm"
BUILDER_IMAGE=$(ensure_linux_builder_image "$ENGINE" "$CONTAINERFILE" bookworm)
BUILDER_KEY=${BUILDER_IMAGE##*:}
CARGO_CACHE_DIR=${CARGO_CACHE_DIR:-"${CACHE_ROOT}/cargo"}
TARGET_CACHE_DIR=${TARGET_CACHE_DIR:-"${CACHE_ROOT}/targets/bookworm-${BUILDER_KEY}"}
mkdir -p "$CARGO_CACHE_DIR" "$TARGET_CACHE_DIR"

if [ -n "$RUST_TARGET" ]; then
    CPU_MODEL=${LIBGHOSTTY_VT_SYS_CPU:-baseline}
else
    CPU_MODEL=${LIBGHOSTTY_VT_SYS_CPU:-x86_64_v2}
fi
"$ENGINE" run --rm \
    -e CARGO_HOME=/cargo \
    -e CARGO_TARGET_DIR=/cargo-target \
    -e CONMAN_CHECK_ARCH="$ARCH" \
    -e CONMAN_CHECK_TARGET="$RUST_TARGET" \
    -e LIBGHOSTTY_VT_SYS_CPU="$CPU_MODEL" \
    -v "${REPO_ROOT}:/work:ro,Z" \
    -v "${CARGO_CACHE_DIR}:/cargo:Z" \
    -v "${TARGET_CACHE_DIR}:/cargo-target:Z" \
    -w /work \
    "$BUILDER_IMAGE" \
    bash -euxo pipefail -c '
        target_args=()
        if [ -n "$CONMAN_CHECK_TARGET" ]; then
          target_args=(--target "$CONMAN_CHECK_TARGET")
          export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
          export CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++
          export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
          export PKG_CONFIG_ALLOW_CROSS=1
          export PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig
        fi
        cargo check --locked "${target_args[@]}" -p conman -p conmanctl --bins
    '

printf 'Linux %s cross compile gate passed.\n' "$ARCH"
