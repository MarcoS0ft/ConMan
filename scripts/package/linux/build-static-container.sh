#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"

REPO_ROOT=$(linux_package_root)
OUTPUT_DIR=${1:-"${REPO_ROOT}/dist/packages"}
ARCH=$(normalize_arch "${ARCH:-$(uname -m)}")
HOST_ARCH=$(normalize_arch "$(uname -m)")
case "$ARCH" in
    x86_64|aarch64) ;;
    *) die "unsupported static Linux architecture: $ARCH" ;;
esac
if [ "$ARCH" != "$HOST_ARCH" ]; then
    [ "$HOST_ARCH" = x86_64 ] && [ "$ARCH" = aarch64 ] || \
        die "cross static Linux packaging uses the pinned x86_64 Alpine builder"
fi
CROSS_TARGET=0
if [ "$ARCH" != "$HOST_ARCH" ]; then CROSS_TARGET=1; fi
REPORTED_VERSION=${CONMAN_REPORTED_VERSION:-${EXPECTED_VERSION:-}}
if [ "$CROSS_TARGET" = 1 ] && [ -z "$REPORTED_VERSION" ]; then
    need_command python3
    REPORTED_VERSION=$(python3 "${REPO_ROOT}/scripts/dist/release_version.py" --root "$REPO_ROOT")
fi
LIBGHOSTTY_CPU=${LIBGHOSTTY_VT_SYS_CPU:-}
if [ -z "$LIBGHOSTTY_CPU" ]; then
    if [ "$ARCH" = x86_64 ]; then LIBGHOSTTY_CPU=x86_64_v2; else LIBGHOSTTY_CPU=baseline; fi
fi
ENGINE=${ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else die "podman or docker is required for the reproducible musl build"
    fi
fi
need_command "$ENGINE"
mkdir -p "$OUTPUT_DIR" "${REPO_ROOT}/target"
OUTPUT_DIR=$(cd "$OUTPUT_DIR" && pwd)
CACHE_ROOT=$(linux_package_cache_root)
CONTAINERFILE="${REPO_ROOT}/packaging/linux/Containerfile.musl"
BUILDER_IMAGE=$(ensure_linux_builder_image "$ENGINE" "$CONTAINERFILE" musl)
BUILDER_KEY=${BUILDER_IMAGE##*:}
CARGO_CACHE_DIR=${CARGO_CACHE_DIR:-"${CACHE_ROOT}/cargo"}
TARGET_CACHE_DIR=${TARGET_CACHE_DIR:-"${CACHE_ROOT}/targets/musl-${BUILDER_KEY}"}
mkdir -p "$CARGO_CACHE_DIR" "$TARGET_CACHE_DIR"

# Alpine's native Rust target is x86_64-unknown-linux-musl. On x86_64 hosts the
# aarch64 musl target is cross-built against arm64 static Alpine packages,
# sharing the host cargo registry cache. Zig compiles C/C++ sources; the final
# Rust link runs arm64 Alpine GCC under qemu-user for its GCC LTO archives.
"$ENGINE" run --rm \
    -e CARGO_HOME=/cargo \
    -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    -e CARGO_PROFILE_RELEASE_LTO=false \
    -e CARGO_TARGET_DIR=/work/target/static-musl \
    -e CONMAN_STATIC_ARCH="$ARCH" \
    -e CONMAN_STATIC_CROSS="$CROSS_TARGET" \
    -e CONMAN_REPORTED_VERSION="$REPORTED_VERSION" \
    -e EXPECTED_VERSION="${EXPECTED_VERSION:-}" \
    -e LIBGHOSTTY_VT_SYS_CPU="$LIBGHOSTTY_CPU" \
    -v "${REPO_ROOT}:/work:z" \
    -v "${CARGO_CACHE_DIR}:/cargo:z" \
    -v "${TARGET_CACHE_DIR}:/work/target/static-musl:z" \
    -v "${OUTPUT_DIR}:/output:Z" \
    -w /work \
    "$BUILDER_IMAGE" \
    bash -euxc '
        git config --global --add safe.directory /work
        target_args=()
        if [ "$CONMAN_STATIC_CROSS" = 1 ]; then
          target_args=(--target aarch64-unknown-linux-musl)
          target_dir=/work/target/static-musl/aarch64-unknown-linux-musl/release
          export CC_aarch64_unknown_linux_musl=/usr/local/bin/zig-cc-aarch64-linux-musl
          export CXX_aarch64_unknown_linux_musl=/usr/local/bin/zig-cxx-aarch64-linux-musl
          export AR_aarch64_unknown_linux_musl=ar
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/usr/local/bin/zig-cc-aarch64-linux-musl
          export PKG_CONFIG_ALLOW_CROSS=1
          export PKG_CONFIG_SYSROOT_DIR=/opt/sysroot-aarch64
          export PKG_CONFIG_LIBDIR=/opt/sysroot-aarch64/usr/lib/pkgconfig:/opt/sysroot-aarch64/usr/share/pkgconfig
        else
          target_dir=/work/target/static-musl/release
        fi
        export PKG_CONFIG_ALL_STATIC=1
        # libz-sys 1.1.33 otherwise dynamically links libz.so.1 when zlib dev headers are present.
        export LIBZ_SYS_STATIC=1
        cargo build --locked --release "${target_args[@]}" -p conman -p conmanctl
        ARCH="$CONMAN_STATIC_ARCH" scripts/package/linux/build-static-archive.sh \
          "$target_dir" /output
    '

printf 'Static Linux %s artifacts are in %s\n' "$ARCH" "$OUTPUT_DIR"
