#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"

REPO_ROOT=$(linux_package_root)
OUTPUT_DIR=${1:-"${REPO_ROOT}/dist/packages"}
ARCH=$(normalize_arch "${ARCH:-$(uname -m)}")
case "$ARCH" in
    x86_64|aarch64) ;;
    *) die "unsupported Linux package architecture: $ARCH" ;;
esac
if [ "$(uname -m)" != "x86_64" ] && [ "$ARCH" != "$(normalize_arch "$(uname -m)")" ]; then
    die "cross Linux packaging uses the pinned x86_64 Bookworm builder"
fi
ENGINE=${ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else die "podman or docker is required for the baseline Linux build"
    fi
fi
need_command "$ENGINE"
mkdir -p "$OUTPUT_DIR" "${REPO_ROOT}/target"
OUTPUT_DIR=$(cd "$OUTPUT_DIR" && pwd)
CACHE_ROOT=$(linux_package_cache_root)
CONTAINERFILE="${REPO_ROOT}/packaging/linux/Containerfile.bookworm"
BUILDER_IMAGE=$(ensure_linux_builder_image "$ENGINE" "$CONTAINERFILE" bookworm)
BUILDER_KEY=${BUILDER_IMAGE##*:}
CARGO_CACHE_DIR=${CARGO_CACHE_DIR:-"${CACHE_ROOT}/cargo"}
TARGET_CACHE_DIR=${TARGET_CACHE_DIR:-"${CACHE_ROOT}/targets/bookworm-${BUILDER_KEY}"}
TOOLS_CACHE_DIR=${TOOLS_CACHE_DIR:-"${CACHE_ROOT}/tools"}
mkdir -p "$CARGO_CACHE_DIR" "$TARGET_CACHE_DIR" "$TOOLS_CACHE_DIR"

# Debian 12 provides a conservative glibc 2.36 baseline. The image is
# digest-pinned and carries both native amd64 and cross aarch64 build tooling
# plus qemu-user so aarch64 binaries can be staged, dependency-scanned, and
# smoke-tested inside the same distribution without a second ARM64 runner.
LIBGHOSTTY_CPU=${LIBGHOSTTY_VT_SYS_CPU:-}
if [ -z "$LIBGHOSTTY_CPU" ]; then
    if [ "$ARCH" = x86_64 ]; then LIBGHOSTTY_CPU=x86_64_v2; else LIBGHOSTTY_CPU=baseline; fi
fi
TARGET_RUNNER=""
if [ "$ARCH" = aarch64 ]; then TARGET_RUNNER=/usr/bin/qemu-aarch64-static; fi
"$ENGINE" run --rm \
    -e CARGO_HOME=/cargo \
    -e CARGO_TARGET_DIR=/work/target/package-bookworm \
    -e APPIMAGE_EXTRACT_AND_RUN=1 \
    -e CONMAN_TARGET_ARCH="$ARCH" \
    -e CONMAN_TARGET_EXEC=1 \
    -e CONMAN_TARGET_RUNNER="$TARGET_RUNNER" \
    -e EXPECTED_VERSION="${EXPECTED_VERSION:-}" \
    -e LIBGHOSTTY_VT_SYS_CPU="$LIBGHOSTTY_CPU" \
    -e LIBZ_SYS_STATIC=1 \
    -e TOOLS_DIR=/tools-cache/appimage-tools \
    -v "${REPO_ROOT}:/work:z" \
    -v "${CARGO_CACHE_DIR}:/cargo:z" \
    -v "${TARGET_CACHE_DIR}:/work/target/package-bookworm:z" \
    -v "${TOOLS_CACHE_DIR}:/tools-cache:z" \
    -v "${OUTPUT_DIR}:/output:Z" \
    -w /work \
    "$BUILDER_IMAGE" \
    bash -euxo pipefail -c '
        git config --global --add safe.directory /work
        target_arch="$CONMAN_TARGET_ARCH"
        if [ "$target_arch" = "x86_64" ]; then
          target_args=()
          target_dir=/work/target/package-bookworm/release
        else
          target_args=(--target aarch64-unknown-linux-gnu)
          target_dir=/work/target/package-bookworm/aarch64-unknown-linux-gnu/release
          export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
          export CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++
          export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
          export PKG_CONFIG_ALLOW_CROSS=1
          export PKG_CONFIG_LIBDIR=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig
        fi
        cargo build --locked --release "${target_args[@]}" -p conman -p conmanctl
        stage_dir="/work/dist/linux-stage-${target_arch}"
        prepare_args=(
          --target-dir "$target_dir"
          --stage-dir "$stage_dir"
          --platform "linux-${target_arch}"
          --upx-cache /tools-cache/upx
        )
        if [ -n "$EXPECTED_VERSION" ]; then
          prepare_args+=(--expected-version "$EXPECTED_VERSION")
        fi
        if [ -n "${CONMAN_TARGET_RUNNER:-}" ]; then
          prepare_args+=(--target-runner "$CONMAN_TARGET_RUNNER")
        fi
        python3 scripts/dist/prepare_release.py "${prepare_args[@]}"
        . scripts/package/linux/common.sh
        install_distribution_notices /work "${stage_dir}/licenses"
        ARCH="$target_arch" PACKAGE_DEPENDENCY_BINARY_DIR="$target_dir" \
          scripts/package/linux/build-deb.sh "$stage_dir" /output
        ARCH="$target_arch" APPIMAGE_DEPLOY_BINARY_DIR="$target_dir" \
          scripts/package/linux/build-appimage.sh "$stage_dir" /output
        python3 scripts/dist/package_release.py \
          --stage-dir "$stage_dir" --output-dir /output
        ARCH="$target_arch" scripts/package/linux/build-rpm.sh "$stage_dir" /output
        CONMAN_ARCH_DEPENDENCY_BINARY_DIR="$target_dir" \
          scripts/package/linux/build-arch.sh "$stage_dir" /output
    '

printf 'Finalized Linux %s DEB, RPM, Arch, AppImage, and tar artifacts are in %s\n' "$ARCH" "$OUTPUT_DIR"
