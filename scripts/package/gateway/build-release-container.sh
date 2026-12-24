#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../linux/common.sh
. "${SCRIPT_DIR}/../linux/common.sh"

REPO_ROOT=$(linux_package_root)
OUTPUT_DIR=""
EXPECTED_VERSION=${EXPECTED_VERSION:-}
GATEWAY_ARCHES=${CONMAN_GATEWAY_ARCHES:-x86_64}
for arch in $GATEWAY_ARCHES; do
    case "$arch" in
        x86_64|aarch64) ;;
        *) die "unsupported gateway architecture: $arch" ;;
    esac
done

usage() {
    cat <<'EOF'
Usage: scripts/package/gateway/build-release-container.sh [OUTPUT_DIR] [--version VERSION]

Build the matched ConMan gateway RPM, standalone WebAssembly client archive,
and SHA256SUMS inside the pinned Debian 12 (Bookworm) gateway builder container.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --version)
            [ $# -ge 2 ] || die "--version requires an argument"
            EXPECTED_VERSION=$2
            shift 2
            ;;
        --version=*)
            EXPECTED_VERSION=${1#--version=}
            shift
            ;;
        -*)
            die "unknown option: $1"
            ;;
        *)
            if [ -n "$OUTPUT_DIR" ]; then
                die "unexpected positional argument: $1"
            fi
            OUTPUT_DIR=$1
            shift
            ;;
    esac
done

OUTPUT_DIR=${OUTPUT_DIR:-"${REPO_ROOT}/dist/packages"}
ENGINE=${ENGINE:-}
if [ -z "$ENGINE" ]; then
    if command -v podman >/dev/null 2>&1; then ENGINE=podman
    elif command -v docker >/dev/null 2>&1; then ENGINE=docker
    else die "podman or docker is required for the Bookworm gateway build"
    fi
fi
need_command "$ENGINE"
need_command python3
need_command git

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(cd "$OUTPUT_DIR" && pwd)
CACHE_ROOT=$(linux_package_cache_root)
CONTAINERFILE="${REPO_ROOT}/packaging/linux/Containerfile.gateway"
BUILDER_IMAGE=$(ensure_linux_builder_image "$ENGINE" "$CONTAINERFILE" gateway)
BUILDER_KEY=${BUILDER_IMAGE##*:}
CARGO_CACHE_DIR=${CARGO_CACHE_DIR:-"${CACHE_ROOT}/cargo"}
TARGET_CACHE_DIR=${TARGET_CACHE_DIR:-"${CACHE_ROOT}/targets/gateway-${BUILDER_KEY}"}
mkdir -p "$CARGO_CACHE_DIR" "$TARGET_CACHE_DIR"

GHOSTTY_COMMIT=$(PYTHONDONTWRITEBYTECODE=1 python3 -c \
    'import sys; sys.path.insert(0, sys.argv[1]); import stamp; print(stamp.GHOSTTY_COMMIT)' \
    "${REPO_ROOT}/scripts/package/browser")
[ -n "$GHOSTTY_COMMIT" ] || die "failed to read GHOSTTY_COMMIT from scripts/package/browser/stamp.py"

if [ -n "${GHOSTTY_SOURCE_DIR:-}" ]; then
    [ -d "$GHOSTTY_SOURCE_DIR" ] || die "GHOSTTY_SOURCE_DIR is not a directory: ${GHOSTTY_SOURCE_DIR}"
    GHOSTTY_HOST_DIR=$(cd "$GHOSTTY_SOURCE_DIR" && pwd)
    GHOSTTY_MOUNT="${GHOSTTY_HOST_DIR}:/conman-cache/ghostty:ro,z"
else
    GHOSTTY_HOST_DIR="${CACHE_ROOT}/ghostty-${GHOSTTY_COMMIT}"
    mkdir -p "$GHOSTTY_HOST_DIR"
    if [ ! -d "${GHOSTTY_HOST_DIR}/.git" ]; then
        git init -q "$GHOSTTY_HOST_DIR"
    fi
    current_head=$(git -C "$GHOSTTY_HOST_DIR" rev-parse --verify "HEAD^{commit}" 2>/dev/null || true)
    if [ "$current_head" != "$GHOSTTY_COMMIT" ]; then
        git -C "$GHOSTTY_HOST_DIR" fetch --depth=1 https://github.com/ghostty-org/ghostty.git "$GHOSTTY_COMMIT"
        git -C "$GHOSTTY_HOST_DIR" checkout -q --detach FETCH_HEAD
    fi
    git -C "$GHOSTTY_HOST_DIR" reset --hard "$GHOSTTY_COMMIT"
    git -C "$GHOSTTY_HOST_DIR" clean -ffdx
    GHOSTTY_MOUNT="${GHOSTTY_HOST_DIR}:/conman-cache/ghostty:ro,z"
fi

# Debian 12 provides a conservative glibc 2.36 baseline. Keep the container
# environment free of compiler/profile overrides so scripts/package/browser/stamp.py
# preflight passes cleanly and build.py applies deterministic path remapping.
"$ENGINE" run --rm \
    -e CARGO_HOME=/conman-cache/cargo \
    -e CONMAN_GATEWAY_ARCHES="$GATEWAY_ARCHES" \
    -e EXPECTED_VERSION="${EXPECTED_VERSION}" \
    -e LIBZ_SYS_STATIC=1 \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -v "${REPO_ROOT}:/workspace/conman:ro,z" \
    -v "${CARGO_CACHE_DIR}:/conman-cache/cargo:z" \
    -v "${TARGET_CACHE_DIR}:/conman-cache/target:z" \
    -v "${GHOSTTY_MOUNT}" \
    -v "${OUTPUT_DIR}:/conman-output:Z" \
    -w /workspace/conman \
    "$BUILDER_IMAGE" \
    bash -euxo pipefail -c '
        unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET CARGO_INCREMENTAL
        unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTDOC RUSTDOCFLAGS
        unset CC CXX AR CFLAGS CXXFLAGS CPPFLAGS LDFLAGS
        unset LIBGHOSTTY_VT_SYS_OPTIMIZE LIBGHOSTTY_VT_SYS_CPU GHOSTTY_ZIG_SYSTEM_DIR

        build_root=$(mktemp -d /tmp/conman-gateway-build.XXXXXX)
        trap '\''rm -rf "$build_root"'\'' EXIT
        export HOME="$build_root/home"
        mkdir -p "$HOME"

        git config --file "$HOME/.gitconfig" --add safe.directory /workspace/conman
        git config --file "$HOME/.gitconfig" --add safe.directory /conman-cache/ghostty

        # Resolve acorn without writing root-owned files into the read-only checkout.
        # Node ESM walks up from /workspace/conman/scripts/package/browser/scan-module-graph.mjs
        # to /workspace/node_modules when the checkout has no local node_modules.
        if [ ! -d /workspace/conman/scripts/package/browser/node_modules/acorn ]; then
            cp /workspace/conman/scripts/package/browser/package.json \
               /workspace/conman/scripts/package/browser/package-lock.json \
               /workspace/
            npm ci --ignore-scripts --prefix /workspace
        fi

        package_specs=()
        first_arch=""
        first_package=""
        extra_package_args=()
        for arch in $CONMAN_GATEWAY_ARCHES; do
          case "$arch" in
            x86_64) gateway_target=x86_64-unknown-linux-gnu ;;
            aarch64) gateway_target=aarch64-unknown-linux-gnu ;;
            *) echo "unsupported gateway architecture: $arch" >&2; exit 1 ;;
          esac
          build_dir="$build_root/build-${arch}"
          if [ "$arch" = "aarch64" ]; then
            CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
            CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
            AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
            CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
            PKG_CONFIG_ALLOW_CROSS=1 \
            python3 /workspace/conman/scripts/package/browser/build.py \
              --source-root /workspace/conman \
              --ghostty-source /conman-cache/ghostty \
              --zig /opt/zig/zig \
              --wasm-bindgen /opt/wasm-bindgen/bin/wasm-bindgen \
              --cargo-target-dir /conman-cache/target \
              --gateway-target "$gateway_target" \
              --output "$build_dir"
          else
            python3 /workspace/conman/scripts/package/browser/build.py \
              --source-root /workspace/conman \
              --ghostty-source /conman-cache/ghostty \
              --zig /opt/zig/zig \
              --wasm-bindgen /opt/wasm-bindgen/bin/wasm-bindgen \
              --cargo-target-dir /conman-cache/target \
              --gateway-target "$gateway_target" \
              --output "$build_dir"
          fi
          package_path="$build_dir/package"
          package_specs+=("$arch:$package_path")
          if [ -z "$first_arch" ]; then
            first_arch=$arch
            first_package=$package_path
          else
            extra_package_args+=(--extra-package "$arch=$package_path")
          fi
        done

        # Verify ELF dynamic dependencies and glibc <= 2.36 symbol versions for
        # every produced gateway architecture.
        for spec in "${package_specs[@]}"; do
          arch=${spec%%:*}
          package_path=${spec#*:}
          python3 - "$package_path/bin/conman-gateway" "$arch" <<'\''PY'\''
import re
import subprocess
import sys

binary = sys.argv[1]
arch = sys.argv[2]
allowed_needed = {
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    {"x86_64": "ld-linux-x86-64.so.2", "aarch64": "ld-linux-aarch64.so.1"}[arch],
}
max_glibc = (2, 36, 0)

dynamic = subprocess.check_output(["readelf", "-dW", binary], text=True)
needed = set(re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dynamic))
if not needed:
    raise SystemExit(f"expected DT_NEEDED entries in {binary}, found none")
unexpected = sorted(needed - allowed_needed)
if unexpected:
    raise SystemExit(f"unexpected DT_NEEDED dependencies in {binary}: {unexpected}")

versions_out = subprocess.check_output(["readelf", "--version-info", binary], text=True)
glibc_versions = [
    (int(maj), int(minor), int(patch or 0))
    for maj, minor, patch in re.findall(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?", versions_out)
]
if not glibc_versions:
    raise SystemExit(f"expected GLIBC version symbols in {binary}, found none")
too_new = sorted({v for v in glibc_versions if v > max_glibc})
if too_new:
    formatted = ", ".join(f"{a}.{b}.{c}" if c else f"{a}.{b}" for a, b, c in too_new)
    raise SystemExit(f"{binary} requires GLIBC symbols newer than 2.36: {formatted}")

highest = max(glibc_versions)
highest_str = f"{highest[0]}.{highest[1]}.{highest[2]}" if highest[2] else f"{highest[0]}.{highest[1]}"
print(f"verified {arch} ELF baseline for {binary}: DT_NEEDED={sorted(needed)} max_glibc={highest_str}")
PY
        done

        release_args=(
            /workspace/conman/scripts/package/gateway/build-release.py
            "$first_package"
            /conman-output
            --arch "$first_arch"
        )
        if [ "${#extra_package_args[@]}" -gt 0 ]; then
          release_args+=("${extra_package_args[@]}")
        fi
        if [ -n "$EXPECTED_VERSION" ]; then
            release_args+=(--version "$EXPECTED_VERSION")
        fi
        python3 "${release_args[@]}"
    '

printf 'Finalized Linux gateway RPM(s), WebAssembly archive, and checksums are in %s\n' "$OUTPUT_DIR"
