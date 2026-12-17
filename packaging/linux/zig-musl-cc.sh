#!/bin/bash
# Zig-based C/C++ compiler wrapper for cross-building aarch64 musl targets.
# Invoked as zig-cc-aarch64-linux-musl or zig-cxx-aarch64-linux-musl.
#
# C/C++ compilation uses Zig's bundled musl toolchain. Rust final links use
# the arm64 Alpine GCC under qemu-user instead, because Alpine's static system
# libraries are GCC LTO archives that Zig's LLVM linker cannot consume.
set -euo pipefail

mode=cc
case "$(basename "$0")" in
    *cxx*) mode=c++ ;;
esac

args=()
skip_next=0
rust_link=0
for arg in "$@"; do
    if [ "$skip_next" = 1 ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        --target=*|-target=*) continue ;;
        --target|-target)
            skip_next=1
            continue
            ;;
        -nostartfiles|-nodefaultlibs) rust_link=1 ;;
    esac
    args+=("$arg")
done

if [ "$rust_link" = 1 ]; then
    QEMU_LD_PREFIX=/opt/sysroot-aarch64 exec /usr/bin/qemu-aarch64 \
        /opt/sysroot-aarch64/usr/bin/aarch64-alpine-linux-musl-gcc \
        --sysroot=/opt/sysroot-aarch64 "${args[@]}"
fi

exec /opt/zig/zig "$mode" -target aarch64-linux-musl "${args[@]}"
