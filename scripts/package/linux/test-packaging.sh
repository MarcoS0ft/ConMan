#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"
REPO_ROOT=$(linux_package_root)

need_command desktop-file-validate
need_command readelf
need_command cc
need_command file
need_command zstd
desktop-file-validate "${REPO_ROOT}/packaging/linux/com.marcos0ft.conman.desktop"
grep -q '<id>com.marcos0ft.conman</id>' \
    "${REPO_ROOT}/packaging/linux/com.marcos0ft.conman.metainfo.xml"

[ "$(normalize_arch amd64)" = x86_64 ]
[ "$(deb_arch aarch64)" = arm64 ]
[ "$(artifact_version '0.1.0-dev.2+gabc')" = '0.1.0-dev.2-gabc' ]
[ "$(deb_version '0.1.0-dev.2+gabc')" = '0.1.0~dev.2+gabc' ]
[ "$(rpm_version '0.1.0-dev.2+gabc')" = '0.1.0~dev.2.gabc' ]
[ "$(arch_pkgver '0.1.0')" = '0.1.0' ]
[ "$(arch_pkgver '0.1.0-dev.2+gabc')" = '0.1.0dev.2.gabc' ]
[ "$(arch_pkgver '0.3.0-42+deadbeef')" = '0.3.0pre.42.deadbeef' ]
[ "$(arch_pkgver '1.0.0-rc1+build/1')" = '1.0.0rc1.build.1' ]
[ "$(arch_soname_package libc.so.6)" = glibc ]
[ "$(arch_soname_package libgcc_s.so.1)" = libgcc ]
if (arch_soname_package libunmapped.so.1) >/dev/null 2>&1; then
    die "Arch soname map accepted an unknown library"
fi
EXPECTED_VERSION=0.1.0 require_expected_version 0.1.0
if (EXPECTED_VERSION=0.1.0 require_expected_version 0.1.1) >/dev/null 2>&1; then
    die "expected-version validation accepted a mismatched binary"
fi
if command -v rpmdev-vercmp >/dev/null 2>&1; then
    if rpmdev-vercmp '0.1.0~dev.1-1' '0.1.0-1' >/dev/null; then rpm_cmp=0; else rpm_cmp=$?; fi
    [ "$rpm_cmp" -eq 12 ] || die "RPM prerelease does not sort before stable"
elif command -v rpm >/dev/null 2>&1; then
    [ "$(rpm --eval '%{lua: print(rpm.vercmp("0.1.0~dev.1", "0.1.0"))}')" = -1 ] || \
        die "RPM prerelease does not sort before stable"
fi
ldd_reports_static "$(printf '\t/lib/ld-musl-x86_64.so.1 (0x7f0123456000)')"
if ldd_reports_static $'libc.so.6 => /lib/libc.so.6 (0x7f0123456000)'; then
    die "static ldd classifier accepted a resolved dependency"
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/conman-package-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
cp /bin/true "${WORK}/dynamic"
if (assert_fully_static_elf "${WORK}/dynamic") >/dev/null 2>&1; then
    die "static validation accepted a dynamically linked executable"
fi
printf 'tampered' >"${WORK}/tool"
if (verify_sha256 "${WORK}/tool" '0000000000000000000000000000000000000000000000000000000000000000') \
    >/dev/null 2>&1; then
    die "checksum validation accepted incorrect bytes"
fi

# Exercise AppRun routing without requiring AppImage/FUSE.
mkdir -p "${WORK}/AppDir/usr/bin" "${WORK}/home"
cp /bin/true "${WORK}/fake.AppImage"
chmod 0755 "${WORK}/fake.AppImage"
cp "${SCRIPT_DIR}/AppRun" "${WORK}/AppDir/AppRun"
cat >"${WORK}/AppDir/usr/bin/conmanctl" <<'EOF'
#!/bin/sh
printf 'ctl:%s\n' "$*"
EOF
cat >"${WORK}/AppDir/usr/bin/conman" <<'EOF'
#!/bin/sh
printf 'gui:%s\n' "$*"
EOF
chmod 0755 "${WORK}/AppDir/AppRun" "${WORK}/AppDir/usr/bin/conman" "${WORK}/AppDir/usr/bin/conmanctl"
[ "$(CONMAN_UPDATE_HELPER_PLAN=/private/plan "${WORK}/AppDir/AppRun" --example)" = 'gui:' ]
[ "$("${WORK}/AppDir/AppRun" --conmanctl ping)" = 'ctl:ping' ]
[ "$("${WORK}/AppDir/AppRun" --example)" = 'gui:--example' ]
HOME="${WORK}/home" APPIMAGE="${WORK}/fake.AppImage" "${WORK}/AppDir/AppRun" --install-cli >/dev/null
[ "$("${WORK}/home/.local/bin/conmanctl" test)" = 'ctl:test' ]
test -f "${WORK}/home/.local/share/conman/appimage-cli.json"
printf 'modified\n' >"${WORK}/home/.local/bin/conmanctl"
if HOME="${WORK}/home" APPIMAGE="${WORK}/fake.AppImage" "${WORK}/AppDir/AppRun" --uninstall-cli >/dev/null 2>&1; then
    die "AppRun removed a user-modified conmanctl"
fi
test -f "${WORK}/home/.local/bin/conmanctl"
HOME="${WORK}/home" APPIMAGE="${WORK}/fake.AppImage" "${WORK}/AppDir/AppRun" --install-cli >/dev/null
HOME="${WORK}/home" APPIMAGE="${WORK}/fake.AppImage" "${WORK}/AppDir/AppRun" --uninstall-cli >/dev/null
[ ! -e "${WORK}/home/.local/bin/conmanctl" ]

# Arch split packages: build both conman-cli and conman-gui from a dummy ELF
# stage with the pure assembler, then validate metadata, MTREE, permissions,
# non-overlap, determinism, and checksum sidecars.
cat >"${WORK}/arch-stub.c" <<'EOF'
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("ConMan 0.1.0-dev.2+gabc");
        return 0;
    }
    puts("ConMan packaging stub");
    return 0;
}
EOF
cc -O2 -o "${WORK}/arch-stub" "${WORK}/arch-stub.c"
mkdir -p "${WORK}/arch-stage"
install -m0755 "${WORK}/arch-stub" "${WORK}/arch-stage/conman"
install -m0755 "${WORK}/arch-stub" "${WORK}/arch-stage/conmanctl"
ARCH_TEST_VERSION=0.1.0-dev.2+gabc
ARCH_TEST_PKGVER=0.1.0dev.2.gabc
TEST_ARCH=$(elf_pacman_arch "${WORK}/arch-stage/conman")
[ "$TEST_ARCH" = "$(normalize_arch "$(uname -m)")" ] || \
    die "elf_pacman_arch did not match the host architecture"

if EXPECTED_VERSION="$ARCH_TEST_VERSION" SOURCE_DATE_EPOCH=1700000000 \
    CONMAN_ARCH_PACKAGER='ConMan packaging test <packaging@example.invalid>' \
    "${SCRIPT_DIR}/build-arch.sh" "${WORK}/arch-stage" "${WORK}/arch-unfinalized" \
    >/dev/null 2>&1; then
    die "Arch builder accepted an unfinalized release stage"
fi

build_arch_test() {
    local output=$1
    EXPECTED_VERSION="$ARCH_TEST_VERSION" \
    SOURCE_DATE_EPOCH=1700000000 \
    CONMAN_ARCH_ALLOW_UNFINALIZED=1 \
    CONMAN_ARCH_PACKAGER='ConMan packaging test <packaging@example.invalid>' \
        "${SCRIPT_DIR}/build-arch.sh" "${WORK}/arch-stage" "$output" >/dev/null
}
build_arch_test "${WORK}/arch-out-a"
build_arch_test "${WORK}/arch-out-b"

CLI_ARTIFACT="conman-cli-${ARCH_TEST_PKGVER}-1-${TEST_ARCH}.pkg.tar.zst"
GUI_ARTIFACT="conman-gui-${ARCH_TEST_PKGVER}-1-${TEST_ARCH}.pkg.tar.zst"
for artifact in "$CLI_ARTIFACT" "$GUI_ARTIFACT"; do
    for build in a b; do
        test -f "${WORK}/arch-out-${build}/${artifact}" || die "missing ${artifact} in run ${build}"
        test -f "${WORK}/arch-out-${build}/${artifact}.sha256" || \
            die "missing checksum sidecar for ${artifact} in run ${build}"
        (cd "${WORK}/arch-out-${build}" && sha256sum -c "${artifact}.sha256" >/dev/null)
    done
    cmp "${WORK}/arch-out-a/${artifact}" "${WORK}/arch-out-b/${artifact}" || \
        die "Arch package build is not deterministic: ${artifact}"
done

python3 "${SCRIPT_DIR}/arch_package.py" inspect \
    "${WORK}/arch-out-a/${CLI_ARTIFACT}" >"${WORK}/arch-cli.json"
python3 "${SCRIPT_DIR}/arch_package.py" inspect \
    "${WORK}/arch-out-a/${GUI_ARTIFACT}" >"${WORK}/arch-gui.json"

tar --zstd -xOf "${WORK}/arch-out-a/${GUI_ARTIFACT}" .MTREE | gzip -dc >"${WORK}/arch-gui.mtree"
grep -Fxq '#mtree' "${WORK}/arch-gui.mtree" || die "Arch .MTREE is not gzipped mtree data"
grep -q '^\./usr/bin/conman ' "${WORK}/arch-gui.mtree" || \
    die "Arch .MTREE is missing usr/bin/conman"

mkdir -p "${WORK}/arch-gui-extract"
tar --zstd -xf "${WORK}/arch-out-a/${GUI_ARTIFACT}" -C "${WORK}/arch-gui-extract" --no-same-owner
desktop-file-validate \
    "${WORK}/arch-gui-extract/usr/share/applications/com.marcos0ft.conman.desktop"
grep -Fq '<id>com.marcos0ft.conman</id>' \
    "${WORK}/arch-gui-extract/usr/share/metainfo/com.marcos0ft.conman.metainfo.xml"
if grep -Fq '<binary>conmanctl</binary>' \
    "${WORK}/arch-gui-extract/usr/share/metainfo/com.marcos0ft.conman.metainfo.xml"; then
    die "conman-gui metainfo claims conmanctl, which conman-cli ships"
fi

python3 - "${WORK}/arch-cli.json" "${WORK}/arch-gui.json" "${WORK}" "$TEST_ARCH" <<'PY'
import json
from pathlib import Path
import sys

cli_path, gui_path, work_arg, arch = sys.argv[1:]
work = Path(work_arg)
cli = json.loads(Path(cli_path).read_text())
gui = json.loads(Path(gui_path).read_text())


def one(info, key):
    values = info.get(key, [])
    if len(values) != 1:
        raise AssertionError(f"{key}: expected one value, got {values}")
    return values[0]


icon = "usr/share/icons/hicolor/128x128/apps/com.marcos0ft.conman.png"
expected_files = {
    "conman-cli": {
        "usr/bin/conmanctl": "0755",
        "usr/share/licenses/conman-cli/LICENSE-APACHE": "0644",
        "usr/share/licenses/conman-cli/LICENSE-MIT": "0644",
    },
    "conman-gui": {
        "usr/bin/conman": "0755",
        "usr/share/applications/com.marcos0ft.conman.desktop": "0644",
        "usr/share/metainfo/com.marcos0ft.conman.metainfo.xml": "0644",
        icon: "0644",
        **{
            f"usr/share/licenses/conman-gui/{name}": "0644"
            for name in (
                "FONT-NOTICE.md",
                "JetBrainsMono-OFL.txt",
                "LICENSE-APACHE",
                "LICENSE-MIT",
                "SymbolsNerdFont-LICENSE-MIT.txt",
            )
        },
    },
}

for name, summary in (("conman-cli", cli), ("conman-gui", gui)):
    info = summary["pkginfo"]
    assert one(info, "pkgname") == name, (name, info)
    assert one(info, "pkgbase") == "conman"
    assert one(info, "pkgver") == "0.1.0dev.2.gabc-1"
    assert one(info, "url") == "https://github.com/MarcoS0ft/ConMan"
    assert one(info, "arch") == arch
    assert one(info, "builddate") == "1700000000"
    assert one(info, "packager") == "ConMan packaging test <packaging@example.invalid>"
    assert one(info, "pkgdesc").strip()
    assert "glibc" in info["depend"]
    assert "libgcc" in info["depend"]
    assert "MIT OR Apache-2.0" in info["license"]
    assert "conman-bin" in info["conflict"]
    buildinfo = summary["buildinfo"]
    assert buildinfo["builddir"] == ["/build"]
    assert buildinfo["startdir"] == ["/build"]
    assert buildinfo["buildtool"] == ["conman-build-arch"]
    assert len(buildinfo["pkgbuild_sha256sum"][0]) == 64
    files = {path: meta["mode"] for path, meta in summary["files"].items()}
    assert files == expected_files[name], (name, files)
    assert str(work) not in json.dumps(summary), "host work path leaked into metadata"

assert not set(cli["files"]) & set(gui["files"]), "Arch packages overlap"
assert "fontconfig" not in cli["pkginfo"]["depend"]
assert "OFL-1.1" in gui["pkginfo"]["license"]
for dependency in (
    "fontconfig",
    "hicolor-icon-theme",
    "libglvnd",
    "libx11",
    "libxcursor",
    "libxi",
    "libxrender",
    "libxkbcommon",
    "libxkbcommon-x11",
    "wayland",
):
    assert dependency in gui["pkginfo"]["depend"], dependency
assert any(
    entry.startswith("conman-cli:")
    for entry in gui["pkginfo"].get("optdepend", [])
)
PY

mkdir -p "${WORK}/stage-aarch64"
cat >"${WORK}/stage-aarch64/release-metadata.json" <<'EOF'
{
  "version": "0.1.0-dev.2+gabc",
  "sanitized_version": "0.1.0-dev.2-gabc",
  "platform": "linux-aarch64",
  "packed_with_upx": true,
  "upx_version": "5.2.0",
  "executables": ["conman", "conmanctl"]
}
EOF
require_finalized_stage "${WORK}/stage-aarch64" linux-aarch64
if (require_finalized_stage "${WORK}/stage-aarch64" linux-x86_64) >/dev/null 2>&1; then
    die "finalized-stage validation accepted a mismatched architecture"
fi
[ "$(CONMAN_REPORTED_VERSION='0.1.0-dev.2+gabc' binary_version "${WORK}/does-not-exist")" = '0.1.0-dev.2+gabc' ]

# CONMAN_TARGET_RUNNER must be honored by run_target and binary_version without host binfmt_misc.
mkdir -p "${WORK}/runner-stage"
printf 'foreign-elf-stub\n' >"${WORK}/runner-stage/conman"
printf 'foreign-elf-stub\n' >"${WORK}/runner-stage/conmanctl"
chmod 0755 "${WORK}/runner-stage/conman" "${WORK}/runner-stage/conmanctl"
cat >"${WORK}/fake-runner.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"${FAKE_RUNNER_LOG:?}"
printf 'ConMan 0.9.1-cross.1\n'
EOF
chmod 0755 "${WORK}/fake-runner.sh"
FAKE_RUNNER_LOG="${WORK}/runner.log" \
CONMAN_TARGET_RUNNER="${WORK}/fake-runner.sh" \
    run_target "${WORK}/runner-stage/conman" --version >/dev/null
[ "$(FAKE_RUNNER_LOG="${WORK}/runner.log" CONMAN_TARGET_RUNNER="${WORK}/fake-runner.sh" \
    binary_version "${WORK}/runner-stage")" = '0.9.1-cross.1' ]
grep -Fq "${WORK}/runner-stage/conman --version" "${WORK}/runner.log" || \
    die "binary_version did not invoke conman through CONMAN_TARGET_RUNNER"
grep -Fq "${WORK}/runner-stage/conmanctl --version" "${WORK}/runner.log" || \
    die "binary_version did not invoke conmanctl through CONMAN_TARGET_RUNNER"

# Security & SELinux hardening contracts for Linux container builders.
if grep -rn -- '--allow-untrusted' "${REPO_ROOT}/packaging" >/dev/null 2>&1; then
    die "Containerfiles must never pass --allow-untrusted to apk"
fi
grep -q -- '--keys-dir /usr/share/apk/keys/aarch64' "${REPO_ROOT}/packaging/linux/Containerfile.musl"
for container_script in \
    "${REPO_ROOT}/scripts/package/linux/check-arch-container.sh" \
    "${REPO_ROOT}/scripts/package/linux/build-portable-container.sh" \
    "${REPO_ROOT}/scripts/package/linux/build-static-container.sh"; do
    if grep -Eq ':(/work|/cargo|/cargo-target|/work/target/[^:]+|/tools-cache):(ro,)?Z"' "$container_script"; then
        die "shared cache or checkout mount uses exclusive :Z in ${container_script}"
    fi
done
grep -q ':/output:Z"' "${REPO_ROOT}/scripts/package/linux/build-portable-container.sh"
grep -q ':/output:Z"' "${REPO_ROOT}/scripts/package/linux/build-static-container.sh"
grep -q 'run_target ' "${REPO_ROOT}/scripts/package/linux/build-deb.sh"
grep -q 'run_target ' "${REPO_ROOT}/scripts/package/linux/build-arch.sh"
grep -q -- '--target-runner' "${REPO_ROOT}/scripts/package/linux/build-portable-container.sh"
grep -q 'binfmt_misc' "${REPO_ROOT}/scripts/package/linux/build-appimage.sh"

grep -q 'aarch64-unknown-linux-gnu' "${REPO_ROOT}/scripts/package/linux/build-portable-container.sh"
grep -q 'qemu-user-static' "${REPO_ROOT}/packaging/linux/Containerfile.bookworm"
grep -q 'aarch64-unknown-linux-gnu' "${REPO_ROOT}/packaging/linux/Containerfile.bookworm"
grep -q 'aarch64-unknown-linux-musl' "${REPO_ROOT}/scripts/package/linux/build-static-container.sh"
grep -q 'aarch64-unknown-linux-musl' "${REPO_ROOT}/packaging/linux/Containerfile.musl"
grep -q 'aarch64-alpine-linux-musl-gcc' "${REPO_ROOT}/packaging/linux/zig-musl-cc.sh"
grep -q 'qemu-aarch64' "${REPO_ROOT}/packaging/linux/Containerfile.musl"
grep -q 'linuxdeploy-aarch64.AppImage' "${REPO_ROOT}/scripts/package/linux/build-appimage.sh"
grep -q '25703f02796c400e02126d3caa844048f6bc9701e38a723e3f2644346ecec287' \
    "${REPO_ROOT}/scripts/package/linux/build-appimage.sh"
grep -q 'CONMAN_GATEWAY_ARCHES' "${REPO_ROOT}/scripts/package/gateway/build-release-container.sh"
for containerfile in \
    "${REPO_ROOT}/packaging/linux/Containerfile.bookworm" \
    "${REPO_ROOT}/packaging/linux/Containerfile.gateway" \
    "${REPO_ROOT}/packaging/linux/Containerfile.musl"; do
    grep -Fxq 'ENV LIBZ_SYS_STATIC=1' "$containerfile" || \
        die "missing ENV LIBZ_SYS_STATIC=1 in ${containerfile}"
done
grep -q 'LIBZ_SYS_STATIC=1' "${REPO_ROOT}/scripts/package/linux/build-portable-container.sh"
grep -q 'LIBZ_SYS_STATIC=1' "${REPO_ROOT}/scripts/package/linux/build-static-container.sh"
grep -q 'LIBZ_SYS_STATIC=1' "${REPO_ROOT}/scripts/package/gateway/build-release-container.sh"
grep -q 'aarch64-pc-windows-msvc' "${REPO_ROOT}/.github/workflows/package-release.yml"
grep -q 'linux-aarch64' "${REPO_ROOT}/.github/workflows/ci.yml"
grep -q 'windows-arm64' "${REPO_ROOT}/.github/workflows/ci.yml"

printf 'Linux packaging contract tests passed.\n'
