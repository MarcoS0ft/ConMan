#!/usr/bin/env bash
# Build the split Arch Linux packages (conman-cli and conman-gui) from the
# finalized release stage. Usage:
#
#   build-arch.sh [STAGE_DIR] [OUTPUT_DIR]
#
# packaging/arch/PKGBUILD defines the metadata and file layout. The default
# backend evaluates its package functions exactly as makepkg would and writes
# deterministic .pkg.tar.zst archives with arch_package.py, so any Linux host
# with python3, zstd and binutils can build them; no Arch host or container is
# needed. On Arch, CONMAN_ARCH_BACKEND=makepkg runs the same PKGBUILD through
# makepkg. Both backends go through the same post-build verification.
#
# Environment:
#   EXPECTED_VERSION                   exact version the binaries must report
#   SOURCE_DATE_EPOCH                  build date (default: HEAD commit time)
#   CONMAN_ARCH_PACKAGER               packager field (default: ConMan maintainers)
#   CONMAN_ARCH_DEPENDENCY_BINARY_DIR  uncompressed copies of the binaries for
#                                      the shared-library audit (UPX hides
#                                      DT_NEEDED); defaults to STAGE_DIR
#   CONMAN_ARCH_ALLOW_UNFINALIZED=1    accept plain cargo binaries without
#                                      release-metadata.json (local checks only)
#   CONMAN_ARCH_BACKEND                pure (default) or makepkg
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=common.sh
. "${SCRIPT_DIR}/common.sh"

REPO_ROOT=$(linux_package_root)
BINARY_DIR=${1:-"${REPO_ROOT}/dist/linux-stage"}
OUTPUT_DIR=${2:-"${REPO_ROOT}/dist/packages"}
PKGBUILD="${REPO_ROOT}/packaging/arch/PKGBUILD"
ASSEMBLER="${SCRIPT_DIR}/arch_package.py"
BACKEND=${CONMAN_ARCH_BACKEND:-pure}
PACKAGER=${CONMAN_ARCH_PACKAGER:-ConMan maintainers}
PKGREL=1
PACKAGES=(conman-cli conman-gui)

for command in file python3 readelf sha256sum zstd tar desktop-file-validate; do
    need_command "$command"
done
case "$BACKEND" in
    pure) ;;
    makepkg) need_command makepkg ;;
    *) die "CONMAN_ARCH_BACKEND must be pure or makepkg, got: $BACKEND" ;;
esac
require_release_binaries "$BINARY_DIR"
ARCH=$(elf_pacman_arch "${BINARY_DIR}/conman")
[ "$(elf_pacman_arch "${BINARY_DIR}/conmanctl")" = "$ARCH" ] || \
    die "conman and conmanctl target different architectures"
if [ "${CONMAN_ARCH_ALLOW_UNFINALIZED:-0}" = 1 ]; then
    printf 'warning: packaging an unfinalized stage; never publish these packages\n' >&2
else
    require_finalized_stage "$BINARY_DIR" "linux-${ARCH}"
fi
VERSION=$(binary_version "$BINARY_DIR")
require_expected_version "$VERSION"
PKGVER=$(arch_pkgver "$VERSION")
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    BUILDDATE=$SOURCE_DATE_EPOCH
else
    BUILDDATE=$(git -C "$REPO_ROOT" log -1 --format=%ct HEAD 2>/dev/null) || \
        die "set SOURCE_DATE_EPOCH outside a Git checkout"
fi
case "$BUILDDATE" in ''|*[!0-9]*) die "invalid build date: $BUILDDATE" ;; esac
case "$PACKAGER" in *$'\n'*|'') die "CONMAN_ARCH_PACKAGER must be one line" ;; esac
DEPENDENCY_DIR=${CONMAN_ARCH_DEPENDENCY_BINARY_DIR:-$BINARY_DIR}

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(cd "$OUTPUT_DIR" && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/conman-arch.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# Stage layout consumed by the PKGBUILD (srcdir for makepkg).
SRC="${WORK}/src"
install -Dm0755 "${BINARY_DIR}/conman" "${SRC}/bin/conman"
install -Dm0755 "${BINARY_DIR}/conmanctl" "${SRC}/bin/conmanctl"
install_distribution_notices "$REPO_ROOT" "${SRC}/licenses"
install -Dm0644 "${REPO_ROOT}/packaging/linux/com.marcos0ft.conman.desktop" \
    "${SRC}/desktop/com.marcos0ft.conman.desktop"
install -Dm0644 "${REPO_ROOT}/packaging/linux/com.marcos0ft.conman.metainfo.xml" \
    "${SRC}/desktop/com.marcos0ft.conman.metainfo.xml"
install -Dm0644 "${REPO_ROOT}/resources/ConMan_128.png" \
    "${SRC}/desktop/com.marcos0ft.conman.png"

artifact_path() {
    printf '%s/%s-%s-%s-%s.pkg.tar.zst\n' "$OUTPUT_DIR" "$1" "$PKGVER" "$PKGREL" "$ARCH"
}

# Run one PKGBUILD package function the way makepkg does: in srcdir, under
# umask 022, with pkgname set to the split package. Prints the resulting
# metadata as .PKGINFO-style "key = value" lines.
evaluate_package() {
    local package=$1 pkgdir_out=$2
    (
        # shellcheck disable=SC2034 # pkgdir, srcdir and pkgname are read by the PKGBUILD.
        {
            umask 0022
            cd "$SRC"
            srcdir=$SRC
            pkgdir=$pkgdir_out
            CONMAN_ARCH_VERSION=$PKGVER
            CONMAN_ARCH_SHA256=SKIP
        }
        # shellcheck source=../../../packaging/arch/PKGBUILD
        . "$PKGBUILD"
        [ "$pkgbase" = conman ] || die "PKGBUILD pkgbase must be conman"
        [ "${pkgname[*]}" = "${PACKAGES[*]}" ] || die "PKGBUILD must split into: ${PACKAGES[*]}"
        [ "$pkgver" = "$PKGVER" ] && [ "$pkgrel" = "$PKGREL" ] || die "PKGBUILD version mismatch"
        case " ${arch[*]} " in *" ${ARCH} "*) ;; *) die "PKGBUILD does not support ${ARCH}" ;; esac
        unset pkgname
        pkgname=$package
        mkdir -p "$pkgdir"
        "package_${package}" >&2
        emit() { local key=$1 value; shift; for value in "$@"; do printf '%s = %s\n' "$key" "$value"; done; }
        emit pkgname "$pkgname"
        emit pkgdesc "${pkgdesc:?package_${package} must set pkgdesc}"
        emit url "$url"
        emit license "${license[@]}"
        emit replaces ${replaces[@]+"${replaces[@]}"}
        emit group ${groups[@]+"${groups[@]}"}
        emit conflict ${conflicts[@]+"${conflicts[@]}"}
        emit provides ${provides[@]+"${provides[@]}"}
        emit backup ${backup[@]+"${backup[@]}"}
        emit depend ${depends[@]+"${depends[@]}"}
        emit optdepend ${optdepends[@]+"${optdepends[@]}"}
    )
}

for package in "${PACKAGES[@]}"; do
    rm -f "$(artifact_path "$package")" "$(artifact_path "$package").sha256"
done

if [ "$BACKEND" = pure ]; then
    PKGBUILD_SHA256=$(sha256sum "$PKGBUILD" | awk '{print $1}')
    for package in "${PACKAGES[@]}"; do
        evaluate_package "$package" "${WORK}/pkg/${package}" >"${WORK}/${package}.fields"
        python3 "$ASSEMBLER" build \
            --pkgdir "${WORK}/pkg/${package}" \
            --fields "${WORK}/${package}.fields" \
            --pkgbase conman \
            --pkgver "$PKGVER" \
            --pkgrel "$PKGREL" \
            --arch "$ARCH" \
            --builddate "$BUILDDATE" \
            --packager "$PACKAGER" \
            --pkgbuild-sha256 "$PKGBUILD_SHA256" \
            --output "$(artifact_path "$package")" >/dev/null
    done
else
    MAKEPKG_DIR="${WORK}/makepkg"
    mkdir -p "$MAKEPKG_DIR"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${BUILDDATE}" \
        -C "$SRC" -cf - . | gzip -n >"${MAKEPKG_DIR}/conman-stage.tar.gz"
    cp "$PKGBUILD" "${MAKEPKG_DIR}/PKGBUILD"
    (
        cd "$MAKEPKG_DIR"
        CONMAN_ARCH_VERSION=$PKGVER \
        CONMAN_ARCH_SHA256=$(sha256sum conman-stage.tar.gz | awk '{print $1}') \
        SOURCE_DATE_EPOCH=$BUILDDATE PACKAGER=$PACKAGER PKGDEST=$OUTPUT_DIR PKGEXT=.pkg.tar.zst \
        BUILDDIR="${MAKEPKG_DIR}/build" CARCH=$ARCH \
            makepkg --noconfirm --nodeps --clean --force
    )
fi

# Verify what was written, independently of the backend that wrote it.
NEEDED_FILE="${WORK}/needed.txt"
: >"$NEEDED_FILE"
for binary in conman conmanctl; do
    dependency_binary="${DEPENDENCY_DIR}/${binary}"
    [ -f "$dependency_binary" ] || die "missing dependency-audit binary: $dependency_binary"
    sonames=$(LC_ALL=C readelf -dW "$dependency_binary" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
    [ -n "$sonames" ] || die "no DT_NEEDED in $dependency_binary; UPX hides them, so set CONMAN_ARCH_DEPENDENCY_BINARY_DIR to the uncompressed release binaries"
    for soname in $sonames; do
        owner=$(arch_soname_package "$soname") || \
            die "$binary needs $soname, which has no known Arch package; extend arch_soname_package and the PKGBUILD depends"
        printf '%s %s %s\n' "$binary" "$soname" "$owner" >>"$NEEDED_FILE"
    done
done

INSPECT_DIR="${WORK}/inspect"
mkdir -p "$INSPECT_DIR"
for package in "${PACKAGES[@]}"; do
    artifact=$(artifact_path "$package")
    [ -f "$artifact" ] || die "missing split package: $artifact"
    python3 "$ASSEMBLER" inspect "$artifact" >"${INSPECT_DIR}/${package}.json"
    mkdir -p "${INSPECT_DIR}/${package}"
    zstd -q -d -c "$artifact" | tar -x -C "${INSPECT_DIR}/${package}" --no-same-owner
done

python3 - "$INSPECT_DIR" "$NEEDED_FILE" "$PKGVER-$PKGREL" "$ARCH" "$BUILDDATE" "$PACKAGER" "$BACKEND" <<'PY'
import json
import sys
from pathlib import Path

inspect_dir, needed_file, full_version, arch, builddate, packager, backend = sys.argv[1:]
inspect_dir = Path(inspect_dir)
icon = "usr/share/icons/hicolor/128x128/apps/com.marcos0ft.conman.png"
expected = {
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
owner_binary = {"conmanctl": "conman-cli", "conman": "conman-gui"}


def fail(message: str) -> None:
    raise SystemExit(f"error: Arch package verification failed: {message}")


summaries = {name: json.loads((inspect_dir / f"{name}.json").read_text()) for name in expected}
for name, summary in summaries.items():
    info = summary["pkginfo"]
    one = {key: values[0] for key, values in info.items() if len(values) == 1}
    checks = {
        "pkgname": name,
        "pkgbase": "conman",
        "pkgver": full_version,
        "arch": arch,
        "builddate": builddate,
        "packager": packager,
        "url": "https://github.com/MarcoS0ft/ConMan",
    }
    for key, value in checks.items():
        if one.get(key) != value:
            fail(f"{name} .PKGINFO {key}={one.get(key)!r}, expected {value!r}")
    files = {path: meta["mode"] for path, meta in summary["files"].items()}
    if files != expected[name]:
        fail(f"{name} payload differs from contract: {sorted(set(files) ^ set(expected[name]))} {files}")
    if backend == "pure" and summary["buildinfo"].get("builddir") != ["/build"]:
        fail(f"{name} .BUILDINFO leaks a build directory")

overlap = set(summaries["conman-cli"]["files"]) & set(summaries["conman-gui"]["files"])
if overlap:
    fail(f"conman-cli and conman-gui both own {sorted(overlap)}")

for line in Path(needed_file).read_text().splitlines():
    binary, soname, owner = line.split()
    package = owner_binary[binary]
    if owner not in summaries[package]["pkginfo"].get("depend", []):
        fail(f"{package} must depend on {owner} for {soname}")

gui = inspect_dir / "conman-gui"
metainfo = (gui / "usr/share/metainfo/com.marcos0ft.conman.metainfo.xml").read_text()
if "<id>com.marcos0ft.conman</id>" not in metainfo or "<binary>conman</binary>" not in metainfo:
    fail("conman-gui AppStream metadata lost its id or conman binary")
if "conmanctl" in metainfo:
    fail("conman-gui AppStream metadata claims conmanctl, which conman-cli ships")
png = (gui / icon).read_bytes()
if png[:8] != b"\x89PNG\r\n\x1a\n" or png[16:24] != (128).to_bytes(4, "big") * 2:
    fail("icon is not a 128x128 PNG")
PY

desktop-file-validate \
    "${INSPECT_DIR}/conman-gui/usr/share/applications/com.marcos0ft.conman.desktop"
if [ "${CONMAN_TARGET_EXEC:-0}" = 1 ] || [ -n "${CONMAN_TARGET_RUNNER:-}" ] || [ "$(normalize_arch "$(uname -m)")" = "$ARCH" ]; then
    run_target "${INSPECT_DIR}/conman-cli/usr/bin/conmanctl" --version | grep -Fq "$VERSION" || \
        die "packaged conmanctl version smoke failed"
    run_target "${INSPECT_DIR}/conman-gui/usr/bin/conman" --version | grep -Fq "$VERSION" || \
        die "packaged conman version smoke failed"
fi

for package in "${PACKAGES[@]}"; do
    write_sha256 "$(artifact_path "$package")"
    printf 'Arch: %s\n' "$(artifact_path "$package")"
done
