#!/usr/bin/env python3
"""Verify release checksum sidecars and the split Arch packages before publishing.

Every ``*.sha256`` sidecar in the asset directory must contain one checksum line
for the file it accompanies and must match the file's bytes.  Arch ``.pkg.tar.zst``
artifacts must have a sidecar, and with ``--require-arch`` exactly one
``conman-cli`` and one ``conman-gui`` package must be present for the same
version, release, and architecture.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import hashlib
import re
import sys
from pathlib import Path

SUPPORTED_ARCHES = ("x86_64", "aarch64")
ARCH_PACKAGE_RE = re.compile(
    r"^conman-(?P<package>cli|gui)-"
    r"(?P<version>[A-Za-z0-9._+]+)-(?P<release>[1-9][0-9]*)-"
    r"(?P<arch>x86_64|aarch64)\.pkg\.tar\.zst$"
)
SIDECAR_LINE_RE = re.compile(r"^([0-9A-Fa-f]{64}) [ *](.+)$")


class ReleaseAssetError(Exception):
    """An asset or checksum sidecar violates the release contract."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_sidecar(sidecar: Path, directory: Path) -> str:
    try:
        text = sidecar.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise ReleaseAssetError(f"cannot read checksum sidecar {sidecar.name}: {error}") from error
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ReleaseAssetError(
            f"{sidecar.name} must contain exactly one checksum line, found {len(lines)}"
        )
    match = SIDECAR_LINE_RE.fullmatch(lines[0])
    if match is None:
        raise ReleaseAssetError(f"malformed checksum line in {sidecar.name}: {lines[0]!r}")
    expected_digest, referenced_name = match.groups()
    expected_name = sidecar.name[: -len(".sha256")]
    if referenced_name != expected_name:
        raise ReleaseAssetError(
            f"{sidecar.name} references {referenced_name!r}, expected {expected_name!r}"
        )
    target = directory / expected_name
    if not target.is_file():
        raise ReleaseAssetError(f"{sidecar.name} references missing asset {expected_name}")
    actual_digest = sha256_file(target)
    if actual_digest != expected_digest.lower():
        raise ReleaseAssetError(
            f"checksum mismatch for {expected_name}: "
            f"expected {expected_digest.lower()}, got {actual_digest}"
        )
    return expected_name


def parse_required_arches(raw: str | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    parts = [part.strip() for part in raw.split(",")]
    if not parts or any(not part for part in parts):
        raise ReleaseAssetError(
            f"--require-arches must be a comma-separated list of architectures, got {raw!r}"
        )
    arches = tuple(dict.fromkeys(parts))
    unknown = [arch for arch in arches if arch not in SUPPORTED_ARCHES]
    if unknown:
        raise ReleaseAssetError(
            f"unsupported architecture(s) in --require-arches: {', '.join(unknown)} "
            f"(supported: {', '.join(SUPPORTED_ARCHES)})"
        )
    return arches


def verify_arch_packages(
    directory: Path,
    require_arch: bool,
    required_arches: Sequence[str] = (),
) -> None:
    arch_packages: dict[str, dict[str, list[re.Match[str]]]] = {}
    for artifact in sorted(directory.glob("*.pkg.tar.zst")):
        match = ARCH_PACKAGE_RE.fullmatch(artifact.name)
        if match is None:
            raise ReleaseAssetError(f"unexpected Arch package name: {artifact.name}")
        sidecar = artifact.with_name(artifact.name + ".sha256")
        if not sidecar.is_file():
            raise ReleaseAssetError(f"Arch package is missing checksum sidecar: {artifact.name}")
        packages = arch_packages.setdefault(match.group("arch"), {"cli": [], "gui": []})
        packages[match.group("package")].append(match)

    if not require_arch and not required_arches:
        return
    if required_arches:
        unknown = [arch for arch in required_arches if arch not in SUPPORTED_ARCHES]
        if unknown:
            raise ReleaseAssetError(
                f"unsupported required Arch architecture(s): {', '.join(unknown)}"
            )
        missing = [arch for arch in required_arches if arch not in arch_packages]
        if missing:
            raise ReleaseAssetError(
                f"missing required Arch package architecture(s): {', '.join(missing)}"
            )
    if not arch_packages:
        raise ReleaseAssetError("expected matched conman-cli and conman-gui Arch packages, found none")
    expected_identity: tuple[str, str, str] | None = None
    for arch, packages in sorted(arch_packages.items()):
        for package in ("cli", "gui"):
            matches = packages[package]
            if len(matches) != 1:
                names = [match.group(0) for match in matches]
                raise ReleaseAssetError(
                    f"expected exactly one conman-{package} Arch package for {arch}, "
                    f"found {len(matches)}: {names}"
                )
        cli, gui = packages["cli"][0], packages["gui"][0]
        for field in ("version", "release"):
            if cli.group(field) != gui.group(field):
                raise ReleaseAssetError(
                    f"conman-cli and conman-gui {field} differ for {arch}: "
                    f"{cli.group(field)!r} vs {gui.group(field)!r}"
                )
        if expected_identity is None:
            expected_identity = (arch, cli.group("version"), cli.group("release"))
        else:
            first_arch, first_version, first_release = expected_identity
            if cli.group("version") != first_version:
                raise ReleaseAssetError(
                    f"Arch package pkgver differs across architectures: "
                    f"{first_arch}={first_version!r} vs {arch}={cli.group('version')!r}"
                )
            if cli.group("release") != first_release:
                raise ReleaseAssetError(
                    f"Arch package release differs across architectures: "
                    f"{first_arch}={first_release!r} vs {arch}={cli.group('release')!r}"
                )


def verify_directory(
    directory: Path,
    require_arch: bool,
    required_arches: Sequence[str] = (),
) -> list[str]:
    if not directory.is_dir():
        raise ReleaseAssetError(f"asset directory does not exist: {directory}")
    verified: list[str] = []
    for sidecar in sorted(directory.glob("*.sha256")):
        verified.append(verify_sidecar(sidecar, directory))
    verify_arch_packages(directory, require_arch, required_arches)
    return verified


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing release assets")
    parser.add_argument(
        "--require-arch",
        action="store_true",
        help="require matched conman-cli and conman-gui .pkg.tar.zst packages",
    )
    parser.add_argument(
        "--require-arches",
        help=(
            "comma-separated list of required Arch package architectures "
            "(for example x86_64,aarch64); implies Arch package and cross-arch "
            "pkgver/release parity checks"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        required_arches = parse_required_arches(args.require_arches)
        verified = verify_directory(args.directory, args.require_arch, required_arches)
    except ReleaseAssetError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for name in verified:
        print(f"verified {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
