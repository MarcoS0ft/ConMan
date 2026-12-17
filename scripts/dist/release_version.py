#!/usr/bin/env python3
"""Report the canonical ConMan version embedded by ``cm-build-info``.

Cross-compiled release executables cannot run on the build host, so release
workflows derive the expected embedded version from the same Git and Cargo
inputs used by ``crates/cm-build-info`` and pass it to ``prepare_release.py``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
VERSION_OVERRIDE_ENV = "CONMAN_BUILD_VERSION"


@dataclass(frozen=True)
class VersionInputs:
    base_version: str
    override_version: str | None
    full_sha: str | None
    revision_count: int | None
    dirty: bool
    tags_at_head: tuple[str, ...]
    release_profile: bool


def semantic_tag_version(tag: str) -> str | None:
    version = tag[1:] if tag.startswith("v") else None
    if version is None:
        return None
    parts = version.split(".")
    if len(parts) != 3 or any(not part.isdigit() or (part != "0" and part.startswith("0")) for part in parts):
        return None
    return version


def resolve_version(inputs: VersionInputs) -> str:
    if inputs.override_version is not None:
        if "\n" in inputs.override_version or "\r" in inputs.override_version or not SEMVER_RE.fullmatch(inputs.override_version):
            raise ValueError(
                "CONMAN_BUILD_VERSION must be one exact, single-line SemVer value "
                "(for example, 0.1.0 or 0.1.0-dev.312+gabc123)"
            )

    semantic_tags = [
        version
        for tag in inputs.tags_at_head
        if (version := semantic_tag_version(tag)) is not None
    ]
    if inputs.release_profile and any(version != inputs.base_version for version in semantic_tags):
        raise ValueError(
            f"release tag does not match Cargo package version {inputs.base_version} "
            f"(tags at HEAD: {', '.join(semantic_tags)})"
        )

    if inputs.override_version is not None:
        return inputs.override_version

    if not inputs.dirty and inputs.base_version in semantic_tags:
        return inputs.base_version
    if inputs.full_sha is not None and inputs.revision_count is not None:
        short_sha = inputs.full_sha[:10]
        dirty_suffix = ".dirty" if inputs.dirty else ""
        return f"{inputs.base_version}-dev.{inputs.revision_count}+g{short_sha}{dirty_suffix}"
    return f"{inputs.base_version}-dev.unknown"


def workspace_version(root: Path) -> str:
    data = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = data["workspace"]["package"]["version"]
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        raise ValueError("workspace package version is not a supported release version")
    return version


def git_text(root: Path, arguments: list[str]) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def read_snapshot(root: Path) -> dict[str, object]:
    full_sha = git_text(root, ["rev-parse", "HEAD"])
    revision_text = git_text(root, ["rev-list", "--count", "HEAD"])
    revision_count = int(revision_text) if revision_text and revision_text.isdigit() else None
    status = git_text(root, ["status", "--porcelain=v1", "--untracked-files=normal"])
    tags_text = git_text(root, ["tag", "--points-at", "HEAD"]) or ""
    return {
        "full_sha": full_sha,
        "revision_count": revision_count,
        "dirty": bool(status),
        "tags_at_head": tuple(tags_text.splitlines()),
    }


def derive_version(root: Path, *, release_profile: bool = True) -> str:
    snapshot = read_snapshot(root)
    return resolve_version(
        VersionInputs(
            base_version=workspace_version(root),
            override_version=os.environ.get(VERSION_OVERRIDE_ENV),
            full_sha=snapshot["full_sha"],  # type: ignore[arg-type]
            revision_count=snapshot["revision_count"],  # type: ignore[arg-type]
            dirty=snapshot["dirty"],  # type: ignore[arg-type]
            tags_at_head=snapshot["tags_at_head"],  # type: ignore[arg-type]
            release_profile=release_profile,
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPOSITORY_ROOT, help="workspace Git checkout")
    args = parser.parse_args(argv)
    try:
        print(derive_version(args.root.resolve()))
    except (OSError, KeyError, ValueError, tomllib.TOMLDecodeError, subprocess.SubprocessError) as error:
        print(f"release version: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
