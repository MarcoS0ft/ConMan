#!/usr/bin/env python3
"""Contract tests for the Git/Cargo version derivation used by cross builds."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "release_version.py"
SPEC = importlib.util.spec_from_file_location("conman_release_version", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"could not import {SCRIPT}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def inputs(**overrides: object) -> object:
    values = {
        "base_version": "0.1.0",
        "override_version": None,
        "full_sha": "0123456789abcdef0123456789abcdef01234567",
        "revision_count": 311,
        "dirty": False,
        "tags_at_head": (),
        "release_profile": False,
    }
    values.update(overrides)
    return MODULE.VersionInputs(**values)


class ReleaseVersionTests(unittest.TestCase):
    def test_clean_matching_semver_tag_is_the_release_version(self) -> None:
        self.assertEqual(
            MODULE.resolve_version(inputs(tags_at_head=("dev", "v0.1.0"))),
            "0.1.0",
        )

    def test_rolling_dev_and_non_semver_tags_are_ignored(self) -> None:
        self.assertEqual(
            MODULE.resolve_version(inputs(tags_at_head=("dev", "nightly"))),
            "0.1.0-dev.311+g0123456789",
        )

    def test_dirty_exact_tag_is_a_development_version(self) -> None:
        self.assertEqual(
            MODULE.resolve_version(inputs(tags_at_head=("v0.1.0",), dirty=True)),
            "0.1.0-dev.311+g0123456789.dirty",
        )

    def test_source_archive_without_git_has_unknown_revision(self) -> None:
        self.assertEqual(
            MODULE.resolve_version(inputs(full_sha=None, revision_count=None)),
            "0.1.0-dev.unknown",
        )

    def test_explicit_override_wins_and_invalid_override_fails(self) -> None:
        self.assertEqual(
            MODULE.resolve_version(inputs(override_version="1.2.3-rc.1+packager.004")),
            "1.2.3-rc.1+packager.004",
        )
        for invalid in ("", " 1.2.3", "1.2.3\ncargo:warning=injected", "v1.2.3"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    MODULE.resolve_version(inputs(override_version=invalid))

    def test_release_profile_rejects_mismatched_semver_tag(self) -> None:
        with self.assertRaisesRegex(ValueError, "release tag does not match"):
            MODULE.resolve_version(
                inputs(release_profile=True, tags_at_head=("v0.2.0",))
            )

    def test_cli_reads_git_checkout_and_workspace_version(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Cargo.toml").write_text(
                '[workspace]\n[workspace.package]\nversion = "0.2.0"\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
            subprocess.run(["git", "add", "Cargo.toml"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
            subprocess.run(["git", "tag", "v0.2.0"], cwd=root, check=True)
            result = subprocess.run(
                ["python3", str(SCRIPT), "--root", str(root)],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "0.2.0")


if __name__ == "__main__":
    unittest.main()
