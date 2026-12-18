#!/usr/bin/env python3
"""Focused contract tests for the release staging/finalization scripts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile


SCRIPT_DIR = Path(__file__).resolve().parent
PREPARE = SCRIPT_DIR / "prepare_release.py"
PACKAGE = SCRIPT_DIR / "package_release.py"
TEST_VERSION = "0.1.0-dev.42+g0123456789"

PREPARE_SPEC = importlib.util.spec_from_file_location("conman_prepare_release", PREPARE)
if PREPARE_SPEC is None or PREPARE_SPEC.loader is None:
    raise RuntimeError(f"could not import {PREPARE}")
PREPARE_MODULE = importlib.util.module_from_spec(PREPARE_SPEC)
PREPARE_SPEC.loader.exec_module(PREPARE_MODULE)


def executable(path: Path, version: str = TEST_VERSION) -> None:
    path.write_text(f'#!/bin/sh\necho "ConMan {version}"\n', encoding="utf-8")
    path.chmod(0o755)


class DistributionContractTests(unittest.TestCase):
    def run_prepare(
        self, root: Path, platform: str, *extra: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(PREPARE),
                "--target-dir",
                str(root / "target"),
                "--stage-dir",
                str(root / "stage"),
                "--platform",
                platform,
                *extra,
            ],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_missing_conmanctl_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            executable(root / "target/conman")

            result = self.run_prepare(root, "macos-arm64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("required release executable(s) missing", result.stderr)
            self.assertIn("conmanctl", result.stderr)

    def test_builder_home_path_is_rejected_before_staging(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            executable(target / "conman")
            executable(target / "conmanctl")
            with (target / "conman").open("ab") as binary:
                binary.write(b"/Users/private-builder/.cargo/registry")

            with mock.patch.dict(
                "os.environ", {"HOME": "/Users/private-builder"}, clear=False
            ):
                result = self.run_prepare(root, "macos-arm64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("machine-specific build path", result.stderr)
            self.assertFalse((root / "stage").exists())

    def test_stage_equal_to_target_fails_without_deleting_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            executable(root / "target/conman")
            executable(root / "target/conmanctl")

            result = subprocess.run(
                [
                    sys.executable,
                    str(PREPARE),
                    "--target-dir",
                    str(root / "target"),
                    "--stage-dir",
                    str(root / "target"),
                    "--platform",
                    "macos-arm64",
                ],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe stage directory", result.stderr)
            self.assertTrue((root / "target/conman").is_file())
            self.assertTrue((root / "target/conmanctl").is_file())

    def test_stage_ancestor_of_target_fails_without_deleting_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "broad/target/release"
            target.mkdir(parents=True)
            executable(target / "conman")
            executable(target / "conmanctl")

            result = self.run_prepare_from_paths(
                target, root / "broad", "macos-arm64"
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("contains the Cargo target directory", result.stderr)
            self.assertTrue((target / "conman").is_file())

    def test_filesystem_and_repository_roots_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            executable(target / "conman")
            executable(target / "conmanctl")

            for unsafe in (Path(unsafe_anchor(target)), SCRIPT_DIR.parents[1]):
                with self.subTest(stage=unsafe):
                    result = self.run_prepare_from_paths(
                        target, unsafe, "macos-arm64"
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("unsafe stage directory", result.stderr)
                    self.assertTrue((target / "conman").is_file())

    def test_sensitive_repository_children_are_rejected_with_sentinels_intact(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "repository"
            target = root / "target/release"
            target.mkdir(parents=True)
            executable(target / "conman")
            executable(target / "conmanctl")

            for child in (".git", "crates", "resources"):
                with self.subTest(child=child):
                    stage = repository / child
                    stage.mkdir(parents=True)
                    sentinel = stage / "must-survive.txt"
                    sentinel.write_text(f"sentinel:{child}", encoding="utf-8")

                    argv = [
                        str(PREPARE),
                        "--target-dir",
                        str(target),
                        "--stage-dir",
                        str(stage),
                        "--platform",
                        "macos-arm64",
                    ]
                    with mock.patch.object(
                        PREPARE_MODULE, "REPOSITORY_ROOT", repository
                    ), mock.patch.object(sys, "argv", argv):
                        with self.assertRaisesRegex(
                            RuntimeError, "repository child is outside"
                        ):
                            PREPARE_MODULE.main()

                    self.assertEqual(
                        sentinel.read_text(encoding="utf-8"), f"sentinel:{child}"
                    )

    def test_repository_dist_descendant_is_an_allowed_staging_location(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository = root / "repository"
            repository.mkdir()
            target = root / "target/release"
            target.mkdir(parents=True)
            stage = repository / "dist/stage"

            with mock.patch.object(PREPARE_MODULE, "REPOSITORY_ROOT", repository):
                validated = PREPARE_MODULE.validated_stage_dir(stage, target)

            self.assertEqual(validated, stage.resolve())

    def test_symlinked_stage_into_target_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            executable(target / "conman")
            executable(target / "conmanctl")
            alias = root / "target-alias"
            try:
                alias.symlink_to(target, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlinks unavailable: {error}")

            result = self.run_prepare_from_paths(
                target, alias / "stage", "macos-arm64"
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe stage directory", result.stderr)
            self.assertTrue((target / "conman").is_file())

    def test_symlinked_stage_to_filesystem_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            executable(target / "conman")
            executable(target / "conmanctl")
            alias = root / "root-alias"
            try:
                alias.symlink_to(Path(unsafe_anchor(target)), target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlinks unavailable: {error}")

            result = self.run_prepare_from_paths(target, alias, "macos-arm64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe stage directory", result.stderr)
            self.assertTrue((target / "conman").is_file())

    def test_windows_runtime_dll_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            executable(root / "target/conman.exe")
            executable(root / "target/conmanctl.exe")

            result = self.run_prepare(root, "windows-x86_64", "--skip-upx")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ghostty-vt.dll", result.stderr)

    def test_macos_stages_both_executables_without_upx(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            executable(root / "target/conman")
            executable(root / "target/conmanctl")

            result = self.run_prepare(root, "macos-arm64")

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "stage/conman").is_file())
            self.assertTrue((root / "stage/conmanctl").is_file())
            metadata = json.loads((root / "stage/release-metadata.json").read_text())
            self.assertEqual(metadata["executables"], ["conman", "conmanctl"])
            self.assertFalse(metadata["packed_with_upx"])

    def test_expected_version_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            executable(root / "target/conman")
            executable(root / "target/conmanctl")

            result = self.run_prepare(
                root, "macos-arm64", "--expected-version", "9.9.9"
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("release expects 9.9.9", result.stderr)

    def test_windows_arm64_cross_stage_skips_upx_and_uses_reported_version(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            version = "0.2.0-dev.12+g0123456789"
            for name in ("conman.exe", "conmanctl.exe"):
                binary = root / "target" / name
                binary.write_bytes(f"stub {version}\x00".encode("utf-8"))
                binary.chmod(0o755)
            (root / "target/ghostty-vt.dll").write_bytes(b"dll")

            result = self.run_prepare(
                root,
                "windows-arm64",
                "--reported-version",
                version,
                "--expected-version",
                version,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            metadata = json.loads((root / "stage/release-metadata.json").read_text())
            self.assertEqual(metadata["platform"], "windows-arm64")
            self.assertEqual(metadata["version"], version)
            self.assertFalse(metadata["packed_with_upx"])
            self.assertTrue((root / "stage/ghostty-vt.dll").is_file())

    def test_cross_stage_requires_reported_version_to_match_staged_binary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            for name in ("conman.exe", "conmanctl.exe"):
                binary = root / "target" / name
                binary.write_bytes(b"stub 0.2.0-dev.12+g0123456789\x00")
                binary.chmod(0o755)
            (root / "target/ghostty-vt.dll").write_bytes(b"dll")

            result = self.run_prepare(
                root,
                "windows-arm64",
                "--reported-version",
                "0.2.0-dev.13+g0123456789",
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does not contain reported version", result.stderr)

    def test_linux_aarch64_cross_stage_supports_upx_gating(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target").mkdir()
            version = "0.2.0-dev.12+g0123456789"
            for name in ("conman", "conmanctl"):
                binary = root / "target" / name
                binary.write_bytes(f"stub {version}\x00".encode("utf-8"))
                binary.chmod(0o755)

            result = self.run_prepare(
                root,
                "linux-aarch64",
                "--reported-version",
                version,
                "--skip-upx",
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            metadata = json.loads((root / "stage/release-metadata.json").read_text())
            self.assertEqual(metadata["platform"], "linux-aarch64")
            self.assertEqual(metadata["version"], version)
            self.assertFalse(metadata["packed_with_upx"])

    def test_target_runner_flag_and_env_probe_cross_compiled_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            version = "0.2.0-dev.42+gdeadbeef"
            # Non-runnable binary payloads that fail direct execution without the runner.
            for name in ("conman", "conmanctl"):
                binary = target / name
                binary.write_bytes(b"\x7fELF\x02\x01\x01\x00foreign-aarch64-stub")
                binary.chmod(0o755)
            log_file = root / "runner.log"
            runner = root / "fake-qemu.sh"
            runner.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{log_file}"\n'
                f'echo "ConMan {version}"\n',
                encoding="utf-8",
            )
            runner.chmod(0o755)

            result = self.run_prepare(
                root,
                "linux-aarch64",
                "--skip-upx",
                "--target-runner",
                str(runner),
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            metadata = json.loads((root / "stage/release-metadata.json").read_text())
            self.assertEqual(metadata["version"], version)
            invocations = log_file.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(invocations), 2)
            self.assertTrue(any("conman --version" in line for line in invocations))
            self.assertTrue(any("conmanctl --version" in line for line in invocations))

            # Also honor CONMAN_TARGET_RUNNER from the environment when flag is omitted.
            log_file.unlink()
            env = {**os.environ, "CONMAN_TARGET_RUNNER": str(runner)}
            env_result = subprocess.run(
                [
                    sys.executable,
                    str(PREPARE),
                    "--target-dir",
                    str(target),
                    "--stage-dir",
                    str(root / "stage-env"),
                    "--platform",
                    "linux-aarch64",
                    "--skip-upx",
                ],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            self.assertEqual(env_result.returncode, 0, env_result.stderr)
            self.assertTrue(log_file.is_file())

    def test_provision_upx_downloads_atomically_and_cleans_temp_on_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache_dir = root / "upx-cache"
            payload_tar = root / "fake-upx.tar.xz"
            fake_bin = root / "upx"
            fake_bin.write_text("#!/bin/sh\necho upx\n", encoding="utf-8")
            with tarfile.open(payload_tar, "w:xz") as bundle:
                bundle.add(fake_bin, arcname="upx-5.2.0-amd64_linux/upx")
            archive_bytes = payload_tar.read_bytes()
            good_sha = hashlib.sha256(archive_bytes).hexdigest()
            asset_name = "upx-test-amd64_linux.tar.xz"
            downloaded_targets: list[Path] = []

            def fake_download(_url: str, destination: Path) -> None:
                downloaded_targets.append(destination)
                destination.write_bytes(archive_bytes)

            with mock.patch.dict(
                PREPARE_MODULE.UPX_ASSETS,
                {"linux-x86_64": (asset_name, good_sha, "upx")},
                clear=False,
            ), mock.patch.object(PREPARE_MODULE, "download", side_effect=fake_download):
                upx_path = PREPARE_MODULE.provision_upx("linux-x86_64", cache_dir)

            self.assertTrue(upx_path.is_file())
            self.assertEqual(len(downloaded_targets), 1)
            self.assertNotEqual(downloaded_targets[0], cache_dir / asset_name)
            self.assertEqual(downloaded_targets[0].parent, cache_dir)
            self.assertTrue((cache_dir / asset_name).is_file())
            self.assertEqual(list(cache_dir.glob("*.tmp")), [])

            # Hash mismatch must raise, clean up temp file, and leave no corrupt archive.
            bad_cache = root / "bad-upx-cache"

            def corrupt_download(_url: str, destination: Path) -> None:
                destination.write_bytes(b"corrupted-upx-archive")

            with mock.patch.dict(
                PREPARE_MODULE.UPX_ASSETS,
                {"linux-x86_64": (asset_name, "0" * 64, "upx")},
                clear=False,
            ), mock.patch.object(PREPARE_MODULE, "download", side_effect=corrupt_download):
                with self.assertRaisesRegex(RuntimeError, "UPX checksum mismatch"):
                    PREPARE_MODULE.provision_upx("linux-x86_64", bad_cache)

            self.assertFalse((bad_cache / asset_name).exists())
            self.assertEqual(list(bad_cache.glob("*.tmp")), [])

    def test_package_contains_both_windows_executables_and_dll(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stage = root / "stage"
            stage.mkdir()
            for name in ("conman.exe", "conmanctl.exe", "ghostty-vt.dll"):
                (stage / name).write_bytes(name.encode())
            (stage / "release-metadata.json").write_text(
                json.dumps(
                    {
                        "version": "0.1.0",
                        "sanitized_version": "0.1.0",
                        "platform": "windows-x86_64",
                        "packed_with_upx": True,
                        "upx_version": "5.2.0",
                        "executables": ["conman.exe", "conmanctl.exe"],
                    }
                ),
                encoding="utf-8",
            )

            result = subprocess.run(
                [
                    sys.executable,
                    str(PACKAGE),
                    "--stage-dir",
                    str(stage),
                    "--output-dir",
                    str(root / "packages"),
                ],
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            archive = next((root / "packages").glob("*.zip"))
            with zipfile.ZipFile(archive) as bundle:
                members = {Path(name).name for name in bundle.namelist()}
            self.assertEqual(
                members, {"conman.exe", "conmanctl.exe", "ghostty-vt.dll"}
            )

    def run_prepare_from_paths(
        self, target: Path, stage: Path, platform: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(PREPARE),
                "--target-dir",
                str(target),
                "--stage-dir",
                str(stage),
                "--platform",
                platform,
            ],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )


def unsafe_anchor(path: Path) -> str:
    return path.resolve().anchor


if __name__ == "__main__":
    unittest.main()
