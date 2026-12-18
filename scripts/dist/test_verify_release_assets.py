#!/usr/bin/env python3
"""Contract tests for release asset checksum and Arch package verification."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import hashlib


SCRIPT = Path(__file__).resolve().parent / "verify_release_assets.py"


def write_asset(directory: Path, name: str, data: bytes = b"asset") -> Path:
    path = directory / name
    path.write_bytes(data)
    return path


def write_sidecar(
    directory: Path,
    name: str,
    *,
    data: bytes = b"asset",
    digest: str | None = None,
    separator: str = "  ",
    bom: bool = False,
    body: str | None = None,
) -> Path:
    sidecar = directory / f"{name}.sha256"
    if body is None:
        actual = digest or hashlib.sha256(data).hexdigest()
        body = f"{actual}{separator}{name}\n"
    encoding = "utf-8-sig" if bom else "utf-8"
    sidecar.write_text(body, encoding=encoding)
    return sidecar


def run_verifier(directory: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(directory), *extra],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class ReleaseAssetVerificationTests(unittest.TestCase):
    def test_accepts_valid_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "ConMan-1.0.0.dmg", b"dmg")
            write_sidecar(directory, "ConMan-1.0.0.dmg", data=b"dmg")
            write_asset(directory, "conman-portable.tar.gz", b"tar")
            write_sidecar(
                directory,
                "conman-portable.tar.gz",
                data=b"tar",
                separator=" *",
                bom=True,
            )
            write_asset(directory, "windows.zip", b"zip")
            upper = hashlib.sha256(b"zip").hexdigest().upper()
            write_sidecar(directory, "windows.zip", data=b"zip", digest=upper)

            result = run_verifier(directory)

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("verified ConMan-1.0.0.dmg", result.stdout)

    def test_rejects_checksum_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "asset.tar.gz")
            write_sidecar(directory, "asset.tar.gz", digest="0" * 64)

            result = run_verifier(directory)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("checksum mismatch", result.stderr)

    def test_rejects_missing_referenced_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            sidecar = directory / "missing.tar.gz.sha256"
            sidecar.write_text(f"{'a' * 64}  missing.tar.gz\n", encoding="utf-8")

            result = run_verifier(directory)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing asset", result.stderr)

    def test_rejects_wrong_referenced_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "asset.tar.gz")
            write_asset(directory, "other.tar.gz")
            write_sidecar(
                directory,
                "asset.tar.gz",
                body=f"{hashlib.sha256(b'asset').hexdigest()}  other.tar.gz\n",
            )

            result = run_verifier(directory)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("references", result.stderr)

    def test_rejects_multiple_or_malformed_sidecar_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "one.tar.gz")
            write_asset(directory, "two.tar.gz")
            digest = hashlib.sha256(b"asset").hexdigest()
            write_sidecar(
                directory,
                "one.tar.gz",
                body=f"{digest}  one.tar.gz\n{digest}  two.tar.gz\n",
            )
            result = run_verifier(directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exactly one checksum line", result.stderr)

            write_sidecar(directory, "one.tar.gz", body="not a checksum\n")
            result = run_verifier(directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("malformed checksum line", result.stderr)

    def test_requires_matched_arch_packages_when_requested(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in (
                "conman-cli-0.3.0dev.1.gabc-1-x86_64.pkg.tar.zst",
                "conman-gui-0.3.0dev.1.gabc-1-x86_64.pkg.tar.zst",
            ):
                write_asset(directory, name)
                write_sidecar(directory, name)

            result = run_verifier(directory, "--require-arch")

            self.assertEqual(result.returncode, 0, result.stderr)

    def test_require_arch_rejects_missing_gui_or_version_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            cli = "conman-cli-0.3.0-1-x86_64.pkg.tar.zst"
            write_asset(directory, cli)
            write_sidecar(directory, cli)

            result = run_verifier(directory, "--require-arch")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("conman-gui", result.stderr)

            gui = "conman-gui-0.4.0-1-x86_64.pkg.tar.zst"
            write_asset(directory, gui)
            write_sidecar(directory, gui)
            result = run_verifier(directory, "--require-arch")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("version differ", result.stderr)

    def test_requires_sidecar_for_arch_package_even_without_require_arch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "conman-cli-0.3.0-1-x86_64.pkg.tar.zst")

            result = run_verifier(directory)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing checksum sidecar", result.stderr)

    def test_rejects_unexpected_arch_package_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            name = "conman-0.3.0-1-x86_64.pkg.tar.zst"
            write_asset(directory, name)
            write_sidecar(directory, name)

            result = run_verifier(directory)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unexpected Arch package name", result.stderr)

    def test_require_arch_accepts_matched_packages_for_multiple_architectures(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for arch in ("x86_64", "aarch64"):
                for package in ("cli", "gui"):
                    name = f"conman-{package}-0.3.0-1-{arch}.pkg.tar.zst"
                    write_asset(directory, name)
                    write_sidecar(directory, name)

            result = run_verifier(directory, "--require-arch")

            self.assertEqual(result.returncode, 0, result.stderr)

    def test_require_arch_accepts_absent_arch_when_not_requested(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            write_asset(directory, "ConMan-1.0.0.dmg")
            write_sidecar(directory, "ConMan-1.0.0.dmg")

            result = run_verifier(directory)

            self.assertEqual(result.returncode, 0, result.stderr)

    def test_require_arches_accepts_matching_x86_64_and_aarch64(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for arch in ("x86_64", "aarch64"):
                for package in ("cli", "gui"):
                    name = f"conman-{package}-0.3.0dev.7.gabc-1-{arch}.pkg.tar.zst"
                    write_asset(directory, name)
                    write_sidecar(directory, name)

            result = run_verifier(directory, "--require-arches", "x86_64,aarch64")

            self.assertEqual(result.returncode, 0, result.stderr)

    def test_require_arches_rejects_missing_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for package in ("cli", "gui"):
                name = f"conman-{package}-0.3.0-1-x86_64.pkg.tar.zst"
                write_asset(directory, name)
                write_sidecar(directory, name)

            result = run_verifier(directory, "--require-arches", "x86_64,aarch64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing required Arch package architecture", result.stderr)
            self.assertIn("aarch64", result.stderr)

    def test_require_arches_rejects_pkgver_and_release_mismatch_across_arches(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for package in ("cli", "gui"):
                x86_name = f"conman-{package}-0.3.0-1-x86_64.pkg.tar.zst"
                arm_name = f"conman-{package}-0.3.1-1-aarch64.pkg.tar.zst"
                write_asset(directory, x86_name)
                write_sidecar(directory, x86_name)
                write_asset(directory, arm_name)
                write_sidecar(directory, arm_name)

            result = run_verifier(directory, "--require-arches", "x86_64,aarch64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pkgver differs across architectures", result.stderr)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for package in ("cli", "gui"):
                x86_name = f"conman-{package}-0.3.0-1-x86_64.pkg.tar.zst"
                arm_name = f"conman-{package}-0.3.0-2-aarch64.pkg.tar.zst"
                write_asset(directory, x86_name)
                write_sidecar(directory, x86_name)
                write_asset(directory, arm_name)
                write_sidecar(directory, arm_name)

            result = run_verifier(directory, "--require-arches", "x86_64,aarch64")

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("release differs across architectures", result.stderr)

    def test_require_arches_rejects_unknown_or_empty_architecture_specs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for bad in ("", "x86_64,", "riscv64"):
                with self.subTest(bad=bad):
                    result = run_verifier(directory, "--require-arches", bad)
                    self.assertNotEqual(result.returncode, 0)

    def test_release_and_ci_workflows_wire_hardening_contracts(self) -> None:
        workflows = SCRIPT.parents[2] / ".github" / "workflows"
        for name in ("dev-release.yml", "release.yml"):
            text = (workflows / name).read_text(encoding="utf-8")
            self.assertIn(
                "verify_release_assets.py dist --require-arches x86_64,aarch64",
                text,
            )
        ci_text = (workflows / "ci.yml").read_text(encoding="utf-8")
        gate_section = ci_text.split("aarch64-gate:", 1)[1]
        self.assertIn("if: runner.os == 'Windows'\n        run: rustup toolchain install 1.96.0", gate_section)
        self.assertIn("Ensure Linux container engine", gate_section)
        self.assertIn("podman", gate_section)


if __name__ == "__main__":
    unittest.main()
