"""Unit tests for ConMan gateway packaging and first-run setup scripts."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import threading
import tomllib
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

GATEWAY_DIR = Path(__file__).resolve().parents[1]


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load module spec from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


setup = _load_module("conman_gateway_setup", GATEWAY_DIR / "setup.py")
build_release = _load_module("conman_gateway_build_release", GATEWAY_DIR / "build-release.py")


class SetupValidationTests(unittest.TestCase):
    def test_parse_networks_accepts_valid_canonical_cidrs(self) -> None:
        with mock.patch(
            "builtins.input",
            return_value="10.0.0.0/24, 192.0.2.8/32, 2001:0db8::/32, ::/0, 0.0.0.0/0",
        ):
            self.assertEqual(
                setup.parse_networks("ssh"),
                ["10.0.0.0/24", "192.0.2.8/32", "2001:db8::/32", "::/0", "0.0.0.0/0"],
            )

    def test_parse_networks_blank_returns_empty(self) -> None:
        with mock.patch("builtins.input", return_value="   "):
            self.assertEqual(setup.parse_networks("ssh"), [])

    def test_parse_networks_rejects_bare_ip(self) -> None:
        for raw, expected_hint in (("10.0.0.5", "10.0.0.5/32"), ("2001:db8::1", "2001:db8::1/128")):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaisesRegex(ValueError, expected_hint):
                        setup.parse_networks("ssh")

    def test_parse_networks_rejects_host_bits_with_canonical_suggestion(self) -> None:
        for raw, suggested in (("10.0.0.1/24", "10.0.0.0/24"), ("2001:db8::1/32", "2001:db8::/32")):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaisesRegex(ValueError, suggested):
                        setup.parse_networks("ssh")

    def test_parse_networks_rejects_malformed_cidrs(self) -> None:
        for raw in (
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/255.255.255.0",
            "10.0.0.0/",
            "10.0.0.0/abc",
            "10.0.0.0/08",
            "010.0.0.0/8",
            "not-a-cidr/24",
            "10.0.0.0/24/1",
        ):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaises(ValueError):
                        setup.parse_networks("ssh")

    def test_parse_networks_rejects_duplicates_including_canonical_equivalents(self) -> None:
        for raw in ("10.0.0.0/24, 10.0.0.0/24", "2001:0db8::/32, 2001:db8::/32"):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaisesRegex(ValueError, "duplicate CIDR"):
                        setup.parse_networks("ssh")

    def test_parse_networks_enforces_limit(self) -> None:
        many = ", ".join(f"10.0.{i}.0/24" for i in range(129))
        with mock.patch("builtins.input", return_value=many):
            with self.assertRaisesRegex(ValueError, "at most 128"):
                setup.parse_networks("ssh")

    def test_parse_names_accepts_and_lowercases_valid_domains(self) -> None:
        with mock.patch(
            "builtins.input",
            return_value="Host.Example.COM, xn--bcher-kva.example, bastion",
        ):
            self.assertEqual(
                setup.parse_names("ssh"),
                ["host.example.com", "xn--bcher-kva.example", "bastion"],
            )

    def test_parse_names_blank_returns_empty(self) -> None:
        with mock.patch("builtins.input", return_value=""):
            self.assertEqual(setup.parse_names("ssh"), [])

    def test_parse_names_rejects_ip_literals_numeric_tlds_and_invalid_labels(self) -> None:
        for raw in (
            "192.0.2.1",
            "2001:db8::1",
            "[2001:db8::1]",
            "host.123",
            "123",
            "10.1",
            "0x7f000001",
            "host.0x10",
            "example.com.",
            "*.example.com",
            "a..example",
            "-leading.example",
            "trailing-.example",
            "bad_label.example",
            "bücher.example",
            f"{'a' * 64}.example",
            ".".join(["a" * 50] * 6),
        ):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaises(ValueError):
                        setup.parse_names("ssh")

    def test_parse_names_rejects_case_insensitive_duplicates(self) -> None:
        with mock.patch("builtins.input", return_value="host.example, HOST.EXAMPLE"):
            with self.assertRaisesRegex(ValueError, "duplicate DNS name"):
                setup.parse_names("ssh")

    def test_ask_origin_validates_and_canonicalizes(self) -> None:
        cases = (
            ("https://connections.example.com", "https://connections.example.com"),
            ("https://Connections.Example.COM", "https://connections.example.com"),
            ("HTTPS://Connections.Example.COM:8443", "https://connections.example.com:8443"),
            ("https://192.0.2.10:8443", "https://192.0.2.10:8443"),
            ("https://[2001:0db8::1]:8443", "https://[2001:db8::1]:8443"),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    self.assertEqual(setup.ask_origin(), expected)

    def test_ask_origin_rejects_invalid_origins(self) -> None:
        for raw in (
            "",
            "http://connections.example.com",
            "https://connections.example.com:443",
            "https://connections.example.com/",
            "https://connections.example.com/path",
            "https://connections.example.com?x=1",
            "https://connections.example.com?",
            "https://connections.example.com#frag",
            "https://connections.example.com#",
            "https://user@connections.example.com",
            "https://user:pass@connections.example.com",
            "https://@connections.example.com",
            "https://connections.example.com:0",
            "https://connections.example.com:65536",
            "https://connections.example.com:abc",
            "https://connections.example.com:",
            "https://connections.example.com:08443",
            "https://bad host.example",
            "https://",
            "https://bad_host.example",
            "https://host.123",
            "https://010.0.0.1",
            "https://[2001:db8::1%eth0]:8443",
        ):
            with self.subTest(raw=raw):
                with mock.patch("builtins.input", return_value=raw):
                    with self.assertRaises(ValueError):
                        setup.ask_origin()


class SetupFilesystemAndRuntimeTests(unittest.TestCase):
    def test_ensure_directories_sets_0755_and_0700_and_tightens_existing_credstore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "conman-gateway"
            credstore_dir = root / "credstore.encrypted"
            credstore_dir.mkdir(mode=0o755)
            os.chmod(credstore_dir, 0o755)
            credential = credstore_dir / "conman-gateway-keyring"

            with (
                mock.patch.object(setup, "CONFIG_DIR", config_dir),
                mock.patch.object(setup, "CREDENTIAL", credential),
                mock.patch("os.chown") as chown_mock,
            ):
                setup.ensure_directories()

            self.assertEqual(stat.S_IMODE(config_dir.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(credstore_dir.stat().st_mode), 0o700)
            self.assertEqual(
                chown_mock.call_args_list,
                [mock.call(config_dir, 0, 0), mock.call(credstore_dir, 0, 0)],
            )

    def test_ensure_directories_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir(mode=0o755)
            symlink_credstore = root / "credstore.encrypted"
            symlink_credstore.symlink_to(target)
            config_dir = root / "conman-gateway"

            with (
                mock.patch.object(setup, "CONFIG_DIR", config_dir),
                mock.patch.object(setup, "CREDENTIAL", symlink_credstore / "conman-gateway-keyring"),
                mock.patch("os.chown") as chown_mock,
            ):
                with self.assertRaises(setup.SetupError):
                    setup.ensure_directories()
                # CONFIG_DIR may have been ensured before CREDENTIAL.parent failed,
                # but the symlinked credstore target must never be chowned or chmodded.
                self.assertNotIn(mock.call(symlink_credstore, 0, 0), chown_mock.call_args_list)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)

            symlink_config = root / "symlink-config"
            symlink_config.symlink_to(target)
            real_credstore = root / "real-credstore"
            with (
                mock.patch.object(setup, "CONFIG_DIR", symlink_config),
                mock.patch.object(setup, "CREDENTIAL", real_credstore / "conman-gateway-keyring"),
                mock.patch("os.chown") as chown_mock,
            ):
                with self.assertRaises(setup.SetupError):
                    setup.ensure_directories()
                chown_mock.assert_not_called()

    def test_create_config_validates_staged_file_before_installing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "etc/conman-gateway"
            config_path = config_dir / "gateway.toml"
            account = SimpleNamespace(pw_uid=999, pw_gid=999)
            validated_paths: list[Path] = []

            def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                self.assertEqual(command[:6], ["runuser", "--user", setup.USER, "--", str(setup.GATEWAY), "validate-config"])
                staged = Path(command[6])
                self.assertTrue(staged.is_file())
                self.assertEqual(staged.parent, config_dir)
                self.assertTrue(staged.name.startswith(".gateway.toml."))
                self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o640)
                # Final config path must not exist yet during validation.
                self.assertFalse(config_path.exists())
                parsed = tomllib.loads(staged.read_text(encoding="utf-8"))
                self.assertEqual(parsed["external_origin"], "https://connections.example.com")
                self.assertEqual(parsed["destination_policy"]["ssh"]["cidrs"], ["10.0.0.0/24"])
                self.assertEqual(parsed["destination_policy"]["ssh"]["dns_names"], ["bastion.example.com"])
                self.assertEqual(parsed["destination_policy"]["ssh"]["ports"], [22])
                self.assertFalse(parsed["destination_policy"]["rdp"]["allow_redirects"])
                validated_paths.append(staged)
                return subprocess.CompletedProcess(command, 0, "", "")

            answers = iter([
                "https://Connections.Example.COM",
                "10.0.0.0/24",
                "Bastion.Example.COM",
                "22",
                "",
                "",
                "",
                "",
                "",
                "",
            ])
            with (
                mock.patch.object(setup, "CONFIG_DIR", config_dir),
                mock.patch.object(setup, "CONFIG", config_path),
                mock.patch("builtins.input", side_effect=lambda _prompt="": next(answers)),
                mock.patch("os.chown") as chown_mock,
                mock.patch.object(setup, "run", side_effect=fake_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                setup.create_config(account)

            self.assertEqual(len(validated_paths), 1)
            self.assertFalse(validated_paths[0].exists())
            self.assertTrue(config_path.is_file())
            self.assertEqual(stat.S_IMODE(config_path.stat().st_mode), 0o640)
            chown_mock.assert_called_once_with(str(validated_paths[0]), 0, 999)

    def test_create_config_leaves_config_untouched_when_validation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "etc/conman-gateway"
            config_path = config_dir / "gateway.toml"
            account = SimpleNamespace(pw_uid=999, pw_gid=999)

            def failing_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                raise subprocess.CalledProcessError(2, command)

            answers = iter([
                "https://connections.example.com",
                "", "", "",
                "", "", "",
                "", "", "",
            ])
            with (
                mock.patch.object(setup, "CONFIG_DIR", config_dir),
                mock.patch.object(setup, "CONFIG", config_path),
                mock.patch("builtins.input", side_effect=lambda _prompt="": next(answers)),
                mock.patch("os.chown"),
                mock.patch.object(setup, "run", side_effect=failing_run),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                with self.assertRaises(subprocess.CalledProcessError):
                    setup.create_config(account)

            self.assertFalse(config_path.exists())
            # No staged temporary files should be left behind.
            self.assertEqual(list(config_dir.iterdir()), [])

    def test_readiness_probe_url_variants(self) -> None:
        cases = (
            ({}, "http://127.0.0.1:39080/api/v1/manifest"),
            ({"listen_addresses": ["127.0.0.1:41080"]}, "http://127.0.0.1:41080/api/v1/manifest"),
            ({"listen_addresses": ["[::1]:39080"]}, "http://[::1]:39080/api/v1/manifest"),
            ({"listen_addresses": ["[::1]:42000", "127.0.0.1:42000"]}, "http://[::1]:42000/api/v1/manifest"),
            ({"listen_addresses": ["0.0.0.0:39080"]}, "http://127.0.0.1:39080/api/v1/manifest"),
            ({"listen_addresses": ["[::]:39080"]}, "http://[::1]:39080/api/v1/manifest"),
        )
        for config, expected in cases:
            with self.subTest(config=config):
                self.assertEqual(setup.readiness_probe_url(config), expected)

        for bad_config in (
            {"listen_addresses": []},
            {"listen_addresses": ["127.0.0.1:0"]},
            {"listen_addresses": ["127.0.0.1:70000"]},
            {"listen_addresses": ["not-an-ip:39080"]},
            {"listen_addresses": ["[::1]"]},
            {"listen_addresses": ["[fe80::1%eth0]:39080"]},
        ):
            with self.subTest(bad_config=bad_config):
                with self.assertRaises(ValueError):
                    setup.readiness_probe_url(bad_config)

    def test_main_provisions_owner_before_creating_and_validating_config(self) -> None:
        order: list[str] = []
        account = SimpleNamespace(pw_uid=999, pw_gid=999)
        with (
            mock.patch.object(setup, "require_root", side_effect=lambda: order.append("require_root")),
            mock.patch.object(
                setup,
                "ensure_account",
                side_effect=lambda: (order.append("ensure_account"), account)[1],
            ),
            mock.patch.object(setup, "provision_keyring", side_effect=lambda: order.append("provision_keyring")),
            mock.patch.object(setup, "provision_owner", side_effect=lambda _acc: order.append("provision_owner")),
            mock.patch.object(setup, "create_config", side_effect=lambda _acc: order.append("create_config")),
            mock.patch.object(setup, "finish_setup", side_effect=lambda: order.append("finish_setup")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = setup.main()
        self.assertEqual(rc, 0)
        self.assertEqual(
            order,
            [
                "require_root",
                "ensure_account",
                "provision_keyring",
                "provision_owner",
                "create_config",
                "finish_setup",
            ],
        )

    def test_wait_ready_bypasses_http_proxy(self) -> None:
        received: list[tuple[str, str | None, str | None]] = []

        class ManifestHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                received.append((self.path, self.headers.get("Host"), self.headers.get("Origin")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), ManifestHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config = {
                "listen_addresses": [f"127.0.0.1:{port}"],
                "external_origin": "https://connections.example.com",
            }
            # Point HTTP_PROXY/http_proxy at a blackhole address to prove ProxyHandler({}) bypasses it.
            with mock.patch.dict(
                os.environ,
                {"HTTP_PROXY": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1"},
            ):
                setup.wait_ready(config, timeout_seconds=5.0, poll_interval=0.05)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertEqual(
            received,
            [("/api/v1/manifest", "connections.example.com", "https://connections.example.com")],
        )


class BuildReleaseTests(unittest.TestCase):
    def test_rpm_version_stable_and_prerelease_ordering(self) -> None:
        self.assertEqual(build_release.rpm_version("0.3.0"), ("0.3.0", "1"))
        self.assertEqual(build_release.rpm_version("0.3.0-rc1"), ("0.3.0", "0.1.rc1"))
        self.assertEqual(build_release.rpm_version("0.3.0-alpha.2"), ("0.3.0", "0.1.alpha.2"))
        for bad in (
            "0.3",
            "0.3.0-",
            "0.3.0-.rc1",
            "0.3.0-rc1.",
            "0.3.0-rc..1",
            "0.3.0-rc-1",
            "0.3.0-rc_1",
            "0.3.0-rc+1",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    build_release.rpm_version(bad)

    def test_write_spec_requires_and_post_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "conman-gateway.spec"
            build_release.write_spec(spec_path, "0.3.0", "1")
            text = spec_path.read_text(encoding="utf-8")

        lines = text.splitlines()
        self.assertIn("Requires:       glibc >= 2.36", lines)
        self.assertNotIn("Requires:       glibc >= 2.35", lines)
        self.assertIn("Requires:       libgcc", lines)
        systemd_requires = [line for line in lines if line.startswith("Requires:") and "systemd" in line]
        self.assertEqual(systemd_requires, ["Requires:       systemd >= 250"])
        self.assertIn("install -d -o root -g root -m 0755 /etc/conman-gateway", lines)
        self.assertIn("install -d -o root -g root -m 0700 /etc/credstore.encrypted", lines)

    def test_rpmbuild_command_sets_deterministic_buildhost(self) -> None:
        top = Path("/tmp/example-top")
        spec = top / "SPECS/conman-gateway.spec"
        argv = build_release.rpmbuild_command(top, spec)
        self.assertEqual(
            argv,
            [
                "rpmbuild",
                "--define",
                f"_topdir {top}",
                "--define",
                "_buildhost build.conman.invalid",
                "-bb",
                str(spec),
            ],
        )

    def test_spec_and_rpmbuild_command_support_aarch64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spec = Path(tmp) / "conman-gateway.spec"
            build_release.write_spec(spec, "0.3.0", "1", "aarch64")
            lines = spec.read_text(encoding="utf-8").splitlines()
        self.assertFalse(any(line.startswith("BuildArch:") for line in lines))
        argv = build_release.rpmbuild_command(Path("/tmp/top"), spec, "aarch64")
        self.assertIn("--target", argv)
        self.assertEqual(argv[argv.index("--target") + 1], "aarch64")

    def test_stage_web_client_copies_integration_md_directly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "package"
            (package / "assets").mkdir(parents=True)
            (package / "assets/index.html").write_text("<html></html>", encoding="utf-8")
            (package / "assets/app.wasm").write_bytes(b"\x00asm")
            (package / "private").mkdir(parents=True)
            (package / "private/package-index.json").write_text(
                json.dumps({"build_id": "test-build-123"}),
                encoding="utf-8",
            )
            web_stage = root / "web-stage"
            web_stage.mkdir()

            build_release.stage_web_client(package, web_stage)

            self.assertTrue((web_stage / "INTEGRATION.md").is_file())
            self.assertFalse((web_stage / "README.md").exists())
            self.assertEqual((web_stage / "BUILD-ID").read_text(encoding="utf-8"), "test-build-123\n")
            self.assertEqual(
                (web_stage / "INTEGRATION.md").read_text(encoding="utf-8"),
                (build_release.ROOT / "docs/web-client-integration.md").read_text(encoding="utf-8"),
            )

    def test_release_container_uses_shared_selinux_labels_for_caches_and_checkouts(self) -> None:
        script = (GATEWAY_DIR / "build-release-container.sh").read_text(encoding="utf-8")
        self.assertIn('GHOSTTY_MOUNT="${GHOSTTY_HOST_DIR}:/conman-cache/ghostty:ro,z"', script)
        self.assertNotIn(":/conman-cache/ghostty:ro,Z", script)
        self.assertIn('-v "${REPO_ROOT}:/workspace/conman:ro,z"', script)
        self.assertIn('-v "${CARGO_CACHE_DIR}:/conman-cache/cargo:z"', script)
        self.assertIn('-v "${TARGET_CACHE_DIR}:/conman-cache/target:z"', script)
        self.assertIn('-v "${OUTPUT_DIR}:/conman-output:Z"', script)

    def test_gateway_packaging_forces_static_libz(self) -> None:
        containerfile = (GATEWAY_DIR.parents[2] / "packaging/linux/Containerfile.gateway").read_text(
            encoding="utf-8"
        )
        script = (GATEWAY_DIR / "build-release-container.sh").read_text(encoding="utf-8")
        self.assertIn("ENV LIBZ_SYS_STATIC=1\n", containerfile)
        self.assertIn("-e LIBZ_SYS_STATIC=1", script)


if __name__ == "__main__":
    unittest.main()
