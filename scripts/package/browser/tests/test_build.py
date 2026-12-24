import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import build
import stamp


class BuildPathRemapTests(unittest.TestCase):
    def test_parent_prefixes_precede_nested_children_and_first_priority_wins(self):
        encoded = build.build_cargo_encoded_rustflags(
            root="/home/builder/work/conman/",
            ghostty="/home/builder/work/conman/vendor/ghostty/",
            target="/home/builder/work/conman/target",
            output="/tmp/conman-out",
            home="/home/builder",
            cargo_home="/home/builder/.cargo",
            user_build_dir="/home/builder/.cache/cargo-build",
        )
        flags = encoded.split("\x1f")
        self.assertTrue(all(flag.startswith("--remap-path-prefix=") for flag in flags))
        index_of = {flag.split("=", 2)[1]: idx for idx, flag in enumerate(flags)}

        # Parent prefixes must come before nested child prefixes because rustc is last-wins.
        self.assertLess(index_of["/home/builder"], index_of["/home/builder/.cargo"])
        self.assertLess(index_of["/home/builder"], index_of["/home/builder/.cache/cargo-build"])
        self.assertLess(index_of["/home/builder"], index_of["/home/builder/work/conman"])
        self.assertLess(
            index_of["/home/builder/work/conman"],
            index_of["/home/builder/work/conman/target"],
        )
        self.assertLess(
            index_of["/home/builder/work/conman"],
            index_of["/home/builder/work/conman/vendor/ghostty"],
        )

        # Deduplication keeps first-priority destination when two roots coincide.
        deduped = build.build_cargo_encoded_rustflags(
            root="/workspace/shared",
            ghostty="/workspace/shared",
            target="/workspace/target",
            output="/tmp/out",
            home="/workspace/shared",
            cargo_home="/workspace/cargo",
            user_build_dir=None,
        ).split("\x1f")
        self.assertIn("--remap-path-prefix=/workspace/shared=/build/conman", deduped)
        self.assertNotIn("--remap-path-prefix=/workspace/shared=/build/ghostty", deduped)
        self.assertNotIn("--remap-path-prefix=/workspace/shared=/build/home", deduped)

    def test_user_cargo_build_dir_prefix_extracts_static_prefix(self):
        with tempfile.TemporaryDirectory() as directory:
            cargo_home = Path(directory) / "cargo-home"
            cargo_home.mkdir()
            (cargo_home / "config.toml").write_text(
                '[build]\nbuild-dir = "/home/builder/.cache/cargo-build/{workspace-path-hash}"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                build.user_cargo_build_dir_prefix(cargo_home),
                str(Path("/home/builder/.cache/cargo-build").resolve(strict=False)),
            )

            (cargo_home / "config.toml").write_text(
                '[build]\nbuild-dir = "{cargo-cache-home}/build"\n',
                encoding="utf-8",
            )
            self.assertIsNone(build.user_cargo_build_dir_prefix(cargo_home))

            (cargo_home / "config.toml").write_text(
                '[build]\nbuild-dir = "/{workspace-path-hash}"\n',
                encoding="utf-8",
            )
            self.assertIsNone(build.user_cargo_build_dir_prefix(cargo_home))

            # Legacy `config` is also supported.
            (cargo_home / "config.toml").unlink()
            (cargo_home / "config").write_text(
                '[build]\nbuild-dir = "/var/tmp/cargo-intermediate/{workspace-path-hash}"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                build.user_cargo_build_dir_prefix(cargo_home),
                str(Path("/var/tmp/cargo-intermediate").resolve(strict=False)),
            )

    def test_rejects_empty_root_relative_and_control_character_paths(self):
        base = dict(
            root="/workspace/conman",
            ghostty="/workspace/ghostty",
            target="/workspace/target",
            output="/tmp/conman-out",
            home="/home/builder",
            cargo_home="/home/builder/.cargo",
            user_build_dir=None,
        )
        invalid_cases = (
            ("root", ""),
            ("root", "/"),
            ("root", "relative/conman"),
            ("ghostty", "/workspace/ghostty\x1fbad"),
            ("target", "/workspace/target\x00bad"),
            ("output", "/tmp/out\nbad"),
            ("cargo_home", "/home/builder/.cargo\rbad"),
            ("home", "relative-home"),
            ("user_build_dir", "/"),
        )
        for field, bad_value in invalid_cases:
            with self.subTest(field=field, bad_value=bad_value):
                kwargs = dict(base)
                kwargs[field] = bad_value
                with self.assertRaises(stamp.StampError):
                    build.build_cargo_encoded_rustflags(**kwargs)


class BuildOrchestrationTests(unittest.TestCase):
    def _make_build_fixture(self, directory: str) -> tuple[argparse.Namespace, dict[str, Path]]:
        base = Path(directory)
        root = base / "conman-repo"
        root.mkdir()
        ghostty = base / "ghostty-src"
        ghostty.mkdir()
        target = base / "cargo-target"
        target.mkdir()
        zig_dir = base / "tools-zig"
        zig_dir.mkdir()
        zig = zig_dir / "zig"
        zig.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        zig.chmod(0o755)
        bindgen_dir = base / "tools-bindgen"
        bindgen_dir.mkdir()
        bindgen = bindgen_dir / "wasm-bindgen"
        bindgen.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        bindgen.chmod(0o755)
        output = base / "build-output"
        home = base / "builder-home"
        home.mkdir()
        cargo_home = home / ".cargo"
        cargo_home.mkdir()
        (cargo_home / "config.toml").write_text(
            f'[build]\nbuild-dir = "{base / "cargo-intermediate"}/{{workspace-path-hash}}"\n',
            encoding="utf-8",
        )
        args = argparse.Namespace(
            source_root=str(root),
            ghostty_source=str(ghostty),
            zig=str(zig),
            wasm_bindgen=str(bindgen),
            cargo_target_dir=str(target),
            output=str(output),
        )
        paths = {
            "root": root.resolve(),
            "ghostty": ghostty.resolve(),
            "target": target.resolve(),
            "zig": zig.resolve(),
            "bindgen": bindgen.resolve(),
            "output": output.parent.resolve() / output.name,
            "home": home.resolve(),
            "cargo_home": cargo_home.resolve(),
            "user_build_dir": (base / "cargo-intermediate").resolve(strict=False),
        }
        return args, paths

    def test_ambient_rustflags_fails_in_create_stamp_before_subprocess(self):
        with tempfile.TemporaryDirectory() as directory:
            args, paths = self._make_build_fixture(directory)
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(paths["home"]),
                "CARGO_HOME": str(paths["cargo_home"]),
                "RUSTFLAGS": "-C target-cpu=native",
            }
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(build.subprocess, "run", side_effect=AssertionError("subprocess should not run")):
                with self.assertRaisesRegex(stamp.StampError, "RUSTFLAGS"):
                    build.build(args)
            self.assertFalse(paths["output"].exists())

    def test_build_scopes_cargo_env_and_forwards_forbid_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            args, paths = self._make_build_fixture(directory)
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(paths["home"]),
                "CARGO_HOME": str(paths["cargo_home"]),
            }
            calls: list[tuple[list[str], dict[str, str]]] = []

            def fake_run(command: list[str], *, cwd: Path, env: dict[str, str], check: bool):
                self.assertEqual(cwd, paths["root"])
                self.assertTrue(check)
                calls.append((list(command), dict(env)))
                return subprocess.CompletedProcess(command, 0)

            build_id = "b" * 64
            with patch.dict(os.environ, env, clear=True), \
                 patch.object(stamp, "create_stamp", return_value=({}, b'{"stamp":1}\n', build_id)) as mock_stamp, \
                 patch.object(build.subprocess, "run", side_effect=fake_run):
                build.build(args)

            mock_stamp.assert_called_once_with(
                paths["root"], paths["ghostty"], paths["zig"], paths["bindgen"]
            )
            self.assertEqual(len(calls), 6)

            # 0: cargo build (gateway), 1: cargo rustc (web)
            for idx in (0, 1):
                cmd, call_env = calls[idx]
                self.assertEqual(cmd[0], "cargo")
                self.assertNotIn("RUSTFLAGS", call_env)
                self.assertIn("CARGO_ENCODED_RUSTFLAGS", call_env)
                self.assertEqual(
                    call_env["LIBGHOSTTY_VT_SYS_CACHE_ROOT"],
                    "/tmp/conman-zig-cache",
                )
                self.assertEqual(call_env["LIBZ_SYS_STATIC"], "1")
                self.assertEqual(call_env["CONMAN_BROWSER_BUILD_ID"], build_id)
                self.assertEqual(call_env["GHOSTTY_SOURCE_DIR"], str(paths["ghostty"]))
                self.assertEqual(call_env["CARGO_TARGET_DIR"], str(paths["target"]))
                flags = call_env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
                self.assertIn(f"--remap-path-prefix={paths['root']}=/build/conman", flags)
                self.assertIn(f"--remap-path-prefix={paths['ghostty']}=/build/ghostty", flags)
                self.assertIn(f"--remap-path-prefix={paths['target']}=/build/target", flags)
                self.assertIn(f"--remap-path-prefix={paths['output']}=/build/out", flags)
                self.assertIn(f"--remap-path-prefix={paths['cargo_home']}=/build/cargo", flags)
                self.assertIn(
                    f"--remap-path-prefix={paths['user_build_dir']}=/build/cargo-build",
                    flags,
                )
                self.assertIn(f"--remap-path-prefix={paths['home']}=/build/home", flags)

            # 2: wasm-bindgen, 3: stamp.py verify, 4: package_tools.py assemble, 5: package_tools.py verify
            for idx in (2, 3, 4, 5):
                _, call_env = calls[idx]
                self.assertNotIn("RUSTFLAGS", call_env)
                self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", call_env)
                self.assertNotIn("LIBGHOSTTY_VT_SYS_CACHE_ROOT", call_env)

            # Verify --forbid-path forwarding to package_tools.py assemble
            assemble_cmd = calls[4][0]
            self.assertEqual(assemble_cmd[2], "assemble")
            forbid_values = [
                assemble_cmd[i + 1]
                for i, token in enumerate(assemble_cmd)
                if token == "--forbid-path"
            ]
            self.assertEqual(
                forbid_values,
                [
                    str(paths["ghostty"]),
                    str(paths["target"]),
                    str(paths["output"]),
                    str(paths["zig"].parent),
                    str(paths["bindgen"].parent),
                    str(paths["user_build_dir"]),
                ],
            )

    def test_gateway_target_selects_cross_gateway_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            args, paths = self._make_build_fixture(directory)
            args.gateway_target = "aarch64-unknown-linux-gnu"
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(paths["home"]),
                "CARGO_HOME": str(paths["cargo_home"]),
            }
            calls: list[list[str]] = []

            def fake_run(command: list[str], *, cwd: Path, env: dict[str, str], check: bool):
                calls.append(list(command))
                return subprocess.CompletedProcess(command, 0)

            with patch.dict(os.environ, env, clear=True), \
                 patch.object(stamp, "create_stamp", return_value=({}, b'{"stamp":1}\n', "c" * 64)), \
                 patch.object(build.subprocess, "run", side_effect=fake_run):
                build.build(args)

            gateway_cmd = calls[0]
            target_index = gateway_cmd.index("--target")
            self.assertEqual(gateway_cmd[target_index + 1], "aarch64-unknown-linux-gnu")
            assemble_cmd = calls[4]
            binary_index = assemble_cmd.index("--gateway-binary")
            self.assertEqual(
                assemble_cmd[binary_index + 1],
                str(paths["target"] / "aarch64-unknown-linux-gnu" / "release/conman-gateway"),
            )


if __name__ == "__main__":
    unittest.main()
