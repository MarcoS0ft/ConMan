import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import stamp


class CargoConfigPolicyTests(unittest.TestCase):
    def check_user_config(self, body: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            cargo_home = Path(directory) / "cargo-home"
            root.mkdir()
            cargo_home.mkdir()
            (cargo_home / "config.toml").write_text(body, encoding="utf-8")
            with patch.dict(os.environ, {"CARGO_HOME": str(cargo_home)}):
                stamp.check_cargo_configs(root)

    def test_allows_only_the_user_intermediate_build_directory(self):
        self.check_user_config(
            '[build]\nbuild-dir = "/home/msaraiva/.cache/cargo-build/{workspace-path-hash}"\n'
        )

    def test_rejects_semantic_build_settings_and_extra_keys(self):
        rejected = (
            '[build]\nrustflags = ["-C", "target-cpu=native"]\n',
            '[build]\ntarget-dir = "target"\n',
            '[build]\nrustc-wrapper = "/tmp/compiler-wrapper"\n',
            '[build]\nbuild-dir = "/tmp/cache"\nrustflags = ["-C", "target-cpu=native"]\n',
            '[build]\nbuild-dir = "/tmp/cache"\ntarget-dir = "target"\n',
            '[build]\nbuild-dir = ""\n',
            '[build]\nbuild-dir = 7\n',
            'include = ["/tmp/cargo-extra.toml"]\n',
            '[net]\noffline = true\n',
        )
        for body in rejected:
            with self.subTest(body=body):
                with self.assertRaisesRegex(stamp.StampError, "unstamped settings"):
                    self.check_user_config(body)

    def test_rejects_user_environment_overrides_even_with_build_directory(self):
        with self.assertRaisesRegex(stamp.StampError, "unstamped settings"):
            self.check_user_config(
                '[build]\nbuild-dir = "/tmp/cache"\n\n[env]\nRUSTFLAGS = "-C target-cpu=native"\n'
            )

    def test_workspace_config_remains_restricted_to_frozen_ghostty_setting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "source"
            workspace_cargo = root / ".cargo"
            workspace_cargo.mkdir(parents=True)
            (workspace_cargo / "config.toml").write_text(
                '[build]\nbuild-dir = "/tmp/cache"\n', encoding="utf-8"
            )
            with patch.dict(os.environ, {"CARGO_HOME": str(Path(directory) / "no-user-config")}):
                with self.assertRaisesRegex(stamp.StampError, "unstamped settings"):
                    stamp.check_cargo_configs(root)


if __name__ == "__main__":
    unittest.main()
