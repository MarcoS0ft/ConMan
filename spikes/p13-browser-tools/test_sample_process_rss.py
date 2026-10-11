import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from argparse import Namespace
from unittest import mock


SCRIPT = Path(__file__).with_name("sample-process-rss.py")
SPEC = importlib.util.spec_from_file_location("sample_process_rss", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class ParseStatTests(unittest.TestCase):
    def test_comm_with_spaces_and_parentheses_preserves_ppid_and_starttime(self):
        fields = ["S", "42"] + ["0"] * 17 + ["987654"]
        comm = "browser (driver) helper"
        self.assertEqual(
            MODULE.parse_stat(f"314 ({comm}) {' '.join(fields)}"),
            (comm, 42, 987654),
        )

    def test_rejects_truncated_or_malformed_identity(self):
        with self.assertRaises(MODULE.SamplingError):
            MODULE.parse_stat("12 (short) S 1 2")
        with self.assertRaises(MODULE.SamplingError):
            MODULE.parse_stat("not-a-pid (x) S 1 " + "0 " * 20)


def write_process(proc: Path, pid: int, comm: str, ppid: int, start: int, exe: str) -> Path:
    directory = proc / str(pid)
    directory.mkdir()
    fields = ["S", str(ppid)] + ["0"] * 17 + [str(start)]
    (directory / "stat").write_text(f"{pid} ({comm}) {' '.join(fields)}\n")
    (directory / "status").write_text("VmRSS:\t123 kB\nVmHWM:\t234 kB\n")
    (directory / "exe").symlink_to(exe)
    return directory


class ProcSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.gateway = write_process(self.proc, 101, "gateway", 1, 111, "/usr/bin/gateway")
        self.driver = write_process(self.proc, 102, "node", 1, 222, "/usr/bin/node")
        self.child = write_process(self.proc, 103, "chromium", 102, 333, "/usr/lib/chromium")

    def tearDown(self):
        self.temp.cleanup()

    def test_pid_reuse_during_rss_read_fails_closed(self):
        original = MODULE.read_rss

        def replace_identity(proc, pid):
            values = original(proc, pid)
            directory = proc / str(pid)
            fields = ["S", "1"] + ["0"] * 17 + ["999"]
            (directory / "stat").write_text(f"{pid} (reused) {' '.join(fields)}\n")
            return values

        with mock.patch.object(MODULE, "read_rss", side_effect=replace_identity):
            with self.assertRaisesRegex(MODULE.SamplingError, "identity changed"):
                MODULE.verified_rss(self.proc, 103, 333)

    def test_child_gone_during_enumeration_is_skipped_but_unreadable_live_fails(self):
        original = Path.read_text

        def child_exits(path, *args, **kwargs):
            if path == self.child / "stat":
                shutil.rmtree(self.child)
                raise FileNotFoundError(path)
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", child_exits):
            self.assertEqual(MODULE.descendants(self.proc, 102, 222), {})

        self.child = write_process(self.proc, 103, "chromium", 102, 333, "/usr/lib/chromium")

        def child_unreadable(path, *args, **kwargs):
            if path == self.child / "stat":
                raise PermissionError(path)
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", child_unreadable):
            with self.assertRaisesRegex(MODULE.SamplingError, "enumerate process tree"):
                MODULE.descendants(self.proc, 102, 222)

    def test_output_directory_and_evidence_files_are_private(self):
        out = self.root / "evidence"
        args = Namespace(gateway_pid=101, browser_driver_pid=102,
                         duration_seconds=1, interval_seconds=1, out=out)
        with mock.patch.object(MODULE.time, "monotonic", side_effect=[0.0, 2.0]), \
             mock.patch.object(MODULE.time, "sleep"):
            self.assertEqual(MODULE.run(args, self.proc), 0)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((out / "samples.csv").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((out / "summary.json").stat().st_mode), 0o600)
        summary = json.loads((out / "summary.json").read_text())
        self.assertFalse(summary["pass_claim"])
        self.assertIn("reparented descendants excluded", summary["scope"])


if __name__ == "__main__":
    unittest.main()
