import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import os


HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
SPEC = importlib.util.spec_from_file_location("package_tools", HERE / "package_tools.py")
pt = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(pt)
import stamp


def put(root: Path, relative: str, data: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def fixture(root: Path) -> tuple[Path, Path]:
    pkg = root / "package"
    scanner = HERE / "scan-module-graph.mjs"
    build_id = "a" * 64
    contents = {
        "assets/index.html": b"<!doctype html>\n",
        "assets/bootstrap.js": f'const EXPECTED_BUILD_ID = "{build_id}";\nconst MAX_ASSET_HASHES = 513;\n'.encode(),
        "assets/bootstrap.css": b"body{}\n",
        "assets/pkg/conman_web.js": b'new URL("conman_web_bg.wasm", import.meta.url);\n',
        "assets/pkg/conman_web_bg.wasm": b"wasm-fixture",
        "bin/conman-gateway": b"gateway-fixture",
    }
    records = []
    for filename, data in contents.items():
        put(pkg, filename, data)
        if filename.startswith("assets/"):
            route = "/" if filename == "assets/index.html" else "/" + filename
            records.append({
                "route": route,
                "file": filename,
                "sha256": hashlib.sha256(data).hexdigest(),
                "mime": pt.expected_mime(route),
                "encoding": "identity",
            })
    records.sort(key=lambda item: item["route"].encode("ascii"))
    gateway_digest = hashlib.sha256(contents["bin/conman-gateway"]).hexdigest()
    index = pt.create_index(build_id, gateway_digest, records)
    public = pt.build_manifest(build_id, records, gateway_digest)
    put(pkg, pt.INDEX_REL, pt.canonical_json(index))
    put(pkg, pt.PUBLIC_REL, pt.canonical_json(public))
    return pkg, scanner


class PackageToolTests(unittest.TestCase):
    def test_verifies_finite_package_and_exact_public_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            value, body = pt.verify_package(pkg, scanner=scanner)
            self.assertEqual(value["schema"], 1)
            self.assertEqual(body, pt.canonical_json(value))

    def test_rejects_byte_tampering_and_unindexed_files(self):
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            with (pkg / "assets/index.html").open("ab") as stream:
                stream.write(b"tampered")
            with self.assertRaisesRegex(pt.PackageError, "digest"):
                pt.verify_package(pkg, scanner=scanner)
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            put(pkg, "assets/unlisted.js", b"extra")
            with self.assertRaisesRegex(pt.PackageError, "exactly match"):
                pt.verify_package(pkg, scanner=scanner)

    def test_rejects_noncanonical_duplicate_json_keys_and_public_extras(self):
        with self.assertRaisesRegex(pt.PackageError, "duplicate"):
            pt.parse_json(b'{"x":1,"x":2}\n', "fixture")
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            public = json.loads((pkg / pt.PUBLIC_REL).read_text())
            public["gateway_sha256"] = "b" * 64
            put(pkg, pt.PUBLIC_REL, pt.canonical_json(public))
            with self.assertRaisesRegex(pt.PackageError, "fields outside"):
                pt.verify_package(pkg, scanner=scanner)

    def test_rejects_unsafe_route_file_and_sortedness(self):
        with self.assertRaisesRegex(pt.PackageError, "route or file path"):
            pt.validate_index({
                "format": 1, "build_id": "a" * 64, "schema": 1,
                "gateway": {"file": pt.GATEWAY_REL, "sha256": "b" * 64},
                "assets": [{"route": "/assets/../secret", "file": "assets/x", "sha256": "c" * 64,
                            "mime": "text/css; charset=utf-8", "encoding": "identity"}],
            })
        self.assertFalse(pt.valid_rel_file("assets/%2e%2e/file"))
        self.assertFalse(pt.valid_route("/assets/pkg/../secret"))

    def test_stamp_requires_exact_frozen_empty_feature_shape(self):
        value = {
            "format": 1,
            "wire_schema": 1,
            "git_sha": "a" * 40,
            "cargo_lock_sha256": "b" * 64,
            "rustc_verbose": "release: 1.96.0\nhost: x86_64-unknown-linux-gnu\n",
            "zig_version": "0.15.2",
            "wasm_bindgen_version": "0.2.126",
            "native_target": "x86_64-unknown-linux-gnu",
            "wasm_target": "wasm32-unknown-unknown",
            "profile": "release",
            "native_features": [],
            "wasm_features": [],
        }
        encoded = stamp.canonical_json(value)
        self.assertEqual(stamp.parse_stamp(encoded), value)
        with self.assertRaisesRegex(stamp.StampError, "canonical"):
            stamp.parse_stamp(encoded[:-1])
        value["wasm_features"] = ["unexpected"]
        with self.assertRaisesRegex(stamp.StampError, "empty"):
            stamp.parse_stamp(stamp.canonical_json(value))

    def test_stamp_writer_refuses_to_follow_output_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.write_bytes(b"keep")
            link = root / "stamp.json"
            os.symlink(target, link)
            with self.assertRaisesRegex(stamp.StampError, "regular file"):
                stamp.atomic_write(link, b"replace")
            self.assertEqual(target.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
