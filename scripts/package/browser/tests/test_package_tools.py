import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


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
        "assets/bootstrap.js": f'const EXPECTED_BUILD_ID = "{build_id}";\n'.encode(),
        "assets/bootstrap.css": b"body{}\n",
        "assets/auth-protocol.mjs": (
            b"const WIRE_SCHEMA = 2;\n"
            b"const MAX_MANIFEST_HASHES = 513;\n"
            b"export function validateManifest(manifest) {\n"
            b"  if (manifest.schema !== WIRE_SCHEMA) throw new Error();\n"
            b"}\n"
        ),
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
    def test_auth_protocol_startup_schema_matches_package_wire_schema_and_keeps_digest_limit(self):
        valid = (
            f"const WIRE_SCHEMA = {stamp.WIRE_SCHEMA};\n".encode()
            + f"const MAX_MANIFEST_HASHES = {pt.MAX_PUBLIC_DIGESTS};\n".encode()
            + b"function validateManifest(manifest) {\n"
            + b"  if (manifest.schema !== WIRE_SCHEMA) throw new Error();\n"
            + b"}\n"
        )
        pt.ensure_auth_protocol_contract(valid)
        with self.assertRaisesRegex(pt.PackageError, "startup schema"):
            pt.ensure_auth_protocol_contract(valid.replace(
                f"const WIRE_SCHEMA = {stamp.WIRE_SCHEMA};".encode(),
                b"const WIRE_SCHEMA = 1;",
            ))
        with self.assertRaisesRegex(pt.PackageError, "manifest digest bound"):
            pt.ensure_auth_protocol_contract(valid.replace(
                f"const MAX_MANIFEST_HASHES = {pt.MAX_PUBLIC_DIGESTS};".encode(),
                b"const MAX_MANIFEST_HASHES = 512;",
            ))

    def test_verifies_finite_package_and_exact_public_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            value, body = pt.verify_package(pkg, scanner=scanner)
            self.assertEqual(value["schema"], stamp.WIRE_SCHEMA)
            index = json.loads((pkg / pt.INDEX_REL).read_text())
            self.assertEqual(index["format"], pt.PRIVATE_INDEX_FORMAT)
            self.assertEqual(index["schema"], pt.PRIVATE_INDEX_SCHEMA)
            self.assertEqual(body, pt.canonical_json(value))

    def test_public_wire_schema_two_is_required_and_private_index_stays_schema_one(self):
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            public = json.loads((pkg / pt.PUBLIC_REL).read_text())
            public["schema"] = 1
            put(pkg, pt.PUBLIC_REL, pt.canonical_json(public))
            with self.assertRaisesRegex(pt.PackageError, "public manifest schema must be integer 2"):
                pt.verify_package(pkg, scanner=scanner)

        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            index = json.loads((pkg / pt.INDEX_REL).read_text())
            index["schema"] = 2
            put(pkg, pt.INDEX_REL, pt.canonical_json(index))
            with self.assertRaisesRegex(pt.PackageError, "private package index format and schema"):
                pt.verify_package(pkg, scanner=scanner)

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

    def test_auth_module_is_hashed_and_required(self):
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            pt.verify_package(pkg, scanner=scanner)
            put(pkg, "assets/auth-protocol.mjs", b"export const schema = 2;\n")
            with self.assertRaisesRegex(pt.PackageError, "digest"):
                pt.verify_package(pkg, scanner=scanner)
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            (pkg / "assets/auth-protocol.mjs").unlink()
            with self.assertRaisesRegex(pt.PackageError, "exactly match"):
                pt.verify_package(pkg, scanner=scanner)
        with tempfile.TemporaryDirectory() as directory:
            pkg, scanner = fixture(Path(directory))
            index = json.loads((pkg / pt.INDEX_REL).read_text())
            index["assets"] = [item for item in index["assets"]
                               if item["route"] != "/assets/auth-protocol.mjs"]
            put(pkg, pt.INDEX_REL, pt.canonical_json(index))
            put(pkg, pt.PUBLIC_REL, pt.canonical_json(pt.build_manifest(
                index["build_id"], index["assets"], index["gateway"]["sha256"])))
            (pkg / "assets/auth-protocol.mjs").unlink()
            with self.assertRaisesRegex(pt.PackageError, "missing required browser routes"):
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
            "wire_schema": 2,
            "git_sha": "a" * 40,
            "cargo_lock_sha256": "b" * 64,
            "rustc_verbose": "release: 1.96.0\nhost: x86_64-unknown-linux-gnu\n",
            "zig_version": "0.17.1",
            "wasm_bindgen_version": "0.2.126",
            "native_target": "x86_64-unknown-linux-gnu",
            "wasm_target": "wasm32-unknown-unknown",
            "profile": "release",
            "native_features": [],
            "wasm_features": [],
        }
        encoded = stamp.canonical_json(value)
        self.assertEqual(stamp.parse_stamp(encoded), value)
        value["wire_schema"] = 1
        with self.assertRaisesRegex(stamp.StampError, "unsupported wire schema"):
            stamp.parse_stamp(stamp.canonical_json(value))
        value["wire_schema"] = stamp.WIRE_SCHEMA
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

    def test_generated_inventory_rejects_more_than_512_runtime_files_without_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "conman_web.js").write_text("invalid JavaScript (")
            for index in range(512):
                (root / f"module-{index}.js").write_text("invalid JavaScript (")
            with self.assertRaisesRegex(pt.PackageError, "runtime asset/module count exceeds 512"):
                pt.regular_tree_inventory(root, generated=True)

    def test_combined_input_budget_counts_gateway_and_static_bytes(self):
        generated = {"conman_web_bg.wasm": pt.MAX_PACKAGE_BYTES}
        with self.assertRaisesRegex(pt.PackageError, "128 MiB aggregate input bound"):
            pt.preflight_input_budget(generated, [1, 1, 1], 1)

    def test_aggregate_preflight_precedes_remaining_reads_and_scanner(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            assets = source / "crates/conman-web/assets"
            assets.mkdir(parents=True)
            (assets / "index.html").write_bytes(b"index")
            (assets / "bootstrap.css").write_bytes(b"css")
            (assets / "auth-protocol.mjs").write_bytes(
                b"const WIRE_SCHEMA = 2;\n"
                b"const MAX_MANIFEST_HASHES = 513;\n"
                b"if (manifest.schema !== WIRE_SCHEMA) throw new Error();\n"
            )
            (assets / "bootstrap.js").write_bytes(
                b'const EXPECTED_BUILD_ID = "__CONMAN_BROWSER_BUILD_ID__";\n'
            )
            binary = root / "conman-gateway"
            binary.write_bytes(b"gateway")
            stamp_path = root / "stamp.json"
            stamp_path.write_bytes(b"test stamp")
            generated = root / "wasm-bindgen"
            generated.mkdir()
            wasm = generated / "conman_web_bg.wasm"
            wasm.write_bytes(b"")
            with wasm.open("r+b") as stream:
                stream.truncate(64 * 1024 * 1024)
            module = generated / "conman_web.js"
            module.write_bytes(b"")
            with module.open("r+b") as stream:
                stream.truncate(64 * 1024 * 1024)
            args = argparse.Namespace(
                source_root=str(source), stamp=str(stamp_path),
                gateway_binary=str(binary), wasm_bindgen_dir=str(generated),
                staging=str(root / "package"),
            )
            original_read_regular = pt.read_regular
            reads = []

            def tracking_read(*read_args, **read_kwargs):
                reads.append((read_args[0], read_args[1]))
                return original_read_regular(*read_args, **read_kwargs)

            with patch.object(pt, "verify_source_stamp", return_value=({}, "a" * 64)), \
                 patch.object(pt, "read_regular", side_effect=tracking_read), \
                 patch.object(pt, "run_module_scanner", side_effect=AssertionError("scanner reached")):
                with self.assertRaisesRegex(pt.PackageError, "128 MiB aggregate input bound"):
                    pt.assemble(args)
            self.assertEqual([relative for _, relative in reads], ["bootstrap.js"])

    def test_scanner_capture_stops_before_json_parse_when_output_is_oversized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_node = fake_bin / "node"
            fake_node.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                f"sys.stdout.buffer.write(b'x' * {pt.MAX_SCANNER_OUTPUT_BYTES + 1})\n"
            )
            fake_node.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}:{environment.get('PATH', '')}"
            with patch.dict(os.environ, environment), patch.object(pt.json, "loads", side_effect=AssertionError("JSON parse reached")):
                with self.assertRaisesRegex(pt.PackageError, "scanner output exceeds"):
                    pt.run_module_scanner(root, root / "scanner.mjs")

    def test_reject_embedded_build_paths_detects_utf8_and_utf16le_and_allows_remapped_build_roots(self):
        leaked_root = "/home/builder/secret-checkout"
        # Neutral /build/* prefixes are explicitly allowed.
        pt.reject_embedded_build_paths(
            {
                "bin/conman-gateway": b"/build/conman/src/main.rs /build/cargo/pkg /build/home/.x",
                "assets/pkg/conman_web_bg.wasm": b"\x00asm/build/conman/crates/conman-web",
                "assets/pkg/conman_web.js": b'new URL("conman_web_bg.wasm", import.meta.url);\n',
            },
            ["/build", "/build/conman", "/build/cargo", "/build/home", leaked_root, "", "/short"],
        )

        cases = (
            ("bin/conman-gateway", leaked_root.encode("utf-8")),
            ("bin/conman-gateway", leaked_root.encode("utf-16-le")),
            ("assets/pkg/conman_web_bg.wasm", leaked_root.encode("utf-8")),
            ("assets/pkg/conman_web_bg.wasm", leaked_root.encode("utf-16-le")),
            ("assets/pkg/conman_web.js", leaked_root.encode("utf-8")),
            ("assets/pkg/conman_web.js", leaked_root.encode("utf-16-le")),
        )
        for artifact, leaked_bytes in cases:
            with self.subTest(artifact=artifact, encoding="utf-16-le" if b"\x00" in leaked_bytes else "utf-8"):
                payloads = {
                    "bin/conman-gateway": b"clean-gateway",
                    "assets/pkg/conman_web_bg.wasm": b"clean-wasm",
                    "assets/pkg/conman_web.js": b"clean-js",
                }
                payloads[artifact] = b"prefix-" + leaked_bytes + b"-suffix"
                with self.assertRaises(pt.PackageError) as ctx:
                    pt.reject_embedded_build_paths(payloads, [leaked_root + "/"])
                self.assertIn(artifact, str(ctx.exception))
                self.assertNotIn(leaked_root, str(ctx.exception))

    def test_assemble_rejects_embedded_paths_across_gateway_wasm_and_js(self):
        for target_kind, encoding in (
            ("gateway", "utf-8"),
            ("gateway", "utf-16-le"),
            ("wasm", "utf-8"),
            ("wasm", "utf-16-le"),
            ("js", "utf-8"),
            ("js", "utf-16-le"),
        ):
            with self.subTest(target=target_kind, encoding=encoding):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    source = root / "source-checkout"
                    assets = source / "crates/conman-web/assets"
                    assets.mkdir(parents=True)
                    (assets / "index.html").write_bytes(b"<!doctype html>\n")
                    (assets / "bootstrap.css").write_bytes(b"body{}\n")
                    (assets / "auth-protocol.mjs").write_bytes(
                        b"const WIRE_SCHEMA = 2;\n"
                        b"const MAX_MANIFEST_HASHES = 513;\n"
                        b"if (manifest.schema !== WIRE_SCHEMA) throw new Error();\n"
                    )
                    (assets / "bootstrap.js").write_bytes(
                        b'const EXPECTED_BUILD_ID = "__CONMAN_BROWSER_BUILD_ID__";\n'
                    )
                    forbid_extra = "/srv/private-builder/ghostty-src"
                    leaked_bytes = forbid_extra.encode(encoding)
                    binary = root / "conman-gateway"
                    binary.write_bytes(
                        b"gateway-" + leaked_bytes if target_kind == "gateway" else b"gateway-clean"
                    )
                    stamp_path = root / "stamp.json"
                    stamp_path.write_bytes(b"test stamp")
                    generated = root / "wasm-bindgen"
                    generated.mkdir()
                    (generated / "conman_web_bg.wasm").write_bytes(
                        b"\x00asm" + leaked_bytes if target_kind == "wasm" else b"\x00asm-clean"
                    )
                    js_clean = b'new URL("conman_web_bg.wasm", import.meta.url);\n'
                    if target_kind == "js":
                        if encoding == "utf-8":
                            js_bytes = js_clean + b"// " + leaked_bytes + b"\n"
                        else:
                            js_bytes = js_clean + b"/* " + leaked_bytes + b" */\n"
                    else:
                        js_bytes = js_clean
                    (generated / "conman_web.js").write_bytes(js_bytes)
                    staging = root / "package"
                    args = argparse.Namespace(
                        source_root=str(source),
                        stamp=str(stamp_path),
                        gateway_binary=str(binary),
                        wasm_bindgen_dir=str(generated),
                        staging=str(staging),
                        forbid_path=[forbid_extra],
                    )
                    with patch.object(pt, "verify_source_stamp", return_value=({}, "a" * 64)), \
                         patch.object(pt, "run_module_scanner", return_value=["conman_web.js"]):
                        with self.assertRaises(pt.PackageError) as ctx:
                            pt.assemble(args)
                    expected_artifact = {
                        "gateway": "bin/conman-gateway",
                        "wasm": "assets/pkg/conman_web_bg.wasm",
                        "js": "assets/pkg/conman_web.js",
                    }[target_kind]
                    self.assertIn(expected_artifact, str(ctx.exception))
                    self.assertNotIn(forbid_extra, str(ctx.exception))
                    self.assertFalse(staging.exists())

    def test_assemble_allows_remapped_build_paths_in_gateway_wasm_and_js(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source-checkout"
            assets = source / "crates/conman-web/assets"
            assets.mkdir(parents=True)
            (assets / "index.html").write_bytes(b"<!doctype html>\n")
            (assets / "bootstrap.css").write_bytes(b"body{}\n")
            (assets / "auth-protocol.mjs").write_bytes(
                b"const WIRE_SCHEMA = 2;\n"
                b"const MAX_MANIFEST_HASHES = 513;\n"
                b"if (manifest.schema !== WIRE_SCHEMA) throw new Error();\n"
            )
            (assets / "bootstrap.js").write_bytes(
                b'const EXPECTED_BUILD_ID = "__CONMAN_BROWSER_BUILD_ID__";\n'
            )
            binary = root / "conman-gateway"
            binary.write_bytes(b"gateway:/build/conman/src:/build/cargo/reg:/build/home/.x")
            stamp_path = root / "stamp.json"
            stamp_path.write_bytes(b"test stamp")
            generated = root / "wasm-bindgen"
            generated.mkdir()
            (generated / "conman_web_bg.wasm").write_bytes(
                b"\x00asm:/build/conman/crates/conman-web:/build/cargo:/build/home"
            )
            (generated / "conman_web.js").write_bytes(
                b'new URL("conman_web_bg.wasm", import.meta.url);\n// /build/conman\n'
            )
            staging = root / "package"
            args = argparse.Namespace(
                source_root=str(source),
                stamp=str(stamp_path),
                gateway_binary=str(binary),
                wasm_bindgen_dir=str(generated),
                staging=str(staging),
                forbid_path=["/build/conman", "/build/cargo", "/build/home"],
            )
            with patch.object(pt, "verify_source_stamp", return_value=({}, "a" * 64)):
                pt.assemble(args)
            self.assertTrue((staging / pt.GATEWAY_REL).is_file())


if __name__ == "__main__":
    unittest.main()
