#!/usr/bin/env python3
"""Assemble and verify a finite, content-hashed P13.5 browser package."""
from __future__ import annotations

import argparse
from collections.abc import Iterable
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from typing import Any

import stamp

MAX_ROUTE_BYTES = 1024
MAX_ASSETS = 512
MAX_GENERATED_FILES = 1024
MAX_TREE_ENTRIES = 2048
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_PACKAGE_BYTES = 128 * 1024 * 1024
MAX_SCANNER_OUTPUT_BYTES = 512 * 1024 + 16 * 1024
MAX_PRIVATE_INDEX_BYTES = 128 * 1024
MAX_PUBLIC_MANIFEST_BYTES = 64 * 1024
MAX_PUBLIC_DIGESTS = 513
PRIVATE_INDEX_FORMAT = 1
PRIVATE_INDEX_SCHEMA = 1
BUILD_ID_RE = re.compile(r"[0-9a-f]{64}\Z")
ROUTE_CHARS_RE = re.compile(r"[A-Za-z0-9/._~-]+\Z")
PLACEHOLDER = b"__CONMAN_BROWSER_BUILD_ID__"
AUTH_WIRE_SCHEMA = f"const WIRE_SCHEMA = {stamp.WIRE_SCHEMA};".encode("ascii")
AUTH_WIRE_SCHEMA_CHECK = b"manifest.schema !== WIRE_SCHEMA"
AUTH_MANIFEST_CAP = f"const MAX_MANIFEST_HASHES = {MAX_PUBLIC_DIGESTS};".encode("ascii")
PRIVATE_INDEX_FIELDS = {"format", "build_id", "schema", "gateway", "assets"}
PRIVATE_GATEWAY_FIELDS = {"file", "sha256"}
PRIVATE_ASSET_FIELDS = {"route", "file", "sha256", "mime", "encoding"}
PUBLIC_FIELDS = {"build_id", "schema", "asset_hashes"}
MIME_BY_ROUTE = {
    "/": "text/html; charset=utf-8",
    "/assets/bootstrap.js": "text/javascript; charset=utf-8",
    "/assets/bootstrap.css": "text/css; charset=utf-8",
    "/assets/auth-protocol.mjs": "text/javascript; charset=utf-8",
    "/assets/pkg/conman_web.js": "text/javascript; charset=utf-8",
    "/assets/pkg/conman_web_bg.wasm": "application/wasm",
}
INDEX_REL = "private/package-index.json"
PUBLIC_REL = "private/public-manifest.json"
GATEWAY_REL = "bin/conman-gateway"
SCANNER = Path(__file__).with_name("scan-module-graph.mjs")


class PackageError(Exception):
    pass


def fail(message: str) -> None:
    raise PackageError(message)


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")


def object_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def parse_json(raw: bytes, label: str) -> Any:
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=object_no_duplicates)
    except (UnicodeError, json.JSONDecodeError) as exc:
        fail(f"{label} JSON is malformed: {exc}")
    if canonical_json(value) != raw:
        fail(f"{label} must be canonical sorted compact UTF-8 JSON with one terminal LF")
    return value


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def valid_route(route: Any) -> bool:
    if not isinstance(route, str):
        return False
    try:
        encoded = route.encode("ascii", errors="strict")
    except UnicodeEncodeError:
        return False
    if len(encoded) > MAX_ROUTE_BYTES or not route.startswith("/"):
        return False
    if route == "/":
        return True
    if not ROUTE_CHARS_RE.fullmatch(route):
        return False
    segments = route.split("/")[1:]
    return all(segment and segment not in {".", ".."} for segment in segments)


def valid_rel_file(relative: Any) -> bool:
    if not isinstance(relative, str) or not relative or "\0" in relative or "\\" in relative or "%" in relative:
        return False
    try:
        relative.encode("ascii", errors="strict")
    except UnicodeEncodeError:
        return False
    pure = PurePosixPath(relative)
    return not pure.is_absolute() and all(part not in {"", ".", ".."} for part in relative.split("/")) and str(pure) == relative


def _open_beneath(root: Path, relative: str) -> tuple[int, os.stat_result]:
    if not valid_rel_file(relative):
        fail(f"package-relative path is not canonical: {relative!r}")
    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        fail(f"cannot inspect input root: {exc}")
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        fail("input root must be a real directory")
    flags_base = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    directory_flags = flags_base | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(root, directory_flags)
    except OSError as exc:
        fail(f"cannot open input root: {exc}")
    parts = relative.split("/")
    try:
        for index, part in enumerate(parts):
            flags = flags_base | (getattr(os, "O_DIRECTORY", 0) if index + 1 < len(parts) else 0)
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                fail(f"cannot safely open {relative}: {exc}")
            os.close(fd)
            fd = next_fd
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode):
            fail(f"package input is not a regular file: {relative}")
        return fd, file_stat
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_regular(root: Path, relative: str, limit: int = MAX_FILE_BYTES) -> bytes:
    fd, file_stat = _open_beneath(root, relative)
    try:
        if file_stat.st_size > limit:
            fail(f"file exceeds {limit} byte limit: {relative}")
        chunks: list[bytes] = []
        count = 0
        while True:
            chunk = os.read(fd, min(1024 * 1024, limit + 1 - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            if count > limit:
                fail(f"file exceeds {limit} byte limit: {relative}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def regular_tree_inventory(root_input: Path, *, generated: bool = False) -> dict[str, int]:
    try:
        root_stat = os.lstat(root_input)
    except OSError as exc:
        fail(f"cannot inspect generated package directory: {exc}")
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        fail("generated package directory must be a real directory")
    root = root_input.resolve(strict=True)
    found: dict[str, int] = {}
    pending: list[tuple[Path, str]] = [(root, "")]
    entries_seen = 0
    generated_bytes = 0
    runtime_files = 0
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    entries_seen += 1
                    if entries_seen > MAX_TREE_ENTRIES:
                        fail(f"package input inventory exceeds {MAX_TREE_ENTRIES} entries")
                    relative = f"{prefix}/{entry.name}" if prefix else entry.name
                    if not valid_rel_file(relative):
                        fail(f"package input path is not canonical: {relative!r}")
                    if generated and not valid_route("/assets/pkg/" + relative):
                        fail(f"generated route exceeds the frozen path policy: {relative!r}")
                    mode = entry.stat(follow_symlinks=False).st_mode
                    if stat.S_ISLNK(mode):
                        fail(f"package input contains a symlink: {relative}")
                    if stat.S_ISDIR(mode):
                        pending.append((Path(entry.path), relative))
                        continue
                    if not stat.S_ISREG(mode):
                        fail(f"package input contains a special file: {relative}")
                    info = entry.stat(follow_symlinks=False)
                    if info.st_size > MAX_FILE_BYTES:
                        fail(f"package input exceeds the 64 MiB file cap: {relative}")
                    if len(found) >= (MAX_GENERATED_FILES if generated else MAX_ASSETS + 3):
                        fail("generated output file inventory exceeds its finite count bound" if generated else "package contains too many files")
                    found[relative] = info.st_size
                    if generated:
                        generated_bytes += info.st_size
                        if generated_bytes > MAX_PACKAGE_BYTES:
                            fail("generated output exceeds the 128 MiB aggregate input bound")
                        if not relative.endswith(".d.ts") and not relative.endswith(".map"):
                            runtime_files += 1
                            if runtime_files > MAX_ASSETS:
                                fail("generated runtime asset/module count exceeds 512")
        except OSError as exc:
            fail(f"cannot inventory package input directory {directory}: {exc}")
    return found


def regular_tree_files(root_input: Path) -> set[str]:
    return set(regular_tree_inventory(root_input))


def regular_file_size(root: Path, relative: str) -> int:
    fd, file_stat = _open_beneath(root, relative)
    try:
        if file_stat.st_size > MAX_FILE_BYTES:
            fail(f"package input exceeds the 64 MiB file cap: {relative}")
        return file_stat.st_size
    finally:
        os.close(fd)


def preflight_input_budget(generated_sizes: dict[str, int], static_sizes: list[int], gateway_size: int) -> int:
    total = sum(generated_sizes.values()) + sum(static_sizes) + gateway_size
    if total > MAX_PACKAGE_BYTES:
        fail("generated, static, and gateway inputs exceed the 128 MiB aggregate input bound")
    return total


def write_new_file(root: Path, relative: str, data: bytes, mode: int = 0o644) -> None:
    if not valid_rel_file(relative):
        fail(f"output path is not canonical: {relative}")
    path = root.joinpath(*relative.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink() or path.exists() or path.is_symlink():
        fail(f"package output path is already present or unsafe: {relative}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0), mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        fail(f"cannot write package file {relative}: {exc}")


def assert_external_directory(source_root: Path, output: Path) -> Path:
    source = source_root.resolve(strict=True)
    target = output.resolve(strict=False)
    try:
        target.relative_to(source)
    except ValueError:
        return target
    fail("staging output must be outside the tracked source checkout")


def run_module_scanner(generated_root: Path, scanner: Path) -> list[str]:
    try:
        process = subprocess.Popen(
            ["node", str(scanner), "--root", str(generated_root)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        fail(f"cannot run the pinned Acorn module scanner: {exc}")
    assert process.stdout is not None
    try:
        output = process.stdout.read(MAX_SCANNER_OUTPUT_BYTES + 1)
        if len(output) > MAX_SCANNER_OUTPUT_BYTES:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            process.wait()
            fail(f"module scanner output exceeds {MAX_SCANNER_OUTPUT_BYTES} bytes")
        return_code = process.wait()
    finally:
        process.stdout.close()
    if return_code != 0:
        fail("generated module graph scanner failed")
    try:
        value = json.loads(output.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        fail(f"module scanner returned malformed output: {exc}")
    if not isinstance(value, dict) or set(value) != {"modules", "wasm"} or value["wasm"] != "conman_web_bg.wasm":
        fail("module scanner returned an unsupported result shape")
    modules = value["modules"]
    if not isinstance(modules, list) or not modules or modules[0] != "conman_web.js":
        fail("module scanner did not return a finite entry graph")
    if modules != sorted(set(modules), key=lambda item: item.encode("ascii")):
        fail("module scanner graph is not sorted and unique")
    for module in modules:
        if not valid_rel_file(module) or not module.endswith(".js"):
            fail(f"module scanner returned an invalid module path: {module!r}")
    return modules


def verify_source_stamp(source_root: Path, stamp_path: Path) -> tuple[dict[str, Any], str]:
    raw = read_regular(stamp_path.parent, stamp_path.name, 16 * 1024)
    stamp_value = stamp.parse_stamp(raw)
    build_id = digest(raw)
    current_sha = stamp.check_clean_checkout(source_root)
    if stamp_value["git_sha"] != current_sha:
        fail("stamp source revision differs from the clean package checkout")
    if digest(read_regular(source_root, "Cargo.lock")) != stamp_value["cargo_lock_sha256"]:
        fail("stamp Cargo.lock digest differs from the package checkout")
    return stamp_value, build_id


def ensure_bootstrap_template(source: bytes) -> None:
    if source.count(PLACEHOLDER) != 1:
        fail("bootstrap must contain exactly one __CONMAN_BROWSER_BUILD_ID__ token")


def ensure_substituted_bootstrap(source: bytes, build_id: str) -> None:
    if not BUILD_ID_RE.fullmatch(build_id) or PLACEHOLDER in source:
        fail("packaged bootstrap has an invalid or unresolved build identity")
    expected = f'const EXPECTED_BUILD_ID = "{build_id}";'.encode("ascii")
    if source.count(expected) != 1:
        fail("packaged bootstrap identity is invalid")


def ensure_auth_protocol_contract(source: bytes) -> None:
    if (source.count(AUTH_WIRE_SCHEMA) != 1 or
            source.count(AUTH_WIRE_SCHEMA_CHECK) != 1):
        fail(f"auth protocol startup schema must be exactly {stamp.WIRE_SCHEMA}")
    if source.count(AUTH_MANIFEST_CAP) != 1:
        fail(f"auth protocol manifest digest bound must be exactly {MAX_PUBLIC_DIGESTS}")


def expected_mime(route: str) -> str:
    if route in MIME_BY_ROUTE:
        return MIME_BY_ROUTE[route]
    if route.startswith("/assets/pkg/snippets/"):
        return "text/javascript; charset=utf-8"
    fail(f"route has no explicit MIME mapping: {route}")


def expected_route_file(route: str) -> str:
    if route == "/":
        return "assets/index.html"
    return route.lstrip("/")


def build_manifest(build_id: str, assets: list[dict[str, str]], gateway_digest: str) -> dict[str, Any]:
    hashes = sorted([gateway_digest, *(item["sha256"] for item in assets)])
    if len(hashes) > MAX_PUBLIC_DIGESTS:
        fail("public asset digest vector exceeds 513 entries")
    value = {"build_id": build_id, "schema": stamp.WIRE_SCHEMA, "asset_hashes": hashes}
    body = canonical_json(value)
    if len(body) > MAX_PUBLIC_MANIFEST_BYTES:
        fail("public manifest exceeds 64 KiB")
    return value


def create_index(build_id: str, gateway_digest: str, assets: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "format": PRIVATE_INDEX_FORMAT,
        "build_id": build_id,
        "schema": PRIVATE_INDEX_SCHEMA,
        "gateway": {"file": GATEWAY_REL, "sha256": gateway_digest},
        "assets": assets,
    }


def add_package_file(staging: Path, relative: str, data: bytes, aggregate: list[int], *, binary: bool = False) -> str:
    if len(data) > MAX_FILE_BYTES:
        fail(f"package member exceeds the 64 MiB per-file cap: {relative}")
    aggregate[0] += len(data)
    if aggregate[0] > MAX_PACKAGE_BYTES:
        fail("runtime package exceeds the 128 MiB aggregate cap")
    write_new_file(staging, relative, data, mode=0o755 if binary else 0o644)
    return digest(data)


def reject_embedded_build_paths(
    payloads: dict[str, bytes],
    roots: Iterable[str | Path],
) -> None:
    """Reject packaged binaries or generated runtime assets containing builder paths."""
    needles: list[bytes] = []
    seen: set[str] = set()
    for raw in roots:
        raw_text = os.fspath(raw)
        if not raw_text:
            continue
        normalized = str(Path(raw_text)).rstrip("/\\")
        if (
            not normalized
            or len(normalized) < 8
            or normalized == "/build"
            or normalized.startswith("/build/")
        ):
            continue
        if normalized in seen:
            continue
        seen.add(normalized)
        needles.append(normalized.encode("utf-8"))
        needles.append(normalized.encode("utf-16-le"))

    for artifact, content in payloads.items():
        for needle in needles:
            if needle in content:
                fail(f"packaged artifact contains an embedded build path: {artifact}")


def assemble(args: argparse.Namespace) -> None:
    source_root = Path(args.source_root).resolve(strict=True)
    stamp_value, build_id = verify_source_stamp(source_root, Path(args.stamp).resolve(strict=True))
    del stamp_value
    staging = assert_external_directory(source_root, Path(args.staging))
    if staging.exists() or staging.is_symlink():
        fail("staging path must not exist; use a fresh package directory")
    generated_root = Path(args.wasm_bindgen_dir)
    generated_inventory = regular_tree_inventory(generated_root, generated=True)
    generated_files = set(generated_inventory)
    ignored_generated = {name for name in generated_files if name.endswith(".d.ts") or name.endswith(".map")}
    runtime_generated = generated_files - ignored_generated
    source_assets = source_root / "crates/conman-web/assets"
    bootstrap_template = read_regular(source_assets, "bootstrap.js")
    ensure_bootstrap_template(bootstrap_template)
    bootstrap = bootstrap_template.replace(PLACEHOLDER, build_id.encode("ascii"))
    ensure_substituted_bootstrap(bootstrap, build_id)
    static_sizes = [
        regular_file_size(source_assets, "index.html"),
        len(bootstrap),
        regular_file_size(source_assets, "bootstrap.css"),
        regular_file_size(source_assets, "auth-protocol.mjs"),
    ]
    gateway_source = Path(args.gateway_binary)
    gateway_source_root = gateway_source.parent
    gateway_source_rel = gateway_source.name
    gateway_size = regular_file_size(gateway_source_root, gateway_source_rel)
    preflight_input_budget(generated_inventory, static_sizes, gateway_size)
    auth_protocol = read_regular(source_assets, "auth-protocol.mjs")
    ensure_auth_protocol_contract(auth_protocol)
    generated_modules = run_module_scanner(generated_root, SCANNER)
    expected_generated = set(generated_modules) | {"conman_web_bg.wasm"}
    if runtime_generated != expected_generated:
        extra = sorted(runtime_generated - expected_generated)
        missing = sorted(expected_generated - runtime_generated)
        fail(f"generated outputs do not exactly match the module graph (extra={extra}, missing={missing})")

    source_index = read_regular(source_assets, "index.html")
    bootstrap_css = read_regular(source_assets, "bootstrap.css")
    gateway_bytes = read_regular(gateway_source_root, gateway_source_rel)
    generated_bytes = {relative: read_regular(generated_root, relative) for relative in sorted(expected_generated)}
    generated_root_resolved = generated_root.resolve(strict=True)
    artifact_payloads = {
        GATEWAY_REL: gateway_bytes,
        **{f"assets/pkg/{relative}": data for relative, data in generated_bytes.items()},
    }
    forbidden_roots: list[str | Path] = list(
        dict.fromkeys(
            [
                source_root,
                gateway_source_root,
                gateway_source_root.resolve(strict=False),
                generated_root_resolved,
                os.environ.get("HOME", ""),
                os.environ.get("USERPROFILE", ""),
                os.environ.get("CARGO_HOME", ""),
                os.environ.get("GITHUB_WORKSPACE", ""),
                os.environ.get("RUNNER_TEMP", ""),
                *(getattr(args, "forbid_path", None) or []),
            ]
        )
    )
    reject_embedded_build_paths(artifact_payloads, forbidden_roots)

    output_parent = staging.parent
    output_parent.mkdir(parents=True, exist_ok=True)
    staging.mkdir(mode=0o755)
    aggregate = [0]
    records: list[dict[str, str]] = []

    def add(route: str, package_file: str, data: bytes) -> None:
        if not valid_route(route):
            fail(f"assembled route violates gateway policy: {route}")
        if len(records) >= MAX_ASSETS:
            fail("assembled route table exceeds the 512 asset cap")
        sha = add_package_file(staging, package_file, data, aggregate)
        records.append({
            "route": route,
            "file": package_file,
            "sha256": sha,
            "mime": expected_mime(route),
            "encoding": "identity",
        })

    try:
        add("/", "assets/index.html", source_index)
        add("/assets/bootstrap.js", "assets/bootstrap.js", bootstrap)
        add("/assets/bootstrap.css", "assets/bootstrap.css", bootstrap_css)
        add("/assets/auth-protocol.mjs", "assets/auth-protocol.mjs", auth_protocol)
        for relative in generated_modules:
            route = "/assets/pkg/" + relative
            package_file = route.lstrip("/")
            add(route, package_file, generated_bytes[relative])
        add("/assets/pkg/conman_web_bg.wasm", "assets/pkg/conman_web_bg.wasm", generated_bytes["conman_web_bg.wasm"])
        records.sort(key=lambda item: item["route"].encode("ascii"))
        if len({item["route"] for item in records}) != len(records):
            fail("assembled route list contains duplicates")
        gateway_digest = add_package_file(staging, GATEWAY_REL, gateway_bytes, aggregate, binary=True)
        private_index = create_index(build_id, gateway_digest, records)
        index_bytes = canonical_json(private_index)
        if len(index_bytes) > MAX_PRIVATE_INDEX_BYTES:
            fail("private package index exceeds 128 KiB")
        public = build_manifest(build_id, records, gateway_digest)
        public_bytes = canonical_json(public)
        write_new_file(staging, INDEX_REL, index_bytes)
        write_new_file(staging, PUBLIC_REL, public_bytes)
        verify_package(staging, scanner=SCANNER)
    except BaseException:
        # Only remove the fresh output directory created by this invocation.
        import shutil
        shutil.rmtree(staging, ignore_errors=True)
        raise
    print(f"assembled package {staging}")
    print(f"build_id={build_id}")
    print(f"routes={len(records)} bytes={aggregate[0]}")


def validate_index(value: Any) -> tuple[str, dict[str, str], str, str]:
    if not isinstance(value, dict) or set(value) != PRIVATE_INDEX_FIELDS:
        fail("private package index has an unsupported field set")
    if (
        type(value["format"]) is not int
        or value["format"] != PRIVATE_INDEX_FORMAT
        or type(value["schema"]) is not int
        or value["schema"] != PRIVATE_INDEX_SCHEMA
    ):
        fail("private package index format and schema must match the supported private index versions")
    build_id = value["build_id"]
    if not isinstance(build_id, str) or not BUILD_ID_RE.fullmatch(build_id):
        fail("private package index has an invalid build ID")
    gateway = value["gateway"]
    if not isinstance(gateway, dict) or set(gateway) != PRIVATE_GATEWAY_FIELDS:
        fail("private gateway record has an unsupported field set")
    if gateway["file"] != GATEWAY_REL or not valid_rel_file(gateway["file"]):
        fail("private gateway file path is invalid")
    if not isinstance(gateway["sha256"], str) or not BUILD_ID_RE.fullmatch(gateway["sha256"]):
        fail("private gateway digest is invalid")
    assets = value["assets"]
    if not isinstance(assets, list) or not 1 <= len(assets) <= MAX_ASSETS:
        fail("private asset list must contain 1–512 routes")
    routes: list[str] = []
    route_files: set[str] = set()
    records: list[dict[str, str]] = []
    for item in assets:
        if not isinstance(item, dict) or set(item) != PRIVATE_ASSET_FIELDS:
            fail("private asset record has an unsupported field set")
        route, relative = item["route"], item["file"]
        if not valid_route(route) or not valid_rel_file(relative):
            fail("private asset route or file path is invalid")
        if relative != expected_route_file(route):
            fail("private asset route-to-file mapping is not the frozen route mapping")
        if relative in route_files:
            fail("private asset index maps multiple routes to one file")
        route_files.add(relative)
        routes.append(route)
        if not isinstance(item["sha256"], str) or not BUILD_ID_RE.fullmatch(item["sha256"]):
            fail("private asset digest is invalid")
        if item["mime"] != expected_mime(route) or item["encoding"] != "identity":
            fail("private asset MIME or encoding differs from the explicit route policy")
        records.append({key: item[key] for key in ("route", "file", "sha256", "mime", "encoding")})
    if routes != sorted(routes, key=lambda route: route.encode("ascii")) or len(set(routes)) != len(routes):
        fail("private asset routes must be unique and sorted by ASCII bytes")
    return build_id, {item["route"]: item["file"] for item in records}, gateway["file"], gateway["sha256"]


def read_index(root: Path) -> tuple[dict[str, Any], bytes]:
    raw = read_regular(root, INDEX_REL, MAX_PRIVATE_INDEX_BYTES)
    value = parse_json(raw, "private package index")
    validate_index(value)
    return value, raw


def read_public(root: Path) -> tuple[dict[str, Any], bytes]:
    raw = read_regular(root, PUBLIC_REL, MAX_PUBLIC_MANIFEST_BYTES)
    value = parse_json(raw, "public manifest")
    if not isinstance(value, dict) or set(value) != PUBLIC_FIELDS:
        fail("public manifest contains fields outside AssetManifestDto")
    if not isinstance(value["build_id"], str) or not BUILD_ID_RE.fullmatch(value["build_id"]):
        fail("public manifest build ID is invalid")
    if type(value["schema"]) is not int or value["schema"] != stamp.WIRE_SCHEMA:
        fail(f"public manifest schema must be integer {stamp.WIRE_SCHEMA}")
    hashes = value["asset_hashes"]
    if not isinstance(hashes, list) or not 1 <= len(hashes) <= MAX_PUBLIC_DIGESTS:
        fail("public manifest digest vector must contain 1–513 entries")
    if any(not isinstance(item, str) or not BUILD_ID_RE.fullmatch(item) for item in hashes):
        fail("public manifest contains a malformed SHA-256 value")
    if hashes != sorted(hashes):
        fail("public manifest digest vector must be lexicographically sorted")
    return value, raw


def actual_package_files(root: Path) -> set[str]:
    return regular_tree_files(root)


def verify_package(package_root: Path, *, scanner: Path) -> tuple[dict[str, Any], bytes]:
    try:
        root_stat = os.lstat(package_root)
    except OSError as exc:
        fail(f"package root is unavailable: {exc}")
    if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
        fail("package root must be a real directory")
    root = package_root.resolve(strict=True)
    index, _ = read_index(root)
    public, public_bytes = read_public(root)
    build_id, route_files, gateway_file, gateway_hash = validate_index(index)
    if not MIME_BY_ROUTE.keys() <= route_files.keys():
        fail("package is missing required browser routes")
    if public["build_id"] != build_id:
        fail("public and private build IDs differ")
    actual_files = actual_package_files(root)
    expected_files = set(route_files.values()) | {gateway_file, INDEX_REL, PUBLIC_REL}
    if actual_files != expected_files:
        fail(f"package files do not exactly match the finite index (extra={sorted(actual_files-expected_files)}, missing={sorted(expected_files-actual_files)})")

    total = 0
    for relative, expected_hash in [(gateway_file, gateway_hash), *[(item["file"], item["sha256"]) for item in index["assets"]]]:
        content = read_regular(root, relative)
        total += len(content)
        if digest(content) != expected_hash:
            fail(f"package bytes do not match their index digest: {relative}")
    if total > MAX_PACKAGE_BYTES:
        fail("runtime package exceeds the 128 MiB aggregate cap")

    generated_root = root / "assets/pkg"
    modules = run_module_scanner(generated_root, scanner)
    graph_routes = {"/assets/pkg/" + module for module in modules} | {"/assets/pkg/conman_web_bg.wasm"}
    indexed_routes = {route for route in route_files if route.startswith("/assets/pkg/")}
    if graph_routes != indexed_routes:
        fail("private route set differs from the complete generated JavaScript import graph")
    generated_files = regular_tree_files(generated_root)
    if generated_files != set(modules) | {"conman_web_bg.wasm"}:
        fail("packaged generated output contains an unindexed or missing runtime file")

    bootstrap = read_regular(root, route_files["/assets/bootstrap.js"])
    ensure_substituted_bootstrap(bootstrap, build_id)
    auth_protocol = read_regular(root, route_files["/assets/auth-protocol.mjs"])
    ensure_auth_protocol_contract(auth_protocol)
    expected_public = build_manifest(build_id, index["assets"], gateway_hash)
    expected_public_bytes = canonical_json(expected_public)
    if public != expected_public or public_bytes != expected_public_bytes:
        fail("public manifest is not the exact deterministic projection of the private package index")
    return public, public_bytes


def command_assemble(args: argparse.Namespace) -> None:
    assemble(args)


def command_verify(args: argparse.Namespace) -> None:
    public, body = verify_package(Path(args.package_root), scanner=SCANNER)
    print(f"verified package {Path(args.package_root).resolve()}")
    print(f"build_id={public['build_id']}")
    print(f"routes={len(public['asset_hashes']) - 1} public_digests={len(public['asset_hashes'])} public_bytes={len(body)}")


def command_public_manifest(args: argparse.Namespace) -> None:
    public, body = verify_package(Path(args.package_root), scanner=SCANNER)
    requested_output = Path(args.output).absolute()
    output = requested_output.parent.resolve(strict=False) / requested_output.name
    package = Path(args.package_root).resolve(strict=True)
    try:
        output.relative_to(package)
    except ValueError:
        pass
    else:
        fail("public manifest output must be outside the private package directory")
    stamp.atomic_write(output, body)
    print(f"wrote public manifest {output} for {public['build_id']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    assemble_parser = subs.add_parser("assemble", help="assemble a fresh finite package from release outputs")
    assemble_parser.add_argument("--source-root", required=True)
    assemble_parser.add_argument("--stamp", required=True)
    assemble_parser.add_argument("--gateway-binary", required=True)
    assemble_parser.add_argument("--wasm-bindgen-dir", required=True)
    assemble_parser.add_argument("--staging", required=True)
    assemble_parser.add_argument(
        "--forbid-path",
        action="append",
        default=[],
        help="additional builder-specific path prefix forbidden in packaged binaries/WASM/JS",
    )
    assemble_parser.set_defaults(func=command_assemble)
    verify_parser = subs.add_parser("verify", help="verify private index, all package bytes, and public manifest")
    verify_parser.add_argument("--package-root", required=True)
    verify_parser.set_defaults(func=command_verify)
    public_parser = subs.add_parser("public-manifest", help="write only the frozen public WIRE2 projection")
    public_parser.add_argument("--package-root", required=True)
    public_parser.add_argument("--output", required=True)
    public_parser.set_defaults(func=command_public_manifest)
    args = parser.parse_args()
    try:
        args.func(args)
    except (PackageError, stamp.StampError, OSError, UnicodeError, subprocess.SubprocessError) as exc:
        print(f"package: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
