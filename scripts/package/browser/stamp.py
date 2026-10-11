#!/usr/bin/env python3
"""Create or verify the frozen P13.5 source build stamp."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any

FORMAT = 1
WIRE_SCHEMA = 2
NATIVE_TARGET = "x86_64-unknown-linux-gnu"
WASM_TARGET = "wasm32-unknown-unknown"
PROFILE = "release"
RUST_VERSION = "1.96.0"
ZIG_VERSION = "0.15.2"
WASM_BINDGEN_VERSION = "0.2.126"
GHOSTTY_COMMIT = "fdbf9ff3a31d7531b691cb49c98fc465a1a503a0"
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
GIT_SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
STAMP_FIELDS = {
    "format",
    "wire_schema",
    "git_sha",
    "cargo_lock_sha256",
    "rustc_verbose",
    "zig_version",
    "wasm_bindgen_version",
    "native_target",
    "wasm_target",
    "profile",
    "native_features",
    "wasm_features",
}


class StampError(Exception):
    pass


def fail(message: str) -> None:
    raise StampError(message)


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")


def reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def parse_stamp(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=reject_duplicate_fields)
    except (UnicodeError, json.JSONDecodeError) as exc:
        fail(f"stamp JSON is malformed: {exc}")
    if not isinstance(value, dict) or set(value) != STAMP_FIELDS:
        fail("stamp has an unsupported field set")
    if canonical_json(value) != raw:
        fail("stamp is not canonical sorted compact JSON with one terminal LF")
    if type(value["format"]) is not int or value["format"] != FORMAT:
        fail("unsupported stamp format")
    if type(value["wire_schema"]) is not int or value["wire_schema"] != WIRE_SCHEMA:
        fail("unsupported wire schema")
    if not isinstance(value["git_sha"], str) or not GIT_SHA_RE.fullmatch(value["git_sha"]):
        fail("git_sha must be a full lowercase 40-character commit ID")
    if not isinstance(value["cargo_lock_sha256"], str) or not DIGEST_RE.fullmatch(value["cargo_lock_sha256"]):
        fail("cargo_lock_sha256 must be lowercase SHA-256")
    rustc_verbose = value["rustc_verbose"]
    if not isinstance(rustc_verbose, str) or not rustc_verbose.endswith("\n") or rustc_verbose.endswith("\n\n"):
        fail("rustc_verbose must preserve exactly one terminal LF")
    if f"release: {RUST_VERSION}\n" not in rustc_verbose or f"host: {NATIVE_TARGET}\n" not in rustc_verbose:
        fail("rustc_verbose does not identify the frozen Rust version and native target")
    for key, expected in (
        ("zig_version", ZIG_VERSION),
        ("wasm_bindgen_version", WASM_BINDGEN_VERSION),
        ("native_target", NATIVE_TARGET),
        ("wasm_target", WASM_TARGET),
        ("profile", PROFILE),
    ):
        if value[key] != expected:
            fail(f"{key} must be {expected}")
    for key in ("native_features", "wasm_features"):
        features = value[key]
        if not isinstance(features, list) or any(not isinstance(item, str) or not item for item in features):
            fail(f"{key} must be an array of nonempty strings")
        if features != sorted(set(features)):
            fail(f"{key} must be sorted and unique")
        if features:
            fail(f"{key} must be empty for the frozen initial graph")
    return value


def parse_json_no_duplicates(raw: bytes, what: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=reject_duplicate_fields)
    except (UnicodeError, json.JSONDecodeError) as exc:
        fail(f"{what} JSON is malformed: {exc}")


def run(argv: list[str], *, cwd: Path | None = None) -> bytes:
    try:
        result = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    except OSError as exc:
        fail(f"cannot execute required tool {argv[0]}: {exc}")
    if result.returncode != 0:
        fail(f"required tool failed ({argv[0]}): {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def check_clean_checkout(root: Path) -> str:
    root = root.resolve(strict=True)
    top = Path(run(["git", "-C", str(root), "rev-parse", "--show-toplevel"]).decode().strip()).resolve(strict=True)
    if top != root:
        fail("source root must be the Git checkout root")
    git_sha = run(["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{commit}"]).decode("ascii").strip()
    if not GIT_SHA_RE.fullmatch(git_sha):
        fail("Git did not return a full lowercase commit ID")
    status = run(["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=all", "--ignored=no"])
    if status:
        fail("source checkout is not clean; commit or remove changed/untracked build inputs")
    return git_sha


def check_override_environment() -> None:
    exact_forbidden = {
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_INCREMENTAL",
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTDOC",
        "RUSTDOCFLAGS",
        "CC",
        "CXX",
        "AR",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "LIBGHOSTTY_VT_SYS_OPTIMIZE",
        "LIBGHOSTTY_VT_SYS_CPU",
        "GHOSTTY_ZIG_SYSTEM_DIR",
    }
    offenders = sorted(name for name in exact_forbidden if name in os.environ)
    offenders.extend(sorted(name for name in os.environ if name.startswith("CARGO_PROFILE_") or name.startswith("CARGO_FEATURE_")))
    if offenders:
        fail("unsupported build override environment variables: " + ", ".join(sorted(set(offenders))))


def check_cargo_configs(root: Path) -> None:
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    configs = [
        (root / ".cargo/config", True),
        (root / ".cargo/config.toml", True),
        (cargo_home / "config", False),
        (cargo_home / "config.toml", False),
    ]
    seen: set[Path] = set()
    for path, tracked in configs:
        if path in seen or not path.is_file():
            continue
        if path.is_symlink():
            fail(f"Cargo config must not be a symlink: {path}")
        seen.add(path)
        try:
            config = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
            fail(f"Cargo config is unreadable: {path}: {exc}")
        if not tracked and config:
            build = config.get("build")
            if (
                set(config) == {"build"}
                and isinstance(build, dict)
                and set(build) == {"build-dir"}
                and isinstance(build["build-dir"], str)
                and bool(build["build-dir"].strip())
            ):
                # Cargo's build-dir only relocates intermediate artifacts. The
                # package build separately pins final artifacts with
                # CARGO_TARGET_DIR; reject every other user config setting.
                continue
        forbidden_top = set(config) - ({"env"} if tracked else set())
        if forbidden_top:
            fail(f"Cargo config contains unstamped settings: {path}")
        if "env" in config:
            env_config = config["env"]
            if not isinstance(env_config, dict):
                fail(f"Cargo config env section is invalid: {path}")
            if tracked:
                if set(env_config) != {"LIBGHOSTTY_VT_SYS_OPTIMIZE"}:
                    fail("workspace Cargo env settings differ from the frozen baseline")
                raw_opt = env_config["LIBGHOSTTY_VT_SYS_OPTIMIZE"]
                opt, *extra = raw_opt if isinstance(raw_opt, list) else (raw_opt,)
                if opt != "ReleaseSafe" or extra:
                    fail("workspace Ghostty optimization override differs from the frozen baseline")
            elif env_config:
                fail(f"user Cargo config sets build environment overrides: {path}")


def check_ghostty_source(source: Path) -> None:
    source = source.resolve(strict=True)
    if not source.is_dir():
        fail("Ghostty source path must be a directory")
    head = run(["git", "-C", str(source), "rev-parse", "--verify", "HEAD^{commit}"]).decode("ascii").strip()
    if head != GHOSTTY_COMMIT:
        fail("Ghostty source checkout is not at the frozen commit")
    status = run(["git", "-C", str(source), "status", "--porcelain=v1", "--untracked-files=all", "--ignored=no"])
    if status:
        fail("Ghostty source checkout is not clean")


def check_vendor_pin(root: Path) -> None:
    build_script = root / "vendor/libghostty-vt-sys/build.rs"
    try:
        text = build_script.read_text(encoding="utf-8")
    except OSError as exc:
        fail(f"cannot read vendored Ghostty pin: {exc}")
    pin = re.search(r'const\s+GHOSTTY_COMMIT:\s*&str\s*=\s*"([0-9a-f]{40})";', text)
    if not pin or pin.group(1) != GHOSTTY_COMMIT:
        fail("vendored libghostty-vt-sys Ghostty pin differs from the frozen commit")


def query_tool(path: Path, argument: str) -> str:
    if not path.is_file() or not os.access(path, os.X_OK):
        fail(f"required tool is not an executable file: {path}")
    return run([str(path), argument]).decode("utf-8", errors="strict").strip()


def create_stamp(root: Path, ghostty: Path, zig: Path, wasm_bindgen: Path) -> tuple[dict[str, Any], bytes, str]:
    root = root.resolve(strict=True)
    check_override_environment()
    check_cargo_configs(root)
    git_sha = check_clean_checkout(root)
    check_vendor_pin(root)
    check_ghostty_source(ghostty)
    rustc_verbose = run(["rustc", "-Vv"], cwd=root).decode("utf-8", errors="strict")
    if not rustc_verbose.endswith("\n") or rustc_verbose.endswith("\n\n"):
        fail("rustc -Vv output must have exactly one terminal LF")
    if f"release: {RUST_VERSION}\n" not in rustc_verbose or f"host: {NATIVE_TARGET}\n" not in rustc_verbose:
        fail("rustc toolchain differs from the frozen release toolchain")
    zig_version = query_tool(zig, "version")
    if zig_version != ZIG_VERSION:
        fail("Zig toolchain differs from the frozen release toolchain")
    wasm_version_output = query_tool(wasm_bindgen, "--version")
    match = re.fullmatch(r"wasm-bindgen\s+(\S+)", wasm_version_output)
    if not match or match.group(1) != WASM_BINDGEN_VERSION:
        fail("wasm-bindgen CLI differs from the frozen release toolchain")
    cargo_lock = root / "Cargo.lock"
    if not cargo_lock.is_file() or cargo_lock.is_symlink():
        fail("Cargo.lock must be a regular tracked file")
    lock_bytes = cargo_lock.read_bytes()
    stamp = {
        "format": FORMAT,
        "wire_schema": WIRE_SCHEMA,
        "git_sha": git_sha,
        "cargo_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(),
        "rustc_verbose": rustc_verbose,
        "zig_version": zig_version,
        "wasm_bindgen_version": match.group(1),
        "native_target": NATIVE_TARGET,
        "wasm_target": WASM_TARGET,
        "profile": PROFILE,
        "native_features": [],
        "wasm_features": [],
    }
    encoded = canonical_json(stamp)
    parse_stamp(encoded)
    build_id = hashlib.sha256(encoded).hexdigest()
    return stamp, encoded, build_id


def atomic_write(path: Path, data: bytes) -> None:
    path = path.absolute()
    path = path.parent.resolve(strict=False) / path.name
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and (path.is_symlink() or not path.is_file()):
        fail("stamp output must be a regular file or a nonexistent path")
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with tmp.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def command_create(args: argparse.Namespace) -> None:
    root = Path(args.source_root).resolve(strict=True)
    requested_output = Path(args.output).absolute()
    output = requested_output.parent.resolve(strict=False) / requested_output.name
    try:
        output.relative_to(root)
    except ValueError:
        pass
    else:
        fail("stamp output must be outside the source checkout")
    _, encoded, build_id = create_stamp(root, Path(args.ghostty_source), Path(args.zig), Path(args.wasm_bindgen))
    atomic_write(output, encoded)
    print(build_id)


def command_verify(args: argparse.Namespace) -> None:
    path = Path(args.stamp)
    if path.is_symlink() or not path.is_file():
        fail("stamp input must be a regular file")
    raw = path.read_bytes()
    stamp = parse_stamp(raw)
    build_id = hashlib.sha256(raw).hexdigest()
    if args.source_root:
        root = Path(args.source_root).resolve(strict=True)
        current_sha = check_clean_checkout(root)
        if stamp["git_sha"] != current_sha:
            fail("stamp source identity does not match this clean checkout")
        if hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest() != stamp["cargo_lock_sha256"]:
            fail("stamp lockfile digest does not match this checkout")
    print(build_id)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="preflight frozen inputs and write one deterministic stamp")
    create.add_argument("--source-root", required=True)
    create.add_argument("--ghostty-source", required=True)
    create.add_argument("--zig", required=True)
    create.add_argument("--wasm-bindgen", required=True)
    create.add_argument("--output", required=True, help="stamp path outside the source checkout")
    create.set_defaults(func=command_create)
    verify = sub.add_parser("verify", help="validate stamp shape/canonical bytes and print its SHA-256 build ID")
    verify.add_argument("--stamp", required=True)
    verify.add_argument("--source-root")
    verify.set_defaults(func=command_verify)
    args = parser.parse_args()
    try:
        args.func(args)
    except (StampError, OSError, UnicodeError, subprocess.SubprocessError) as exc:
        print(f"stamp: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
