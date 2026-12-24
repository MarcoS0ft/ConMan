#!/usr/bin/env python3
"""Build both browser package components from one verified source stamp."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tomllib

import stamp

ZIG_NEUTRAL_CACHE_ROOT = "/tmp/conman-zig-cache"
FORBIDDEN_PATH_CHARS = ("\x1f", "\x00", "\r", "\n")
GATEWAY_TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")


def user_cargo_build_dir_prefix(cargo_home: Path) -> str | None:
    """Extract the static path prefix from user Cargo [build].build-dir, if set."""
    for filename in ("config", "config.toml"):
        config_path = cargo_home / filename
        if not config_path.is_file() or config_path.is_symlink():
            continue
        try:
            data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, tomllib.TOMLDecodeError):
            continue
        build_section = data.get("build")
        if not isinstance(build_section, dict):
            continue
        raw = build_section.get("build-dir")
        if not isinstance(raw, str):
            continue
        static_prefix = raw.strip().split("{", 1)[0].rstrip("/\\")
        if not static_prefix or static_prefix == "/":
            continue
        resolved = str(Path(static_prefix).expanduser().resolve(strict=False)).rstrip("/\\")
        if resolved and resolved != "/":
            return resolved
    return None


def _normalize_remap_source(raw: Path | str, label: str) -> str:
    raw_text = os.fspath(raw)
    if any(char in raw_text for char in FORBIDDEN_PATH_CHARS):
        raise stamp.StampError(f"remap source for {label} contains a forbidden control character")
    normalized = raw_text.rstrip("/")
    if not normalized or normalized == "/" or not Path(normalized).is_absolute():
        raise stamp.StampError(f"remap source for {label} must be a non-root absolute path")
    return normalized


def build_cargo_encoded_rustflags(
    *,
    root: Path | str,
    ghostty: Path | str,
    target: Path | str,
    output: Path | str,
    home: Path | str | None,
    cargo_home: Path | str,
    user_build_dir: Path | str | None = None,
) -> str:
    """Build deterministic CARGO_ENCODED_RUSTFLAGS with parent-before-child ordering."""
    candidates: list[tuple[Path | str | None, str, bool]] = [
        (root, "/build/conman", True),
        (ghostty, "/build/ghostty", True),
        (target, "/build/target", True),
        (output, "/build/out", True),
        (cargo_home, "/build/cargo", True),
        (user_build_dir, "/build/cargo-build", False),
        (home, "/build/home", False),
    ]
    deduped: dict[str, str] = {}
    for raw_src, dst, required in candidates:
        if raw_src is None:
            if required:
                raise stamp.StampError(f"remap source for {dst} is required")
            continue
        src = _normalize_remap_source(raw_src, dst)
        deduped.setdefault(src, dst)
    ordered = sorted(
        deduped.items(),
        key=lambda item: (len(Path(item[0]).parts), len(item[0]), item[0]),
    )
    return "\x1f".join(f"--remap-path-prefix={src}={dst}" for src, dst in ordered)


def build(args: argparse.Namespace) -> None:
    root = Path(args.source_root).resolve(strict=True)
    output = Path(args.output).absolute()
    output = output.parent.resolve(strict=True) / output.name
    try:
        output.relative_to(root)
    except ValueError:
        pass
    else:
        raise stamp.StampError("build output must be outside the source checkout")
    if output.exists() or output.is_symlink():
        raise stamp.StampError("build output must be a fresh directory")
    target = Path(args.cargo_target_dir).resolve(strict=True)
    if not target.is_dir():
        raise stamp.StampError("Cargo target directory must be an existing directory")
    zig = Path(args.zig).resolve(strict=True)
    bindgen = Path(args.wasm_bindgen).resolve(strict=True)
    ghostty = Path(args.ghostty_source).resolve(strict=True)
    gateway_target = getattr(args, "gateway_target", stamp.NATIVE_TARGET)
    if gateway_target not in GATEWAY_TARGETS:
        raise stamp.StampError(f"unsupported gateway target: {gateway_target}")
    # Preflight the frozen stamp FIRST against the caller's clean environment.
    _, encoded, build_id = stamp.create_stamp(root, ghostty, zig, bindgen)

    raw_home = os.environ.get("HOME")
    home = Path(raw_home).resolve(strict=False) if raw_home else None
    raw_cargo_home = os.environ.get("CARGO_HOME")
    cargo_home = (
        Path(raw_cargo_home).resolve(strict=False)
        if raw_cargo_home
        else (Path.home() / ".cargo").resolve(strict=False)
    )
    user_build_dir = user_cargo_build_dir_prefix(cargo_home)
    encoded_rustflags = build_cargo_encoded_rustflags(
        root=root,
        ghostty=ghostty,
        target=target,
        output=output,
        home=home,
        cargo_home=cargo_home,
        user_build_dir=user_build_dir,
    )

    output.mkdir(mode=0o700)
    stamp_path = output / "browser-build-stamp.json"
    stamp.atomic_write(stamp_path, encoded)
    temporary = output / "tmp"
    temporary.mkdir(mode=0o700)

    base_environment = os.environ.copy()
    base_environment.pop("RUSTFLAGS", None)
    base_environment.pop("CARGO_ENCODED_RUSTFLAGS", None)
    base_environment.update({
        "CONMAN_BROWSER_BUILD_ID": build_id,
        "GHOSTTY_SOURCE_DIR": str(ghostty),
        "CARGO_TARGET_DIR": str(target),
        "TMPDIR": str(temporary),
        "PATH": str(zig.parent) + os.pathsep + base_environment.get("PATH", ""),
    })
    cargo_environment = base_environment.copy()
    cargo_environment["CARGO_ENCODED_RUSTFLAGS"] = encoded_rustflags
    cargo_environment["LIBGHOSTTY_VT_SYS_CACHE_ROOT"] = ZIG_NEUTRAL_CACHE_ROOT
    # libz-sys 1.1.33 otherwise dynamically links libz.so.1 when zlib dev headers are present.
    cargo_environment["LIBZ_SYS_STATIC"] = "1"

    def run(command: list[str], *, env: dict[str, str]) -> None:
        subprocess.run(command, cwd=root, env=env, check=True)

    run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "--target",
            gateway_target,
            "-p",
            "conman-gateway",
            "--bin",
            "conman-gateway",
        ],
        env=cargo_environment,
    )
    run(
        [
            "cargo",
            "rustc",
            "--locked",
            "--release",
            "--target",
            stamp.WASM_TARGET,
            "-p",
            "conman-web",
            "--lib",
            "--crate-type",
            "cdylib",
        ],
        env=cargo_environment,
    )
    generated = output / "generated"
    run(
        [
            str(bindgen),
            "--target",
            "web",
            "--out-dir",
            str(generated),
            "--out-name",
            "conman_web",
            str(target / stamp.WASM_TARGET / "release/conman_web.wasm"),
        ],
        env=base_environment,
    )
    tools = root / "scripts/package/browser"
    # Recheck source and lock identity after compilation, before assembling.
    run(
        [
            sys.executable,
            str(tools / "stamp.py"),
            "verify",
            "--stamp",
            str(stamp_path),
            "--source-root",
            str(root),
        ],
        env=base_environment,
    )
    package = output / "package"
    forbid_paths = [
        str(ghostty),
        str(target),
        str(output),
        str(zig.parent),
        str(bindgen.parent),
    ]
    if user_build_dir is not None:
        forbid_paths.append(user_build_dir)
    assemble_command = [
        sys.executable,
        str(tools / "package_tools.py"),
        "assemble",
        "--source-root",
        str(root),
        "--stamp",
        str(stamp_path),
        "--gateway-binary",
        str(target / gateway_target / "release/conman-gateway"),
        "--wasm-bindgen-dir",
        str(generated),
        "--staging",
        str(package),
    ]
    for forbid_path in forbid_paths:
        assemble_command.extend(["--forbid-path", forbid_path])
    run(assemble_command, env=base_environment)
    run(
        [
            sys.executable,
            str(tools / "package_tools.py"),
            "verify",
            "--package-root",
            str(package),
        ],
        env=base_environment,
    )
    print(f"verified package: {package}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--ghostty-source", required=True)
    parser.add_argument("--zig", required=True)
    parser.add_argument("--wasm-bindgen", required=True)
    parser.add_argument("--output", required=True, help="fresh external build directory")
    parser.add_argument(
        "--cargo-target-dir",
        required=True,
        help="existing Cargo target directory shared with the workspace build cache",
    )
    parser.add_argument(
        "--gateway-target",
        default=stamp.NATIVE_TARGET,
        choices=GATEWAY_TARGETS,
        help="Rust target triple for the gateway binary (WASM is shared across targets)",
    )
    args = parser.parse_args()
    try:
        build(args)
    except (stamp.StampError, OSError, subprocess.SubprocessError) as error:
        print(f"browser build: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
