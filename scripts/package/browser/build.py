#!/usr/bin/env python3
"""Build both browser package components from one verified source stamp."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

import stamp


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
    _, encoded, build_id = stamp.create_stamp(root, ghostty, zig, bindgen)
    output.mkdir(mode=0o700)
    stamp_path = output / "browser-build-stamp.json"
    stamp.atomic_write(stamp_path, encoded)
    temporary = output / "tmp"
    temporary.mkdir(mode=0o700)
    environment = os.environ.copy()
    environment.update({
        "CONMAN_BROWSER_BUILD_ID": build_id,
        "GHOSTTY_SOURCE_DIR": str(ghostty),
        "CARGO_TARGET_DIR": str(target),
        "TMPDIR": str(temporary),
        "PATH": str(zig.parent) + os.pathsep + environment.get("PATH", ""),
    })

    def run(command: list[str]) -> None:
        subprocess.run(command, cwd=root, env=environment, check=True)

    run(["cargo", "build", "--locked", "--release", "--target", stamp.NATIVE_TARGET,
         "-p", "conman-gateway", "--bin", "conman-gateway"])
    run(["cargo", "rustc", "--locked", "--release", "--target", stamp.WASM_TARGET,
         "-p", "conman-web", "--lib", "--crate-type", "cdylib"])
    generated = output / "generated"
    run([str(bindgen), "--target", "web", "--out-dir", str(generated),
         "--out-name", "conman_web",
         str(target / stamp.WASM_TARGET / "release/conman_web.wasm")])
    tools = root / "scripts/package/browser"
    # Recheck source and lock identity after compilation, before assembling.
    run([sys.executable, str(tools / "stamp.py"), "verify", "--stamp", str(stamp_path),
         "--source-root", str(root)])
    package = output / "package"
    run([sys.executable, str(tools / "package_tools.py"), "assemble",
         "--source-root", str(root), "--stamp", str(stamp_path),
         "--gateway-binary", str(target / stamp.NATIVE_TARGET / "release/conman-gateway"),
         "--wasm-bindgen-dir", str(generated), "--staging", str(package)])
    run([sys.executable, str(tools / "package_tools.py"), "verify",
         "--package-root", str(package)])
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
    args = parser.parse_args()
    try:
        build(args)
    except (stamp.StampError, OSError, subprocess.SubprocessError) as error:
        print(f"browser build: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
