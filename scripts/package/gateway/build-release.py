#!/usr/bin/env python3
"""Build the ConMan Gateway RPM and standalone web asset archive."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PACKAGE_TOOLS = ROOT / "scripts/package/browser/package_tools.py"


def version_from_workspace() -> str:
    import tomllib
    data = tomllib.loads((ROOT / "Cargo.toml").read_text())
    version = data["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", version):
        raise ValueError("workspace package version is not a supported release version")
    return version


def rpm_version(version: str) -> tuple[str, str]:
    match = re.fullmatch(
        r"([0-9]+\.[0-9]+\.[0-9]+)(?:-([0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?",
        version,
    )
    if not match:
        raise ValueError(f"version cannot be represented in an RPM: {version}")
    prerelease = match.group(2)
    release = f"0.1.{prerelease}" if prerelease else "1"
    return match.group(1), release


def rpmbuild_command(top: Path, spec: Path, arch: str = "x86_64") -> list[str]:
    command = [
        "rpmbuild",
        "--define",
        f"_topdir {top}",
        "--define",
        "_buildhost build.conman.invalid",
    ]
    if arch != "x86_64":
        command.extend(["--target", arch])
    command.extend(["-bb", str(spec)])
    return command


def write_spec(path: Path, version: str, release: str, arch: str = "x86_64") -> None:
    build_arch_line = "BuildArch:      x86_64\n" if arch == "x86_64" else ""
    path.write_text(f"""Name:           conman-gateway
Version:        {version}
Release:        {release}
Summary:        ConMan headless browser gateway and web client
License:        MIT AND Apache-2.0 AND OFL-1.1
{build_arch_line}Requires:       glibc >= 2.36
Requires:       libgcc
Requires:       python3
Requires:       gnome-keyring
Requires:       dbus-daemon
Requires:       shadow-utils
Requires:       util-linux
Requires:       systemd >= 250

%description
Headless ConMan browser gateway, immutable browser runtime, and unattended
GNOME Keyring provisioning helper.

%prep

%build

%global __os_install_post %{{nil}}

%install
install -d %{{buildroot}}/usr/lib/conman-gateway/release
cp -a %{{_sourcedir}}/release/. %{{buildroot}}/usr/lib/conman-gateway/release/
install -Dm0755 %{{_sourcedir}}/conman-gateway-setup %{{buildroot}}/usr/sbin/conman-gateway-setup
install -Dm0755 %{{_sourcedir}}/provision-keyring.py %{{buildroot}}/usr/libexec/conman-gateway/provision-keyring.py
install -Dm0755 %{{_sourcedir}}/headless-launcher %{{buildroot}}/usr/libexec/conman-gateway/headless-launcher
install -Dm0644 %{{_sourcedir}}/conman-gateway.service %{{buildroot}}/usr/lib/systemd/system/conman-gateway.service
install -Dm0644 %{{_sourcedir}}/gateway.toml %{{buildroot}}/usr/share/doc/conman-gateway/gateway.toml
install -Dm0644 %{{_sourcedir}}/gateway-setup.md %{{buildroot}}/usr/share/doc/conman-gateway/gateway-setup.md
install -Dm0644 %{{_sourcedir}}/web-client-integration.md %{{buildroot}}/usr/share/doc/conman-gateway/web-client-integration.md
install -Dm0644 %{{_sourcedir}}/LICENSE-MIT %{{buildroot}}/usr/share/licenses/conman-gateway/LICENSE-MIT
install -Dm0644 %{{_sourcedir}}/LICENSE-APACHE %{{buildroot}}/usr/share/licenses/conman-gateway/LICENSE-APACHE
install -Dm0644 %{{_sourcedir}}/FONT-NOTICE.md %{{buildroot}}/usr/share/licenses/conman-gateway/FONT-NOTICE.md
install -Dm0644 %{{_sourcedir}}/JetBrainsMono-OFL.txt %{{buildroot}}/usr/share/licenses/conman-gateway/JetBrainsMono-OFL.txt
install -Dm0644 %{{_sourcedir}}/SymbolsNerdFont-LICENSE-MIT.txt %{{buildroot}}/usr/share/licenses/conman-gateway/SymbolsNerdFont-LICENSE-MIT.txt

%post
getent passwd conman-gateway >/dev/null || useradd --system --user-group --home-dir /var/lib/conman-gateway --create-home --shell /usr/sbin/nologin conman-gateway
install -d -o root -g root -m 0755 /etc/conman-gateway
install -d -o root -g root -m 0700 /etc/credstore.encrypted
systemctl daemon-reload >/dev/null 2>&1 || :

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now conman-gateway.service >/dev/null 2>&1 || :
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :

%files
%attr(0755,root,root) /usr/sbin/conman-gateway-setup
%attr(0755,root,root) /usr/libexec/conman-gateway/provision-keyring.py
%attr(0755,root,root) /usr/libexec/conman-gateway/headless-launcher
%attr(0644,root,root) /usr/lib/systemd/system/conman-gateway.service
%dir %attr(0755,root,root) /usr/lib/conman-gateway
%dir %attr(0755,root,root) /usr/lib/conman-gateway/release
/usr/lib/conman-gateway/release/*
%doc /usr/share/doc/conman-gateway/gateway.toml
%doc /usr/share/doc/conman-gateway/gateway-setup.md
%doc /usr/share/doc/conman-gateway/web-client-integration.md
%license /usr/share/licenses/conman-gateway/LICENSE-MIT
%license /usr/share/licenses/conman-gateway/LICENSE-APACHE
%license /usr/share/licenses/conman-gateway/FONT-NOTICE.md
%license /usr/share/licenses/conman-gateway/JetBrainsMono-OFL.txt
%license /usr/share/licenses/conman-gateway/SymbolsNerdFont-LICENSE-MIT.txt
""")


def checksum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_tar_tree(root: Path, output: Path) -> None:
    with tarfile.open(output, "w:gz", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if path.is_dir() and not path.is_symlink():
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"web package contains a non-regular file: {relative}")
            info = archive.gettarinfo(str(path), arcname=f"conman-web/{relative.as_posix()}")
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            info.mode = 0o755 if os.access(path, os.X_OK) else 0o644
            with path.open("rb") as stream:
                archive.addfile(info, stream)


def stage_web_client(package: Path, web_stage: Path) -> None:
    import json

    shutil.copy2(package / "assets/index.html", web_stage / "index.html")
    shutil.copytree(package / "assets", web_stage / "assets")
    shutil.copy2(ROOT / "docs/web-client-integration.md", web_stage / "INTEGRATION.md")
    index = json.loads((package / "private/package-index.json").read_text())
    (web_stage / "BUILD-ID").write_text(index["build_id"] + "\n")
    for source, name in (
        (ROOT / "LICENSE-MIT", "LICENSE-MIT"),
        (ROOT / "LICENSE-APACHE", "LICENSE-APACHE"),
        (ROOT / "crates/cm-ui/assets/fonts/NOTICE.md", "FONT-NOTICE.md"),
        (ROOT / "crates/cm-ui/assets/fonts/JetBrainsMono-OFL.txt", "JetBrainsMono-OFL.txt"),
        (ROOT / "crates/cm-ui/assets/fonts/SymbolsNerdFont-LICENSE-MIT.txt", "SymbolsNerdFont-LICENSE-MIT.txt"),
    ):
        shutil.copy2(source, web_stage / name)


def package_list(args: argparse.Namespace) -> list[tuple[str, Path]]:
    import json

    packages: list[tuple[str, Path]] = [(getattr(args, "arch", "x86_64"), Path(args.package).resolve(strict=True))]
    for raw in getattr(args, "extra_package", None) or []:
        arch, separator, path = raw.partition("=")
        if not separator or not path:
            raise ValueError(f"--extra-package must be ARCH=PACKAGE_DIR, got {raw!r}")
        packages.append((arch, Path(path).resolve(strict=True)))
    seen: set[str] = set()
    for arch, package in packages:
        if arch not in {"x86_64", "aarch64"}:
            raise ValueError(f"the gateway RPM architecture must be x86_64 or aarch64, got {arch!r}")
        if arch in seen:
            raise ValueError(f"duplicate gateway RPM architecture: {arch}")
        seen.add(arch)
        subprocess.run([sys.executable, str(PACKAGE_TOOLS), "verify", "--package-root", str(package)], check=True)
    reference = json.loads((packages[0][1] / "private/package-index.json").read_text(encoding="utf-8"))
    for arch, package in packages[1:]:
        index = json.loads((package / "private/package-index.json").read_text(encoding="utf-8"))
        if index.get("build_id") != reference.get("build_id") or index.get("assets") != reference.get("assets"):
            raise RuntimeError(f"gateway package for {arch} does not share the reference web client assets")
    return packages


def build(args: argparse.Namespace) -> None:
    package_inputs = package_list(args)
    output = Path(args.output).absolute()
    output.mkdir(parents=True, exist_ok=True)
    if output.is_symlink() or not output.is_dir():
        raise ValueError("output must be a real directory")
    version = getattr(args, "version", None) or version_from_workspace()
    version_rpm, release = rpm_version(version)

    rpm_outs: list[Path] = []
    for arch, package in package_inputs:
        with tempfile.TemporaryDirectory(prefix="conman-gateway-rpm-") as temporary:
            work = Path(temporary)
            top = work / "rpmbuild"
            for directory in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
                (top / directory).mkdir(parents=True)
            shutil.copytree(package, top / "SOURCES/release")
            sources = (
                (ROOT / "scripts/gateway/headless-launcher", "headless-launcher"),
                (ROOT / "scripts/gateway/provision-keyring.py", "provision-keyring.py"),
                (ROOT / "scripts/package/gateway/conman-gateway.service", "conman-gateway.service"),
                (ROOT / "LICENSE-MIT", "LICENSE-MIT"),
                (ROOT / "LICENSE-APACHE", "LICENSE-APACHE"),
                (ROOT / "scripts/package/gateway/setup.py", "conman-gateway-setup"),
                (ROOT / "docs/gateway-setup.md", "gateway-setup.md"),
                (ROOT / "docs/web-client-integration.md", "web-client-integration.md"),
                (ROOT / "docs/examples/gateway.toml", "gateway.toml"),
                (ROOT / "crates/cm-ui/assets/fonts/NOTICE.md", "FONT-NOTICE.md"),
                (ROOT / "crates/cm-ui/assets/fonts/JetBrainsMono-OFL.txt", "JetBrainsMono-OFL.txt"),
                (ROOT / "crates/cm-ui/assets/fonts/SymbolsNerdFont-LICENSE-MIT.txt", "SymbolsNerdFont-LICENSE-MIT.txt"),
            )
            for source, name in sources:
                shutil.copy2(source, top / "SOURCES" / name)
            spec = top / "SPECS/conman-gateway.spec"
            write_spec(spec, version_rpm, release, arch)
            subprocess.run(rpmbuild_command(top, spec, arch), check=True)
            rpm = next((top / "RPMS").rglob("*.rpm"), None)
            if rpm is None:
                raise RuntimeError("rpmbuild produced no RPM")
            rpm_out = output / f"conman-gateway-{version_rpm}-{release}.{arch}.rpm"
            shutil.copy2(rpm, rpm_out)
            rpm_outs.append(rpm_out)

            extract = work / "extracted"
            extract.mkdir()
            with (extract / "payload.cpio").open("wb") as payload:
                subprocess.run(["rpm2cpio", str(rpm)], stdout=payload, check=True)
            with (extract / "payload.cpio").open("rb") as payload:
                subprocess.run(["cpio", "-idm", "--quiet"], cwd=extract, stdin=payload, check=True)
            extracted_package = extract / "usr/lib/conman-gateway/release"
            subprocess.run([sys.executable, str(PACKAGE_TOOLS), "verify", "--package-root", str(extracted_package)], check=True)
            for relative in ("bin/conman-gateway", "private/package-index.json", "private/public-manifest.json"):
                if checksum(package / relative) != checksum(extracted_package / relative):
                    raise RuntimeError(f"RPM changed sealed package payload: {relative}")
            files = subprocess.run(["rpm", "-qpl", str(rpm)], check=True, capture_output=True, text=True).stdout.splitlines()
            expected_files = {
                "/usr/sbin/conman-gateway-setup",
                "/usr/libexec/conman-gateway/provision-keyring.py",
                "/usr/libexec/conman-gateway/headless-launcher",
                "/usr/lib/systemd/system/conman-gateway.service",
            }
            if not expected_files.issubset(set(files)):
                raise RuntimeError("RPM is missing setup, keyring, launcher, or systemd files")

    web_stage = Path(tempfile.mkdtemp(prefix="conman-web-stage-"))
    try:
        stage_web_client(package_inputs[0][1], web_stage)
        web_archive = output / f"conman-web-{version}.tar.gz"
        safe_tar_tree(web_stage, web_archive)
    finally:
        shutil.rmtree(web_stage)

    artifacts = sorted((*rpm_outs, web_archive))
    (output / "SHA256SUMS-conman-web-gateway").write_text(
        "".join(f"{checksum(path)}  {path.name}\n" for path in artifacts)
    )
    for rpm_out in rpm_outs:
        print(f"RPM: {rpm_out}")
    print(f"Web client: {web_archive}")
    print(f"Checksums: {output / 'SHA256SUMS-conman-web-gateway'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", help="verified package directory produced by package_tools.py")
    parser.add_argument("output", help="release output directory")
    parser.add_argument("--version", help="override workspace release version")
    parser.add_argument("--arch", default="x86_64")
    parser.add_argument(
        "--extra-package",
        action="append",
        default=[],
        metavar="ARCH=PACKAGE_DIR",
        help="additional verified package directory for another gateway RPM architecture",
    )
    args = parser.parse_args()
    try:
        build(args)
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"gateway release packaging: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
