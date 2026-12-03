#!/usr/bin/python3
"""First-run setup for the packaged ConMan browser gateway."""

from __future__ import annotations

import getpass
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

USER = "conman-gateway"
HOME = Path("/var/lib/conman-gateway")
DATA = HOME / ".local/share"
WORKSPACE = DATA / "conman-gateway/workspace"
CONFIG_DIR = Path("/etc/conman-gateway")
CONFIG = CONFIG_DIR / "gateway.toml"
VERIFIER_DIR = HOME / ".config/conman-gateway"
VERIFIER = VERIFIER_DIR / "owner-verifier"
RELEASE = Path("/usr/lib/conman-gateway/release")
GATEWAY = RELEASE / "bin/conman-gateway"
CREDENTIAL = Path("/etc/credstore.encrypted/conman-gateway-keyring")
KEYRING = DATA / "keyrings/login.keyring"
PROVISION_KEYRING = Path("/usr/libexec/conman-gateway/provision-keyring.py")
SERVICE = "conman-gateway.service"
DNS_LABEL = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\Z")


def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
    kwargs.setdefault("check", True)
    kwargs.setdefault("text", True)
    return subprocess.run(command, **kwargs)


def require_root() -> None:
    if os.geteuid() != 0:
        raise RuntimeError("run this command as root: sudo /usr/sbin/conman-gateway-setup")
    if os.name != "posix":
        raise RuntimeError("this installer supports Linux only")
    for command in ("systemctl", "runuser", "dbus-run-session", "busctl", "gnome-keyring-daemon", "systemd-creds"):
        if shutil.which(command) is None:
            raise RuntimeError(f"required command is missing: {command}")
    if not GATEWAY.is_file() or not os.access(GATEWAY, os.X_OK):
        raise RuntimeError(f"gateway executable is missing: {GATEWAY}")


def ensure_account() -> pwd.struct_passwd:
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        run(["useradd", "--system", "--user-group", "--home-dir", str(HOME),
             "--create-home", "--shell", "/usr/sbin/nologin", USER])
        account = pwd.getpwnam(USER)
    if account.pw_uid == 0 or Path(account.pw_dir) != HOME:
        raise RuntimeError("the conman-gateway account must be a dedicated non-root account with its packaged home")
    if HOME.is_symlink() or not HOME.is_dir() or HOME.stat().st_uid != account.pw_uid:
        raise RuntimeError("the gateway account home must be a real directory owned by conman-gateway")
    os.chmod(HOME, 0o700)
    run(["runuser", "--user", USER, "--", "mkdir", "-p", str(WORKSPACE), str(VERIFIER_DIR)])
    service_dirs = (
        HOME / ".local",
        DATA,
        DATA / "conman-gateway",
        WORKSPACE,
        HOME / ".config",
        VERIFIER_DIR,
    )
    for path in service_dirs:
        if path.is_symlink() or not path.is_dir() or path.stat().st_uid != account.pw_uid:
            raise RuntimeError(f"gateway state path must be a real directory owned by {USER}: {path}")
        run(["runuser", "--user", USER, "--", "chmod", "700", str(path)])
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    CREDENTIAL.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    os.chown(CONFIG_DIR, 0, 0)
    os.chmod(CONFIG_DIR, 0o755)
    os.chown(CREDENTIAL.parent, 0, 0)
    os.chmod(CREDENTIAL.parent, 0o755)
    return account


def csv_values(prompt: str) -> list[str]:
    raw = input(prompt).strip()
    return [value.strip() for value in raw.split(",") if value.strip()]


def parse_networks(label: str) -> list[str]:
    values = csv_values(f"  {label} CIDRs (comma-separated, blank denies all): ")
    if len(values) > 128:
        raise ValueError(f"{label} supports at most 128 CIDRs")
    for value in values:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {value!r}") from exc
    return values


def parse_names(label: str) -> list[str]:
    values = csv_values(f"  {label} DNS names (comma-separated, blank denies all): ")
    if len(values) > 256:
        raise ValueError(f"{label} supports at most 256 DNS names")
    for value in values:
        if not DNS_LABEL.fullmatch(value) or value.endswith("."):
            raise ValueError(f"invalid DNS name {value!r}")
    return [value.lower() for value in values]


def parse_ports(label: str) -> list[int]:
    raw = csv_values(f"  {label} ports (comma-separated, blank denies all): ")
    if len(raw) > 128:
        raise ValueError(f"{label} supports at most 128 ports")
    values: list[int] = []
    for value in raw:
        try:
            port = int(value, 10)
        except ValueError as exc:
            raise ValueError(f"invalid port {value!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"port must be between 1 and 65535: {value}")
        if port not in values:
            values.append(port)
    return values


def ask_policy(protocol: str) -> tuple[list[str], list[str], list[int]]:
    print(f"{protocol.upper()} outbound destination policy. Blank entries deny access.")
    return parse_networks(protocol), parse_names(protocol), parse_ports(protocol)


def ask_origin() -> str:
    origin = input("Public HTTPS origin (for example https://connections.example.com): ").strip()
    if not origin.startswith("https://") or any(char.isspace() for char in origin):
        raise ValueError("origin must be an HTTPS origin without a path")
    from urllib.parse import urlsplit
    parsed = urlsplit(origin)
    if not parsed.netloc or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("origin must contain only scheme, host, and optional port")
    if origin != f"https://{parsed.netloc}":
        raise ValueError("origin must use canonical spelling, without a trailing slash")
    return origin


def create_config(account: pwd.struct_passwd) -> None:
    if CONFIG.exists() or CONFIG.is_symlink():
        print(f"Using existing configuration {CONFIG}; edit it directly to change setup values.")
        return
    origin = ask_origin()
    policy = {protocol: ask_policy(protocol) for protocol in ("ssh", "telnet", "rdp")}
    lines = [
        "gateway_config_version = 1",
        f"workspace_dir = {json.dumps(str(WORKSPACE))}",
        f"package_dir = {json.dumps(str(RELEASE))}",
        f"external_origin = {json.dumps(origin)}",
        f"owner_verifier_file = {json.dumps(str(VERIFIER))}",
        'listen_addresses = ["127.0.0.1:39080"]',
        "",
    ]
    for protocol, (cidrs, names, ports) in policy.items():
        lines.extend([
            f"[destination_policy.{protocol}]",
            f"cidrs = {json.dumps(cidrs)}",
            f"dns_names = {json.dumps(names)}",
            f"ports = {json.dumps(ports)}",
        ])
        if protocol == "rdp":
            lines.append("allow_redirects = false")
        lines.append("")
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".gateway.toml.", dir=CONFIG_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("\n".join(lines))
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, account.pw_gid)
        os.chmod(temporary, 0o640)
        os.link(temporary, CONFIG)
    except FileExistsError:
        raise RuntimeError(f"configuration appeared during setup; refusing to overwrite {CONFIG}")
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def provision_keyring() -> None:
    keyring_exists = KEYRING.exists() or KEYRING.is_symlink()
    credential_exists = CREDENTIAL.exists() or CREDENTIAL.is_symlink()
    if keyring_exists and credential_exists:
        print("Existing headless keyring and encrypted unlock credential found.")
        return
    if keyring_exists or credential_exists:
        raise RuntimeError("only one of the keyring and encrypted unlock credential exists; recover or remove the incomplete setup before retrying")
    run([sys.executable, str(PROVISION_KEYRING), "--user", USER, "--credential-file", str(CREDENTIAL)])


def provision_owner(account: pwd.struct_passwd) -> None:
    if VERIFIER.exists() or VERIFIER.is_symlink():
        if VERIFIER.is_symlink() or not VERIFIER.is_file() or VERIFIER.stat().st_uid != account.pw_uid:
            raise RuntimeError("owner verifier exists but is not a regular file owned by conman-gateway")
        print("Existing owner verifier found.")
        return
    password = getpass.getpass("Gateway owner password (1 to 256 bytes): ")
    confirmation = getpass.getpass("Confirm gateway owner password: ")
    if password != confirmation:
        raise RuntimeError("passwords do not match")
    encoded = password.encode("utf-8")
    if not encoded or len(encoded) > 256 or b"\n" in encoded or b"\r" in encoded:
        raise RuntimeError("password must contain 1 to 256 UTF-8 bytes and no newline")
    process = subprocess.run(
        ["runuser", "--user", USER, "--", str(GATEWAY), "provision-owner", str(VERIFIER)],
        input=encoded + b"\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    del password, confirmation, encoded
    if process.returncode != 0:
        raise RuntimeError("owner verifier provisioning failed")


def finish_setup() -> None:
    run(["runuser", "--user", USER, "--", str(GATEWAY), "validate-config", str(CONFIG)])
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", SERVICE])
    import time
    from urllib.error import URLError
    from urllib.request import Request, urlopen
    import tomllib
    config = tomllib.loads(CONFIG.read_text())
    from urllib.parse import urlsplit
    authority = urlsplit(config["external_origin"]).netloc
    deadline = time.monotonic() + 45
    last_error = "gateway did not answer"
    while time.monotonic() < deadline:
        try:
            request = Request(
                "http://127.0.0.1:39080/api/v1/manifest",
                headers={"Host": authority, "Origin": config["external_origin"]},
            )
            with urlopen(request, timeout=2) as response:
                if response.status == 200:
                    run(["systemctl", "--no-pager", "--full", "status", SERVICE])
                    return
                last_error = f"manifest endpoint returned HTTP {response.status}"
        except (OSError, URLError) as exc:
            last_error = str(exc)
        time.sleep(1)
    run(["journalctl", "-u", SERVICE, "-n", "40", "--no-pager"], check=False)
    raise RuntimeError(f"gateway service did not become ready at /api/v1/manifest: {last_error}")


def main() -> int:
    try:
        require_root()
        account = ensure_account()
        provision_keyring()
        create_config(account)
        provision_owner(account)
        finish_setup()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"conman-gateway-setup: {exc}", file=sys.stderr)
        print("Fix the reported issue and rerun sudo /usr/sbin/conman-gateway-setup; existing state is preserved.", file=sys.stderr)
        return 1
    print("ConMan Gateway is installed and running. Keep TCP port 39080 private; publish HTTPS through a reverse proxy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
