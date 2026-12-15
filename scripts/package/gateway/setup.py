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
DEFAULT_LISTEN_ADDRESS = "127.0.0.1:39080"
HEX_TLD_RE = re.compile(r"0x[0-9a-f]*\Z")


class SetupError(RuntimeError):
    """Raised when gateway setup encounters unsafe host state or invalid input."""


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


def _ensure_root_directory(path: Path, mode: int) -> None:
    if path.is_symlink():
        raise SetupError(f"gateway directory must not be a symlink: {path}")
    if path.exists() and not path.is_dir():
        raise SetupError(f"gateway directory path exists and is not a directory: {path}")
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    if path.is_symlink() or not path.is_dir():
        raise SetupError(f"gateway directory must be a real directory: {path}")
    os.chown(path, 0, 0)
    os.chmod(path, mode)


def ensure_directories() -> None:
    _ensure_root_directory(CONFIG_DIR, 0o755)
    _ensure_root_directory(CREDENTIAL.parent, 0o700)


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
    ensure_directories()
    return account


def csv_values(prompt: str) -> list[str]:
    raw = input(prompt).strip()
    return [value.strip() for value in raw.split(",") if value.strip()]


def canonicalize_cidr(value: str) -> str:
    _, sep, prefix = value.partition("/")
    if not sep:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(
                f"invalid CIDR {value!r}: must include a /prefix (for example 10.0.0.0/24)"
            ) from None
        raise ValueError(
            f"invalid CIDR {value!r}: must include a /prefix (for example {ip}/{ip.max_prefixlen})"
        )
    if (
        "/" in prefix
        or not prefix
        or not (prefix.isascii() and prefix.isdigit())
        or (len(prefix) > 1 and prefix.startswith("0"))
    ):
        raise ValueError(f"invalid CIDR {value!r}: prefix length must be a decimal integer")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        try:
            canonical = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError(f"invalid CIDR {value!r}") from exc
        raise ValueError(
            f"invalid CIDR {value!r}: host bits are set; use {canonical}"
        ) from exc
    return str(network)


def validate_networks(values: list[str], label: str) -> list[str]:
    if len(values) > 128:
        raise ValueError(f"{label} supports at most 128 CIDRs")
    canonical: list[str] = []
    seen: set[str] = set()
    for value in values:
        cidr = canonicalize_cidr(value)
        if cidr in seen:
            raise ValueError(f"duplicate CIDR {cidr!r}")
        seen.add(cidr)
        canonical.append(cidr)
    return canonical


def parse_networks(label: str) -> list[str]:
    values = csv_values(f"  {label} CIDRs (comma-separated, blank denies all): ")
    return validate_networks(values, label)


def canonicalize_dns_name(value: str) -> str:
    candidate = value.lower()
    if not candidate or len(candidate) > 253 or candidate.endswith(".") or "*" in candidate:
        raise ValueError(f"invalid DNS name {value!r}")
    stripped = candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    try:
        ipaddress.ip_address(stripped)
    except ValueError:
        pass
    else:
        raise ValueError(f"DNS name must not be an IP address: {value!r}")
    if not candidate.isascii():
        raise ValueError(f"invalid DNS name {value!r}: use ASCII or Punycode (xn--...)")
    labels = candidate.split(".")
    for label in labels:
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label)
        ):
            raise ValueError(f"invalid DNS name {value!r}")
    tld = labels[-1]
    if tld.isdigit() or HEX_TLD_RE.fullmatch(tld):
        raise ValueError(f"invalid DNS name {value!r}: top-level label cannot be numeric")
    return candidate


def validate_names(values: list[str], label: str) -> list[str]:
    if len(values) > 256:
        raise ValueError(f"{label} supports at most 256 DNS names")
    canonical: list[str] = []
    seen: set[str] = set()
    for value in values:
        name = canonicalize_dns_name(value)
        if name in seen:
            raise ValueError(f"duplicate DNS name {name!r}")
        seen.add(name)
        canonical.append(name)
    return canonical


def parse_names(label: str) -> list[str]:
    values = csv_values(f"  {label} DNS names (comma-separated, blank denies all): ")
    return validate_names(values, label)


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


def validate_origin(origin: str) -> str:
    if not origin or any(char.isspace() for char in origin):
        raise ValueError("origin must be an HTTPS origin without whitespace")
    if "?" in origin or "#" in origin:
        raise ValueError("origin must not contain a query or fragment")
    from urllib.parse import urlsplit

    parsed = urlsplit(origin)
    if parsed.scheme != "https":
        raise ValueError("origin must use the https:// scheme")
    if not parsed.netloc or parsed.path or parsed.query or parsed.fragment:
        raise ValueError("origin must be a root HTTPS origin without a path")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("origin must not contain userinfo")

    authority = parsed.netloc
    port: int | None = None
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            raise ValueError("origin contains an invalid IPv6 host")
        host_raw = authority[1:closing]
        rest = authority[closing + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("origin contains an invalid authority")
            port_str = rest[1:]
        else:
            port_str = None
        if "%" in host_raw:
            raise ValueError("origin IPv6 host must not include a zone identifier")
        try:
            host = f"[{ipaddress.IPv6Address(host_raw)}]"
        except ValueError as exc:
            raise ValueError(f"origin contains an invalid IPv6 host: {host_raw!r}") from exc
    else:
        if ":" in authority:
            host_raw, sep, port_str = authority.partition(":")
            if not sep or ":" in port_str:
                raise ValueError("origin contains an invalid host or port")
        else:
            host_raw = authority
            port_str = None
        if not host_raw:
            raise ValueError("origin must include a hostname")
        try:
            host = str(ipaddress.IPv4Address(host_raw))
        except ValueError:
            try:
                host = canonicalize_dns_name(host_raw)
            except ValueError as exc:
                raise ValueError(f"origin contains an invalid hostname: {host_raw!r}") from exc

    if port_str is not None:
        if (
            not port_str
            or not (port_str.isascii() and port_str.isdigit())
            or port_str.startswith("0")
        ):
            raise ValueError(f"origin contains an invalid port: {port_str!r}")
        port = int(port_str, 10)
        if not 1 <= port <= 65535:
            raise ValueError(f"origin port must be between 1 and 65535: {port}")
        if port == 443:
            raise ValueError("origin must omit the default HTTPS port :443")
        return f"https://{host}:{port}"
    return f"https://{host}"


def ask_origin() -> str:
    origin = input("Public HTTPS origin (for example https://connections.example.com): ").strip()
    return validate_origin(origin)


def create_config(account: pwd.struct_passwd) -> None:
    if CONFIG.exists() or CONFIG.is_symlink():
        print(f"Using existing configuration {CONFIG}; edit it directly to change setup values.")
        return
    if CONFIG_DIR.is_symlink():
        raise SetupError(f"gateway directory must not be a symlink: {CONFIG_DIR}")
    if CONFIG_DIR.exists() and not CONFIG_DIR.is_dir():
        raise SetupError(f"gateway directory path exists and is not a directory: {CONFIG_DIR}")
    origin = ask_origin()
    policy = {protocol: ask_policy(protocol) for protocol in ("ssh", "telnet", "rdp")}
    lines = [
        "gateway_config_version = 1",
        f"workspace_dir = {json.dumps(str(WORKSPACE))}",
        f"package_dir = {json.dumps(str(RELEASE))}",
        f"external_origin = {json.dumps(origin)}",
        f"owner_verifier_file = {json.dumps(str(VERIFIER))}",
        f'listen_addresses = [{json.dumps(DEFAULT_LISTEN_ADDRESS)}]',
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
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, temporary = tempfile.mkstemp(prefix=".gateway.toml.", dir=CONFIG_DIR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("\n".join(lines))
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, account.pw_gid)
        os.chmod(temporary, 0o640)
        run(["runuser", "--user", USER, "--", str(GATEWAY), "validate-config", temporary])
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


def readiness_probe_url(config: dict[str, object]) -> str:
    addresses = config.get("listen_addresses", [DEFAULT_LISTEN_ADDRESS])
    if not isinstance(addresses, list) or not addresses or not isinstance(addresses[0], str):
        raise ValueError("listen_addresses must contain at least one socket address")
    raw_address = addresses[0].strip()
    if raw_address.startswith("["):
        closing = raw_address.find("]:")
        if closing == -1:
            raise ValueError(f"invalid listen address {raw_address!r}")
        host_str = raw_address[1:closing]
        port_str = raw_address[closing + 2 :]
        if "%" in host_str:
            raise ValueError(f"invalid listen address {raw_address!r}")
        ip = ipaddress.IPv6Address(host_str)
        if ip.is_unspecified:
            ip = ipaddress.IPv6Address("::1")
        host = f"[{ip}]"
    else:
        host_str, sep, port_str = raw_address.rpartition(":")
        if not sep or not host_str or ":" in host_str:
            raise ValueError(f"invalid listen address {raw_address!r}")
        ip = ipaddress.IPv4Address(host_str)
        if ip.is_unspecified:
            ip = ipaddress.IPv4Address("127.0.0.1")
        host = str(ip)
    if not port_str or not (port_str.isascii() and port_str.isdigit()) or port_str.startswith("0"):
        raise ValueError(f"invalid listen address port {raw_address!r}")
    port = int(port_str, 10)
    if not 1 <= port <= 65535:
        raise ValueError(f"listen address port out of range: {raw_address!r}")
    return f"http://{host}:{port}/api/v1/manifest"


def wait_ready(
    config: dict[str, object],
    *,
    timeout_seconds: float = 45.0,
    poll_interval: float = 1.0,
) -> None:
    import time
    from urllib.error import URLError
    from urllib.parse import urlsplit
    from urllib.request import ProxyHandler, Request, build_opener

    origin = str(config["external_origin"])
    authority = urlsplit(origin).netloc
    probe_url = readiness_probe_url(config)
    opener = build_opener(ProxyHandler({}))
    deadline = time.monotonic() + timeout_seconds
    last_error = "gateway did not answer"
    while True:
        try:
            request = Request(
                probe_url,
                headers={"Host": authority, "Origin": origin},
            )
            with opener.open(request, timeout=2) as response:
                if response.status == 200:
                    return
                last_error = f"manifest endpoint returned HTTP {response.status}"
        except (OSError, URLError) as exc:
            last_error = str(exc)
        if time.monotonic() >= deadline:
            break
        time.sleep(poll_interval)
    run(["journalctl", "-u", SERVICE, "-n", "40", "--no-pager"], check=False)
    raise RuntimeError(f"gateway service did not become ready at /api/v1/manifest: {last_error}")


def finish_setup() -> None:
    import tomllib

    run(["runuser", "--user", USER, "--", str(GATEWAY), "validate-config", str(CONFIG)])
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", SERVICE])
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    wait_ready(config)
    run(["systemctl", "--no-pager", "--full", "status", SERVICE])


def main() -> int:
    try:
        require_root()
        account = ensure_account()
        provision_keyring()
        provision_owner(account)
        create_config(account)
        finish_setup()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"conman-gateway-setup: {exc}", file=sys.stderr)
        print("Fix the reported issue and rerun sudo /usr/sbin/conman-gateway-setup; existing state is preserved.", file=sys.stderr)
        return 1
    print("ConMan Gateway is installed and running. Keep TCP port 39080 private; publish HTTPS through a reverse proxy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
