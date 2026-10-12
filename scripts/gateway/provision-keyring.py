#!/usr/bin/python3
"""Provision a private GNOME Keyring and encrypted systemd unlock credential."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import pwd
import secrets
import signal
import shutil
import stat
import subprocess
import tempfile
import sys


def fail(message: str) -> None:
    raise RuntimeError(message)


def initialize_keyring(home: Path, data_home: Path, uid: int, gid: int, secret: bytes) -> None:
    runtime = Path(tempfile.mkdtemp(prefix="conman-keyring-", dir="/run"))
    os.chown(runtime, uid, gid)
    os.chmod(runtime, 0o700)
    account_name = pwd.getpwuid(uid).pw_name
    env = {
        "HOME": str(home),
        "USER": account_name,
        "LOGNAME": account_name,
        "PATH": "/usr/bin:/bin",
        "XDG_DATA_HOME": str(data_home),
        "XDG_RUNTIME_DIR": str(runtime),
    }
    shell = "\n".join((
        "set -eu",
        "exec 3<&0",
        "/usr/bin/gnome-keyring-daemon --foreground --unlock --components=secrets <&3 3<&- >/dev/null 2>&1 &",
        "exec 3<&-",
        "daemon_pid=$!",
        "trap 'kill \"$daemon_pid\" 2>/dev/null || true; wait \"$daemon_pid\" 2>/dev/null || true' EXIT",
        "deadline=$((SECONDS + 30))",
        "while ((SECONDS < deadline)); do",
        "    kill -0 \"$daemon_pid\" 2>/dev/null || exit 1",
        "    owner=$(/usr/bin/busctl --auto-start=no --timeout=1s --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s org.freedesktop.secrets 2>/dev/null || true)",
        "    if [ \"$owner\" != 'b true' ]; then /usr/bin/sleep 0.1; continue; fi",
        "    alias=$(/usr/bin/busctl --auto-start=no --timeout=1s --user call org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service ReadAlias s default 2>/dev/null || true)",
        "    if [ \"$alias\" != 'o \"/org/freedesktop/secrets/collection/login\"' ]; then /usr/bin/sleep 0.1; continue; fi",
        "    ((SECONDS < deadline)) || break",
        "    value=$(/usr/bin/busctl --auto-start=no --timeout=1s --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked 2>/dev/null || true)",
        "    if [ \"$value\" = 'b false' ]; then exit 0; fi",
        "    /usr/bin/sleep 0.1",
        "done",
        "exit 1",
    ))
    command = [
        "/usr/sbin/runuser", "--user", account_name, "--",
        "/usr/bin/env", "-i", *[f"{key}={value}" for key, value in env.items()],
        "/usr/bin/dbus-run-session", "--", "/bin/bash", "-c", shell,
    ]
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            process.communicate(input=secret, timeout=45)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            fail("GNOME Keyring initialization timed out")
    finally:
        shutil.rmtree(runtime)
    if process.returncode != 0:
        fail("GNOME Keyring did not initialize an unlocked login collection")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", required=True, help="dedicated static gateway account")
    parser.add_argument("--credential-file", required=True, type=Path,
                        help="root-owned destination for the encrypted systemd credential")
    parser.add_argument("--tpm2", action="store_true",
                        help="explicitly bind the credential to the local TPM2 device")
    args = parser.parse_args()

    if os.geteuid() != 0:
        fail("run this helper as root")
    account = pwd.getpwnam(args.user)
    if account.pw_uid == 0:
        fail("the gateway must use a dedicated non-root account")
    home = Path(account.pw_dir)
    if home.is_symlink() or not home.is_dir() or home.stat().st_uid != account.pw_uid:
        fail("the account home must already exist and belong to the gateway account")
    os.chmod(home, 0o700)

    local_data = home / ".local"
    data_home = home / ".local" / "share"
    if local_data.is_symlink() or data_home.is_symlink():
        fail("gateway data directories must not be symlinks")
    data_home.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chown(home / ".local", account.pw_uid, account.pw_gid)
    os.chown(data_home, account.pw_uid, account.pw_gid)
    for keyring_dir in (data_home / "keyrings", home / ".gnome2" / "keyrings"):
        if keyring_dir.exists() or keyring_dir.is_symlink():
            fail(f"refusing to replace an existing keyring directory: {keyring_dir}")

    destination = args.credential_file.absolute()
    parent = destination.parent
    if parent.resolve(strict=False) != parent:
        fail("credential destination path must not traverse symlinks or parent components")
    cursor = parent
    while True:
        if cursor.is_symlink() or not cursor.is_dir():
            fail("credential destination parents must be real directories")
        parent_stat = cursor.stat()
        if parent_stat.st_uid != 0 or stat.S_IMODE(parent_stat.st_mode) & 0o022:
            fail("credential destination parents must be root-owned and not group/world writable")
        if cursor == cursor.parent:
            break
        cursor = cursor.parent
    if destination.exists() or destination.is_symlink():
        fail("refusing to overwrite an existing unlock credential")

    systemd_creds = shutil.which("systemd-creds")
    if not systemd_creds:
        fail("systemd-creds is required")
    with tempfile.TemporaryDirectory(prefix="conman-keyring-credential-", dir=parent) as temp:
        encrypted = Path(temp) / "keyring-password.cred"
        secret = secrets.token_hex(32).encode("ascii")
        key_type = "tpm2" if args.tpm2 else "host"
        result = subprocess.run(
            [systemd_creds, "encrypt", "--name=keyring-password", f"--with-key={key_type}",
             "-", str(encrypted)],
            input=secret, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=60, check=False,
        )
        if result.returncode != 0 or not encrypted.is_file():
            fail("systemd-creds could not create the encrypted unlock credential")
        os.chmod(encrypted, 0o600)
        staging_data = Path(tempfile.mkdtemp(prefix=".keyring-provision-", dir=data_home))
        os.chown(staging_data, account.pw_uid, account.pw_gid)
        os.chmod(staging_data, 0o700)
        try:
            initialize_keyring(home, staging_data, account.pw_uid, account.pw_gid, secret)
            staged_keyrings = staging_data / "keyrings"
            if not staged_keyrings.is_dir() or staged_keyrings.is_symlink():
                fail("GNOME Keyring did not create its default keyring directory")
            os.link(encrypted, destination)
            os.chown(destination, 0, 0)
            os.chmod(destination, 0o600)
            try:
                os.rename(staged_keyrings, data_home / "keyrings")
            except OSError:
                # Remove only the destination hard link created above. The
                # encrypted temporary source remains confined to this scope.
                destination.unlink()
                raise
        finally:
            shutil.rmtree(staging_data, ignore_errors=True)
    print(f"Provisioned GNOME Keyring for {args.user}; credential stored at {destination}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, KeyError) as exc:
        print(f"provision-keyring: {exc}", file=sys.stderr)
        raise SystemExit(1)
