# Run the browser gateway on Linux

The browser gateway is a headless ConMan service for one persistent workspace.
It serves the browser application from a verified browser package and binds
HTTP only to loopback. Put an HTTPS reverse proxy in front of it. The desktop
user-service setup below remains available when an operator session manages
the D-Bus bus and unlocks Secret Service. For unattended startup and cold boot,
use the dedicated system-service setup in
[`examples/conman-gateway-headless.service`](examples/conman-gateway-headless.service).
It gives the gateway a private account home and an isolated D-Bus session,
unlocking a private GNOME Keyring from a systemd encrypted credential before
the gateway starts. Transient Quick Connect passwords do not depend on saved
credential storage.

This guide starts from a packaged directory that has already passed the
browser package verification step described in
[`scripts/package/browser/README.md`](../scripts/package/browser/README.md).
That directory contains `bin/conman-gateway`, `private/`, and `assets/`. Keep
each release immutable and place it under
`~/.local/share/conman-gateway/releases/` using a version or build ID as its
directory name. The `current` symlink will select the active release.

Create the persistent paths before selecting the first release:

```sh
install -d -m 700 \
  "$HOME/.config/conman-gateway" \
  "$HOME/.local/share/conman-gateway/workspace" \
  "$HOME/.local/share/conman-gateway/releases"
```

After placing the first verified package at `releases/RELEASE`, select it:

```sh
ln -s "$HOME/.local/share/conman-gateway/releases/RELEASE" \
  "$HOME/.local/share/conman-gateway/current"
```

Replace `RELEASE` with that directory's actual name. Future releases use the
atomic switch described below.

## Configure and provision the owner

Copy the example config:

```sh
install -m 600 docs/examples/gateway.toml \
  "$HOME/.config/conman-gateway/gateway.toml"
```

Edit `gateway.toml`: set `external_origin` to the exact HTTPS origin users will
open, without a path or trailing slash, and set the absolute paths to your
workspace, package symlink, and verifier file. The example destination policy
denies every SSH, Telnet, and RDP destination. Add only the CIDR blocks or DNS
names and ports this service should reach. DNS names and CIDRs are separate
allowlists; a configured port is required in either case. RDP redirects remain
disabled unless explicitly allowed.

Provision the owner verifier once. The password is read without terminal echo,
passed over stdin, and is not written to the config or command line:

Run this snippet in Bash:

```bash
read -r -s -p 'Gateway owner password: ' OWNER_PASSWORD
printf '\n'
printf '%s\n' "$OWNER_PASSWORD" |
  "$HOME/.local/share/conman-gateway/current/bin/conman-gateway" \
    provision-owner "$HOME/.config/conman-gateway/owner-verifier"
unset OWNER_PASSWORD
```

Provisioning requires the verifier's parent directory to exist and refuses to
overwrite an existing verifier. The generated file is owner-readable only.

## HTTPS reverse proxy

Use a reverse proxy that terminates HTTPS and supports WebSocket upgrades. For
Caddy, a minimal site is:

```caddyfile
connections.example.com {
    @browser_assets path / /assets/*
    encode @browser_assets gzip
    reverse_proxy 127.0.0.1:39080
}
```

Compression reduces the initial browser download; only the static browser routes
are matched. Use the same hostname in `external_origin`. Caddy forwards the
browser `Host` and `Origin` and handles WebSocket upgrades through `reverse_proxy`. Keep the
gateway listener on loopback; do not publish port 39080 directly.

## Start and stop with a desktop user session

Install the example user unit and start it with the account's systemd user
manager. The unit explicitly uses the normal user runtime directory and
`$XDG_RUNTIME_DIR/bus` socket for D-Bus. A Secret Service provider must be
available on that bus and its wallet unlocked when saved credentials are used.
For a direct `serve` invocation outside this unit, set `XDG_RUNTIME_DIR` and
`DBUS_SESSION_BUS_ADDRESS` to that same user runtime directory and bus socket.

```sh
install -d -m 700 "$HOME/.config/systemd/user"
install -m 600 docs/examples/conman-gateway.service \
  "$HOME/.config/systemd/user/conman-gateway.service"
systemctl --user daemon-reload
systemctl --user enable --now conman-gateway.service
systemctl --user status conman-gateway.service
```

The service explicitly clears display variables because the gateway is
headless. The session's Secret Service must be available and unlocked whenever
saved credentials are used. Stopping or restarting the service terminates its
active browser sessions; users must reconnect after it starts again. To stop
the service:

```sh
systemctl --user disable --now conman-gateway.service
```

## Unattended system service

Use a dedicated static account with a private home. Install the verified
release under `/var/lib/conman-gateway/.local/share/conman-gateway/releases/`
and select it with the `current` symlink as described above. Store the gateway
config at `/etc/conman-gateway/gateway.toml`, with the workspace and verifier
paths inside `/var/lib/conman-gateway`. The host needs Bash 5.1 or newer,
GNOME Keyring, `dbus-run-session`, `busctl`, and systemd support for
`LoadCredentialEncrypted=`.

On a system using `useradd`, create the account and private directories once:

```sh
useradd --system --user-group --home-dir /var/lib/conman-gateway \
  --create-home --shell /usr/sbin/nologin conman-gateway
install -d -o conman-gateway -g conman-gateway -m 700 \
  /var/lib/conman-gateway/.config/conman-gateway \
  /var/lib/conman-gateway/.local/share/conman-gateway/releases \
  /var/lib/conman-gateway/.local/share/conman-gateway/workspace
install -d -o root -g root -m 755 /etc/conman-gateway \
  /etc/credstore.encrypted /usr/local/libexec /usr/local/sbin
```

Install the root-owned launcher and provision helper, then create the dedicated
keyring and its encrypted unlock credential exactly once:

```sh
install -o root -g root -m 755 scripts/gateway/headless-launcher \
  /usr/local/libexec/conman-gateway-headless
install -o root -g root -m 755 scripts/gateway/provision-keyring.py \
  /usr/local/sbin/conman-gateway-provision-keyring
conman-gateway-provision-keyring --user conman-gateway \
  --credential-file /etc/credstore.encrypted/conman-gateway-keyring
```

The helper creates a random unlock secret in memory, initializes the default
`login` collection without a prompt, and stores the unlock secret as a
root-readable, systemd-encrypted credential. Host-key encryption is the
default and supports unattended reboot on the same host. `--tpm2` opts into
TPM-bound encryption; it can require recovery after firmware or PCR policy
changes. Provisioning refuses to replace either an existing keyring or an
existing encrypted credential. It does not reset or migrate a keyring.

Copy and edit the example config for the new account, setting its exact HTTPS
origin, destination allowlists, verifier path, release path, and workspace path:

```sh
install -o conman-gateway -g conman-gateway -m 600 \
  docs/examples/gateway.toml /etc/conman-gateway/gateway.toml
```

Create the gateway owner verifier using the existing `provision-owner` command
with its password on stdin, then install the headless unit:

```sh
read -r -s -p 'Gateway owner password: ' OWNER_PASSWORD
printf '\n'
printf '%s\n' "$OWNER_PASSWORD" |
  /var/lib/conman-gateway/.local/share/conman-gateway/current/bin/conman-gateway \
    provision-owner /var/lib/conman-gateway/.config/conman-gateway/owner-verifier
unset OWNER_PASSWORD
chown conman-gateway:conman-gateway \
  /var/lib/conman-gateway/.config/conman-gateway/owner-verifier
chmod 600 /var/lib/conman-gateway/.config/conman-gateway/owner-verifier
install -o root -g root -m 644 docs/examples/conman-gateway-headless.service \
  /etc/systemd/system/conman-gateway.service
systemctl daemon-reload
systemctl enable --now conman-gateway.service
systemctl status conman-gateway.service
```

At each start the launcher creates a private D-Bus session, starts GNOME
Keyring in the foreground, and waits up to 30 seconds for the existing default
`login` collection to report unlocked. It does not rename or replace the
collection. Before starting it, the launcher requires a nonempty regular
`keyrings/login.keyring` owned by the service UID with mode `0600`; a missing
wallet fails closed instead of creating a new empty collection. If credential
decryption, unlock, or the Secret Service fails, the gateway stays down. If
Keyring exits while the gateway runs, the launcher stops the gateway so
systemd restarts both in a fresh session. The encrypted credential is exposed
only in systemd's runtime credential directory while the service runs; the
unlock secret is never placed in an argument, environment variable, journal, or
persistent plaintext file.

For recovery in the default host-key mode, preserve the gateway account's
`/var/lib/conman-gateway/.local/share/keyrings/` directory, the encrypted
`/etc/credstore.encrypted/conman-gateway-keyring` file, and the original
systemd host credential key at `/var/lib/systemd/credential.secret`. A
workspace-only or keyring-only backup cannot unlock saved credentials after
host credential state is lost. Keep the host key in a separate root-restricted
recovery backup; systemd documents this host-key dependency in its
[credential guide](https://systemd.io/CREDENTIALS/). With `--tpm2`, recovery
instead requires the same TPM and compatible PCR policy, along with the
encrypted credential and keyring files.

On the Fedora 43 test VM, cold boot without a desktop login or manual unlock
started the service; terminating its Keyring process triggered automatic
recovery. Missing or corrupt unlock credentials left the service unavailable.

Stop the system service with `systemctl disable --now conman-gateway.service`.
The unit runs without a graphical login and uses only its dedicated account's
home and D-Bus session. The workspace backup still excludes secrets held in
GNOME Keyring; back up those secrets through a provider-supported method.

The workspace directory holds the SQLite database, preferences, trust data,
and recovery metadata. Keep it across upgrades and include it in the host's
normal backup plan. A workspace backup does not include the saved secret values
held by the operating system's Secret Service; back those up separately using
the provider's supported process. The application acquires a workspace lock
and refuses a second owner of the same workspace.

## Upgrade the package atomically

Place and verify a new immutable package under `releases/` first. Then switch
the symlink with a same-filesystem rename and restart the service:

```sh
ln -s "$HOME/.local/share/conman-gateway/releases/NEW-RELEASE" \
  "$HOME/.local/share/conman-gateway/current.next"
mv -Tf "$HOME/.local/share/conman-gateway/current.next" \
  "$HOME/.local/share/conman-gateway/current"
systemctl --user restart conman-gateway.service
```

Replace `NEW-RELEASE` with the actual release directory name. Keep the previous
release until the new service is healthy; rollback by atomically pointing
`current` back to it and restarting. Do not modify or replace the workspace
during a package upgrade.

Validate an operator config before enabling the service:

```sh
"$HOME/.local/share/conman-gateway/current/bin/conman-gateway" \
  validate-config "$HOME/.config/conman-gateway/gateway.toml"
```
