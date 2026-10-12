# Run the browser gateway on Linux

The browser gateway is a headless ConMan service for one persistent workspace.
It serves the browser application from a verified browser package and binds
HTTP only to loopback. Put an HTTPS reverse proxy in front of it. Run it under
a dedicated, non-root Linux account if desired; the gateway does not require a
desktop or display. Saved credentials require a Secret Service provider
reachable through that account's user D-Bus socket and an unlocked wallet. A
desktop login is one way to provide the session and unlock the wallet, but the
gateway has no desktop application dependency. Transient Quick Connect
passwords do not depend on saved-credential storage.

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

## Start and stop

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
headless. Ensure Secret Service is available and unlocked whenever saved
credentials are used. Stopping or restarting the service terminates its active
browser sessions; users must reconnect after it starts again. To stop the
service:

```sh
systemctl --user disable --now conman-gateway.service
```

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
