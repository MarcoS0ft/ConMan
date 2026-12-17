# Install the ConMan browser gateway

The release RPM installs the headless gateway, its matching browser client,
systemd service, and first-run setup command. Fedora 43 x86_64 and aarch64 are
the supported packaging baselines; the x86_64 binary uses an x86-64-v3 CPU
baseline (including AVX2). Install it on the machine that can reach the SSH,
Telnet, and RDP destinations. The service runs without a graphical desktop or
an interactive login after setup.

Install the RPM for your architecture, then run the single setup command:

    sudo dnf install ./conman-gateway-0.3.0-1.x86_64.rpm    # or .aarch64.rpm
    sudo /usr/sbin/conman-gateway-setup

Setup first provisions a private GNOME Keyring with an encrypted systemd unlock
credential, then prompts twice for the browser owner password. The password is
never written to the config or command line. Setup then asks for the public
HTTPS origin, followed by the permitted CIDRs, DNS names, and ports for SSH,
Telnet, and RDP. Enter comma-separated values; leave any field blank to deny
that category. RDP redirection stays disabled. Finally, setup validates the
config, starts the service, and checks its HTTP manifest endpoint.

The HTTPS origin must be the exact URL users open, without a path or trailing
slash. The gateway listens only on 127.0.0.1:39080. Keep that port private and
put an HTTPS reverse proxy in front. For the bundled browser, a minimal Caddy
site is:

    connections.example.com {
        reverse_proxy 127.0.0.1:39080
    }

Caddy handles HTTPS and WebSocket upgrades. The gateway serves the matching
browser files itself. The browser must trust the HTTPS certificate. A
successful setup leaves the service enabled for reboot:

    sudo systemctl status conman-gateway.service
    sudo journalctl -u conman-gateway.service

The standalone WASM client archive is for operators who want to serve static
files separately. It contains the same browser files and build ID as the RPM.
Use its included integration instructions, or see
[web-client-integration.md](web-client-integration.md) for the Caddy config.
Keep its BUILD-ID matched with the RPM's private public manifest.

## Update and recovery

Stop the service before replacing its immutable browser package. Install or
roll back the RPM, then start the service again:

    sudo systemctl stop conman-gateway.service
    sudo dnf upgrade ./conman-gateway-NEW-VERSION-1.x86_64.rpm
    # Or use: sudo dnf downgrade ./conman-gateway-OLD-VERSION-1.x86_64.rpm
    sudo systemctl start conman-gateway.service

The package update preserves /etc/conman-gateway/gateway.toml, the workspace,
owner verifier, and saved credentials. Review release notes before replacing
the client archive hosted separately. Client and gateway artifacts must come
from the same release.

The gateway workspace at
/var/lib/conman-gateway/.local/share/conman-gateway/workspace contains the
database, preferences, trust data, and recovery metadata. Back it up normally.
For a complete restore, preserve that workspace, /etc/conman-gateway/gateway.toml,
and /var/lib/conman-gateway/.config/conman-gateway/owner-verifier. Saved
secret values live in the dedicated GNOME Keyring, so also preserve:

- /var/lib/conman-gateway/.local/share/keyrings/
- /etc/credstore.encrypted/conman-gateway-keyring
- /var/lib/systemd/credential.secret on the same host-key credential setup

The host credential key is needed to recover the encrypted Keyring unlock
credential after restoring to a replacement system. Keep that key in a
separate root-restricted recovery backup. The setup command uses the default
host-key mode; it does not opt into TPM-bound credentials. A workspace-only
backup does not contain saved passwords. Never copy the Keyring unlock secret
or saved passwords into this guide or an ordinary config file.

If the service fails after setup, inspect the journal with
journalctl -u conman-gateway.service. Correct gateway.toml, then rerun the
setup command; it preserves an existing config, keyring, credential, and owner
verifier. Resetting the owner password is a separate recovery operation and
should not replace or delete the Keyring.

## Manual setup

Use the manual path only when the RPM flow does not fit the host. The package
and source-package tools produce the same verified directory containing
bin/conman-gateway, private/, and assets/. Keep the package intact so its
embedded hashes and public manifest remain valid. Run the following from the
repository checkout with a verified package at the indicated path:

    sudo useradd --system --user-group --home-dir /var/lib/conman-gateway \
      --create-home --shell /usr/sbin/nologin conman-gateway
    sudo install -d -o root -g root -m 0755 \
      /usr/lib/conman-gateway /usr/lib/conman-gateway/release \
      /usr/libexec/conman-gateway \
      /etc/conman-gateway
    sudo install -d -o root -g root -m 0700 /etc/credstore.encrypted
    sudo cp -R /PATH/TO/verified-package/. /usr/lib/conman-gateway/release/
    sudo install -o root -g root -m 0755 scripts/gateway/headless-launcher \
      /usr/libexec/conman-gateway/headless-launcher
    sudo install -o root -g root -m 0755 scripts/gateway/provision-keyring.py \
      /usr/libexec/conman-gateway/provision-keyring.py
    sudo install -o root -g root -m 0644 \
      scripts/package/gateway/conman-gateway.service \
      /usr/lib/systemd/system/conman-gateway.service
    sudo install -d -o conman-gateway -g conman-gateway -m 0700 \
      /var/lib/conman-gateway/.local/share/conman-gateway/workspace \
      /var/lib/conman-gateway/.config/conman-gateway

Configure the same HTTPS origin and allowlists as the standard setup. Keep
the service's primary group readable while withholding access from other
accounts:

    sudo install -o root -g conman-gateway -m 0640 \
      docs/examples/gateway.toml /etc/conman-gateway/gateway.toml
    sudoedit /etc/conman-gateway/gateway.toml
    sudo scripts/gateway/provision-keyring.py --user conman-gateway \
      --credential-file /etc/credstore.encrypted/conman-gateway-keyring

Set package_dir to /usr/lib/conman-gateway/release, workspace_dir to
/var/lib/conman-gateway/.local/share/conman-gateway/workspace, and
owner_verifier_file to
/var/lib/conman-gateway/.config/conman-gateway/owner-verifier.
The verifier helper refuses to overwrite an existing verifier. Read the owner
password without terminal echo and pipe it to the gateway over stdin:

    read -r -s -p 'Gateway owner password: ' OWNER_PASSWORD
    printf '\n'
    printf '%s\n' "$OWNER_PASSWORD" | \
      sudo -u conman-gateway /usr/lib/conman-gateway/release/bin/conman-gateway \
        provision-owner /var/lib/conman-gateway/.config/conman-gateway/owner-verifier
    unset OWNER_PASSWORD
    sudo -u conman-gateway \
      /usr/lib/conman-gateway/release/bin/conman-gateway validate-config \
      /etc/conman-gateway/gateway.toml
    sudo systemctl daemon-reload
    sudo systemctl enable --now conman-gateway.service

Keep the workspace, Keyring, encrypted credential, and host credential key
together when backing up or restoring saved credentials. A workspace-only
copy does not preserve saved secret values.

For a desktop-managed user service, the existing
[examples/conman-gateway.service](examples/conman-gateway.service) remains
available. It requires that user's D-Bus session and Secret Service to be
unlocked; it is not the unattended setup.
