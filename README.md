# Connection Manager

ConMan is a cross-platform desktop connection manager for local terminals,
SSH, Telnet, and RDP sessions. It combines saved connections (with optional
connection and group colour labels and per-profile SSH keep-alive intervals
and startup commands), split panes, tabs, terminal history, clipboard
integration, and protocol-specific session actions in one native application.

The companion `conmanctl` program provides a scriptable interface for listing,
importing, and exporting connections and configuration. Saved connections live
in SQLite, credentials use the operating system's credential store, and user
preferences remain in an editable `conman.ini` file. Desktop terminals support
history search, copying the entire scrollback, restoring split layouts across
launches, saving and reopening named tab layouts (from the tab menu, Home
screen, or `Ctrl+K` Command Palette), and opening a connection group's direct
children as a balanced split grid (**Open all in split**).

## Project status

ConMan is under active development. Rolling `dev` builds are intended for
testing and may change without compatibility guarantees. Stable releases will
use semantic `vMAJOR.MINOR.PATCH` tags.

See the [changelog](CHANGELOG.md) for dated development checkpoints and pending
changes.

## Browser client (experimental)

ConMan can run in a browser through a headless `conman-gateway`. The gateway
runs the sessions and connects to remote hosts. It can start on Linux without
a desktop login, including when using saved credentials.

- **Connections:** Open saved SSH, Telnet, and RDP profiles (with colour
  labels, SSH keep-alive intervals, and startup commands), save and launch
  directly from the profile editor (**Save and connect**), drag connections and
  groups to reorder the tree, or use Quick Connect for a temporary SSH or RDP
  session with a password.
- **Workspace, tabs, and split panes:** Open up to 6 recursive split panes per
  tab (within the gateway's 8-session / 2-RDP-at-1920 × 1080 limit) using
  **Split right** / **Split down** (same-connection split or the **Split …
  with…** picker), resize dividers by mouse or `Ctrl+Shift+Alt+Arrows`,
  **Equalize**, **Zoom / Restore** (`Ctrl+Shift+Enter`, pausing hidden-sibling
  rasterization while keeping gateway flow control healthy), and **Swap** panes.
  Move live sessions across tabs client-side (**Move into split**, **Move pane
  to new tab**, **Move pane to tab…**) or rearrange directly via tab-dock drag,
  pane-header drag (center swap / outer-edge re-split), and tree-to-session
  split drag. The tab strip supports dynamic shrink, overflow scrolling, **All
  tabs**, drag reorder, session-local rename, **Close other / right tabs** with
  active-session close confirmation, and the **`+`** new-tab menu with
  session-local recents. A page reload or brief network interruption can
  restore active sessions within 60 seconds; signing out or restarting the
  gateway ends those sessions.
- **Navigation and shortcuts:** Use the `Ctrl+K` Command Palette (multi-token
  search across connections, open tabs, pane actions, Settings sections, and
  theme toggles), Home/Launchpad search, full-page searchable **Settings**
  (`Ctrl+,` / `Esc`), `Ctrl+Tab` / `Ctrl+1–9`, `Shift+PageUp` /
  `Shift+PageDown` terminal scrollback, and reserved `Ctrl+Shift` workspace
  shortcuts across terminal, RDP, and Home views.
- **Terminal and clipboard:** Search SSH and Telnet history, copy selected or
  visible text, and paste from the browser clipboard. RDP supports explicit
  text copy and paste. Copy All Scrollback is available on desktop.
- **Credentials:** Save passwords or unencrypted SSH keys in **Credentials**
  and select them by reference in the profile. SSH keyboard-interactive
  authentication uses the server's prompts. Browser profiles do not support
  inline credentials or management of passphrase-protected keys.
- **Import and export:** Preview additive ConMan JSON imports up to 16 MiB and
  confirm before applying them. JSON exports exclude secrets. Importing secrets
  requires an available credential store and persistent gateway state.
- **Desktop-only workspace features (hidden in browser):**
  - **Detach / Reattach sessions** (and **Reattach in split**): requires
    gateway-tracked detached session state and paused frame delivery; active
    sessions are already retained for 60 seconds across reloads.
  - **Broadcast input and recipient marking:** requires multi-session browser
    clipboard paste authority and atomic multi-target input admission.
  - **Quick Connect "Save as connection":** browser Quick Connect is
    password-only without persisting the typed password, and saved
    prompt-password profiles do not yet have a browser connect-time password
    challenge.
  - **Saved layouts, Restore last session, and "Open all in split":** browser
    sessions are managed by the gateway without local session-restore or
    named-layout wire persistence.
  - **Cross-reload persisted recents:** the gateway workspace bootstrap does
    not expose persisted recents yet, so the Launchpad and **`+`** menu track
    session-local recents within the current browser session.

Chromium testing covered SSH, Telnet, concurrent RDP sessions, and reopening a
saved SSH connection after a gateway cold boot. Broader browser compatibility
and performance qualification are pending.

The Fedora 43 x86_64 and aarch64 gateway RPMs include the browser client.
Install the package for your architecture and run `sudo conman-gateway-setup`
to configure the owner, allowed destinations, and unattended startup. The
[gateway setup guide](docs/gateway-setup.md)
covers HTTPS, manual installation, and recovery. If you serve the separate
web archive, follow the [web integration guide](docs/web-client-integration.md)
to connect it to the matching gateway.

## Downloads

Rolling builds are published on the [Releases](../../releases) page for:

- Linux x86_64 and aarch64: DEB, RPM, split Arch packages (`conman-cli` and
  `conman-gui`), AppImage, portable archive, and static-musl archive.
- macOS arm64: Developer ID-signed and notarized DMG, including `conmanctl`.
- Windows x86_64 and arm64: Velopack Setup/MSI packages and portable ZIP.

Stable releases from 0.3 also include the experimental Linux gateway RPMs
(x86_64 and aarch64 with a shared standalone WebAssembly client archive).

Each release includes SHA-256 checksums. Linux and Windows x86_64 release
executables are UPX-compressed and verified during packaging; Windows arm64 is
staged uncompressed because pinned UPX 5.2.0 does not yet support `win64/arm64`
PE files. macOS executables are signed and notarized without UPX.

## Getting started

Install a package for your platform, open **Connection Manager**, and use the
Home screen or **Quick Connect** to start a session. Saved connections can
reference reusable credentials from the platform credential store.

Useful command-line entry points include:

```text
conman --help
conmanctl --help
conmanctl connections list
conmanctl connections export connections.json
conmanctl connections import connections.json
```

Run `conmanctl <command> --help` for command-specific options. Imports are
currently additive; review an import before repeating it if duplicate records
would be undesirable.

## Configuration

ConMan's user preferences are stored in `conman.ini`. See the
[configuration reference](docs/configuration.md) for its location, syntax,
every supported setting, and the security implications of trust and automation
options.

The companion command can print, validate, import, and export the selected
configuration:

```text
conmanctl config path
conmanctl config validate
conmanctl config export backup.ini
conmanctl config import backup.ini
```

Configuration import replaces the selected configuration document atomically.
Connection import is a separate, additive operation.

## Credentials

- macOS uses the data-protection Keychain. Signed release builds authorize the
  GUI and bundled `conmanctl` helper through one shared Keychain Access Group.
- Windows uses Windows Credential Manager.
- Linux uses the freedesktop Secret Service. A compatible provider such as
  GNOME Keyring or KWallet must be running and unlocked.

ConMan does not store credential values in `conman.ini` or its SQLite database.
See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Building from source

The repository pins Rust 1.96.0 and requires Zig 0.17.1 for the terminal
backend. After installing the native graphics/font dependencies for your
platform:

```sh
scripts/bootstrap-zig.sh --export
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

On Windows, run `scripts/bootstrap-zig.ps1` instead. CI is the authoritative
cross-platform build and test contract. Packaging entry points and artifact
contents are documented in [packaging/README.md](packaging/README.md).

## License

ConMan is available under either the [Apache License 2.0](LICENSE-APACHE) or
the [MIT License](LICENSE-MIT), at your option. Bundled fonts retain their own
license and notice files.
