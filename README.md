# Connection Manager

ConMan is a cross-platform desktop connection manager for local terminals,
SSH, Telnet, and RDP sessions. It combines saved connections, split panes,
tabs, terminal history, clipboard integration, and protocol-specific session
actions in one native application.

The companion `conmanctl` program provides a scriptable interface for listing,
importing, and exporting connections and configuration. Saved connections live
in SQLite, credentials use the operating system's credential store, and user
preferences remain in an editable `conman.ini` file.

Native terminal search reads retained history in bounded pages and reports stale,
expired or limited results with an explicit retry. Copy All uses a separate
bounded terminal export. Browser history search is enabled for SSH and Telnet;
packaged live qualification remains pending.

## Project status

ConMan is under active development. Rolling `dev` builds are intended for
testing and may change without compatibility guarantees. Stable releases will
use semantic `vMAJOR.MINOR.PATCH` tags.

See the [changelog](CHANGELOG.md) for dated development checkpoints and pending
changes.

The development tree also includes an experimental WebAssembly browser client
and a headless `conman-gateway`. The gateway owns sessions and network access;
the desktop application does not need to run alongside it. Initial web support
covers saved SSH and Telnet connections and up to two RDP sessions using saved
password credentials, within eight sessions overall. Each RDP surface is bounded
to 1920 × 1080 and their combined pixel budget is 4,147,200. Concurrent live RDP
was verified in Chromium against two distinct Windows destinations: keyboard input,
resizing, text clipboard, and closing one session while its sibling remained
active all passed. Broad performance and soak testing, plus cross-browser
qualification, remain pending. Sessions have independent tabs, background frame
updates and authentication prompts; closing one preserves the others. Split
dividers adjust pane sizes. Restored saved sessions use their connection names
when those profiles remain in the workspace.
Browser Quick Connect supports SSH and RDP passwords when the gateway advertises
the corresponding capabilities. It opens a temporary session without saving a
connection or writing the password to the operating-system credential store.
Uploads reserve a session slot and are canceled when authentication or control
is lost. Chromium live RDP Quick Connect reached the Windows desktop and closed
the session with native resource cleanup verified. SSH Quick Connect also
connected to a temporary SSH server with a real Bash PTY; command entry and
output were visually confirmed in Chromium through the packaged WebAssembly
client and native gateway. Chromium also reached a real remote SSH destination
and visibly executed a PowerShell command through the native gateway.
Saved SSH password authentication uses the gateway credential store. Terminal
history search is enabled for SSH and Telnet; remote SSH history search has
passed packaged Chromium walkthroughs. Saved Telnet sessions also passed command
execution, resizing, history search, selection/copy, paste, split-session use,
and recovery after browser refresh and transport interruption.
Terminal selection and visible-screen copy use explicit browser clipboard
actions with a 1 MiB UTF-8 limit. Packaged Chromium selection and exact clipboard
readback passed against a remote SSH session.
Terminal Paste uses an explicit browser clipboard gesture and a bounded,
session-bound transfer. Chromium passed menu and Ctrl+Shift+V paste into remote
SSH, including paste after a mixed SSH/RDP transport interruption. Copy All
Scrollback remains unavailable in the browser.
Browser reload and temporary transport loss use cookie-session resume and a
60-second native-session retention window. The client restores the authoritative
session roster and fresh terminal/RDP surfaces without replaying input or
mutations. Packaged Chromium SSH interruption and refresh restored the same PTY
and accepted fresh input. A mixed SSH/RDP transport interruption also restored
both sessions and accepted fresh terminal and remote Windows keyboard input. Logout, expiry
and gateway restart end sessions.
For saved passwords, create a Password credential in Credentials and select it
by Reference in the connection profile. Inline credentials are unavailable in
browser profiles. Saved SSH profiles also offer Keyboard Interactive
authentication: enter the SSH username and answer the server prompts when connecting.
This mode uses Prompt credentials and does not read a saved password. Chromium
answered two masked prompts and executed a command in a real Bash terminal.
First-connection host-key acceptance followed by the authentication prompts also passed.
Quick Connect disables Local when the gateway does not advertise terminal
support and shows the reason in the dialog.
The browser UI supports bounded saved Password and unencrypted SSH-key
credential creation, replacement, clearing, and deletion. Chromium connected to a real SSH destination with a browser-managed
key, duplicated the saved profile and restored both sessions after page refresh.
SSH-key deletion removed both the workspace credential and its OS-store secret.
Passphrase-protected key editing and deletion remain unavailable. These operations
use the headless gateway's operating-system credential store; on Linux, the
gateway needs durable private state and an available, unlocked Secret Service
provider. Browser RDP pixel resizing follows the active pane's size and display
scale after DisplayControl becomes ready and the first desktop bitmap arrives,
within 1920 × 1080. Chromium passed
pane-size and display-scale changes with acknowledged native frames and visible
input afterward, initial pane sizing, and fresh reopen.
Browser RDP text clipboard uses explicit Paste text and Copy offered text
actions with a 1 MiB UTF-8 limit. Choose Paste text to send the browser clipboard,
then press Ctrl+V in the remote application. To copy back, copy in the remote
application and choose Copy offered text. Chromium passed a bidirectional round trip
with visible Windows Notepad delivery and exact browser clipboard readback
using origin clipboard permissions and paced fixture input. Chromium qualification
passed the saved password workflow, including an RDP connection using the created credential.
The browser supports additive ConMan JSON imports up to 16 MiB, with a bounded
preview and an explicit commit, followed by a refreshed workspace, plus
secret-free JSON export through an explicit download action. Secret-bearing imports require durable gateway recovery state
and an available credential store. Uncertain commits are queried rather than
retried; unresolved secrets remain guarded until explicitly replaced, cleared,
or deleted. Chromium qualification passed secret-bearing preview/cancellation,
secret-free commit with workspace refresh, and export/download. A separate
Chromium campaign passed a password-bearing import, exact credential-store
persistence across gateway restart, secret-free export, and deletion through
the browser UI with native-store absence verified. The workspace recovery
summary includes guarded import and credential references, including references
whose metadata is absent. Removing an orphaned entry requires confirmation.
Linux service tests verify recovery after SIGKILL at durable import boundaries;
packaged browser crash recovery remains unverified live.
See the [browser build and test guide](spikes/p13-browser-tools/README.md)
for the development workflow and qualification limits.
See the [Linux gateway setup guide](docs/gateway-setup.md) for owner provisioning,
HTTPS deployment, persistent workspace setup and service management.

## Downloads

Rolling builds are published on the [Releases](../../releases) page for:

- Linux x86_64: DEB, RPM, AppImage, portable archive, and static-musl archive.
- macOS arm64: Developer ID-signed and notarized DMG, including `conmanctl`.
- Windows x86_64: Velopack Setup/MSI packages and portable ZIP.

Each release includes SHA-256 checksums. Linux and Windows release executables
are UPX-compressed and verified during packaging; macOS executables are signed
and notarized without UPX.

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

The repository pins Rust 1.96.0 and requires Zig 0.15.2 for the terminal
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
