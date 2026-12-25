# ConMan configuration reference

ConMan stores user preferences in `conman.ini`. Connections and credentials
are deliberately not stored in this file: saved connections (including
per-profile options such as colour labels, SSH keep-alive intervals, and
plain-text SSH startup commands) remain in SQLite, and credentials remain in
the operating system's credential store.

## Location and selection

The default path uses the operating system's per-user configuration directory:

- Linux: `$XDG_CONFIG_HOME/conman/conman.ini`, normally
  `~/.config/conman/conman.ini`.
- macOS: `~/Library/Application Support/conman/conman.ini`.
- Windows: `%APPDATA%\conman\conman.ini`.

Set `CONMAN_CONFIG_PATH` or pass `--config PATH` to `conman` or `conmanctl` to
select another file. The command-line option takes precedence. ConMan does not
search for or migrate older filenames.

Useful commands:

```text
conmanctl config path
conmanctl config validate
conmanctl config validate another.ini
conmanctl config export backup.ini
conmanctl config import backup.ini
```

Export refuses to overwrite an existing output file. Import validates first and
then atomically replaces the selected configuration. Importing a file that
enables or broadens automation requires explicit acknowledgement; see
`conmanctl config import --help`.

## Syntax

The `.ini` extension makes the file easy to recognize and open in a text
editor. ConMan intentionally uses a small, flat key/value format without INI
sections:

```ini
# Lines beginning with # are comments.
theme = system
terminal-theme = dark
font-family = "JetBrainsMono Nerd Font Mono"
scrollback-limit = 10000
always-show-scrollbar = true
```

- Keys are lowercase ASCII letters, digits, and hyphens, and must begin with a
  letter.
- Whitespace surrounding the key, `=`, and value is ignored.
- Quote values when leading or trailing whitespace must be preserved. Inside a
  quoted value, only `\"` and `\\` are escape sequences.
- `#` starts a comment only when it is the first non-whitespace character on a
  line; it is literal inside a value.
- An empty value resets that setting to its built-in default.
- Duplicate keys produce a warning and the final assignment wins.
- Unknown well-formed keys are preserved, which permits manual annotations and
  forward-compatible editing, but they have no effect on ConMan.
- Invalid known values produce a warning and that individual setting uses its
  default. Syntax errors prevent the document from loading.

ConMan preserves comments, unknown keys, ordering, and line endings when it
updates known settings. Writes are atomic and serialized across ConMan
processes.

## Settings

Boolean values are exactly `true` or `false`; values are case-sensitive.

| Setting | Values and default | Effect |
|---|---|---|
| `theme` | `system` (default), `dark`, `light` | Application shell theme. |
| `accent-color` | `blue` (default), `teal`, `green`, `purple`, `system` | Application accent color. |
| `density` | `compact` (default), `cosy` | Application control spacing and density. |
| `terminal-theme` | `dark` (default), `light` | Terminal palette, independent of the application shell theme. |
| `font-family` | Font family name; default `JetBrainsMono Nerd Font Mono` | Terminal font family. |
| `font-size` | Integer `6` through `72`; default `14` | Terminal font size in points. |
| `scrollback-limit` | Integer `0` through `32768`; default `10000` | Maximum exposed history lines for new terminal sessions; `0` disables history. A separate 64 MiB backing limit per session can retain fewer content-dense rows. |
| `always-show-scrollbar` | `true` (default), `false` | Keeps the terminal scrollbar visible when history is available, subtle at rest and emphasized on hover or press. `false` restores activity-triggered fading. Applies immediately to existing terminal panes; also editable under Settings → Terminal. Clicking the track pages one viewport; dragging the thumb scrubs history. |
| `command` | Executable path; empty by default | Local terminal command. Empty uses the platform default shell. Applies to new local sessions. |
| `command-args` | Command-line text; empty by default | Arguments for new local terminal sessions. |
| `working-directory` | Directory path; empty by default | Working directory for new local terminal sessions. Empty uses the user's home directory. |
| `startup` | `clean` (default), `restore` | Start with a clean workspace or restore the previous open tabs, split pane arrangements, saved connections, and local shells on the next launch (unsaved remote Quick Connect panes are omitted). |
| `renderer-backend` | `auto` (default), `software`, `accelerated` | Renderer selection for the next launch. `auto` probes and caches a working backend. |
| `plain-copy-paste-shortcuts` | `true` (default) | Enables context-aware Ctrl+C and Ctrl+V terminal shortcuts in addition to shifted aliases. |
| `copy-on-select` | `false` (default) | Copies a completed terminal selection and clears it after a successful clipboard write. |
| `confirm-close-active-tab` | `true` (default) | Confirms before closing a tab that contains an active connection. |
| `confirm-quit-active-connections` | `true` (default) | Confirms before quitting while connections are active. |
| `auto-accept-ssh-host-keys` | `false` (default) | Automatically accepts and remembers unknown or changed SSH host keys. |
| `auto-accept-rdp-certificates` | `false` (default) | Automatically accepts and remembers RDP certificates that fail normal identity validation. |
| `auto-check-updates` | `true` (default) | Check the selected release channel for updates once per day. |
| `auto-download-updates` | `true` (default) | Download and prepare verified updates in the background when the platform supports it. |
| `update-channel` | Build channel when absent (`stable` or `dev`) | Select the stable or rolling development release channel. |
| `automation-enabled` | `false` (default) | Enables the MCP automation endpoint when the build includes agent mode. |
| `automation-scopes` | Comma-separated subset of `read`, `write`, `execute`; empty by default | Grants MCP automation capabilities when automation is enabled. |

## Keyboard shortcuts

Shortcuts use flat `shortcut-<action>` keys directly in `conman.ini` (no
`[shortcuts]` section header). Canonical modifier order is `Ctrl+Shift+Alt+<Key>`.
Empty values reset an action to its built-in default. Setting an optional action
to `none` explicitly unbinds it; `shortcut-command-palette` and
`shortcut-open-settings` are essential and cannot be unbound (though both can be
rebound to another safe chord). Indexed tab jumping (`Ctrl+1` through `Ctrl+9`)
is fixed and reserved.

| Setting | Default | Essential | Effect |
|---|---|---|---|
| `shortcut-command-palette` | `Ctrl+K` | Yes | Open command palette. |
| `shortcut-open-settings` | `Ctrl+,` | Yes | Open settings. |
| `shortcut-next-tab` | `Ctrl+Tab` | No | Switch to next tab. |
| `shortcut-prev-tab` | `Ctrl+Shift+Tab` | No | Switch to previous tab. |
| `shortcut-jump-to-home` | `Ctrl+0` | No | Jump to Home. |
| `shortcut-new-tab` | `Ctrl+Shift+T` | No | Open new local tab. |
| `shortcut-toggle-side-panel` | `Ctrl+Shift+E` | No | Toggle the side panel. |
| `shortcut-split-right` | `Ctrl+Shift+\` | No | Split right. |
| `shortcut-split-down` | `Ctrl+Shift+-` | No | Split down. |
| `shortcut-close-pane` | `Ctrl+Shift+W` | No | Close focused pane. |
| `shortcut-detach-pane` | `Ctrl+Shift+D` | No | Detach session (keep alive). |
| `shortcut-broadcast-input` | `Ctrl+Shift+B` | No | Toggle broadcast to all panes. |
| `shortcut-zoom-pane` | `Ctrl+Shift+Enter` | No | Zoom focused pane. |
| `shortcut-focus-pane-left` | `Ctrl+Shift+Left` | No | Focus pane left. |
| `shortcut-focus-pane-right` | `Ctrl+Shift+Right` | No | Focus pane right. |
| `shortcut-focus-pane-up` | `Ctrl+Shift+Up` | No | Focus pane up. |
| `shortcut-focus-pane-down` | `Ctrl+Shift+Down` | No | Focus pane down. |
| `shortcut-resize-pane-left` | `Ctrl+Shift+Alt+Left` | No | Resize pane left. |
| `shortcut-resize-pane-right` | `Ctrl+Shift+Alt+Right` | No | Resize pane right. |
| `shortcut-resize-pane-up` | `Ctrl+Shift+Alt+Up` | No | Resize pane up. |
| `shortcut-resize-pane-down` | `Ctrl+Shift+Alt+Down` | No | Resize pane down. |
| `shortcut-find-in-terminal` | `Ctrl+Shift+F` | No | Find in terminal. |
| `shortcut-copy-selection` | `Ctrl+Shift+C` | No | Copy selection (terminal only). |
| `shortcut-paste` | `Ctrl+Shift+V` | No | Paste (terminal only). |

Unsafe or reserved chords (bare non-function keys, `Shift+<non-F>`, `Escape`,
`Meta`/`Super`, OS-reserved `Alt+F4`/`Alt+Tab`/`Ctrl+Alt+Delete`, RDP
`Ctrl+Alt+End`, `Ctrl+1..9`, and terminal-control `Ctrl+<letter>` except
`Ctrl+K`) are rejected by `conmanctl config validate` and fall back with a
warning on startup. Swapping two shortcuts in `conman.ini` is supported without
warnings.

Update preferences are stored now, but automatic updates remain unavailable
until the platform backends and signed release manifests are connected. The
manual check button is disabled when no update worker is present.

Most visual and interaction settings apply immediately when changed through
the UI. Settings explicitly described as affecting new sessions or the next
launch do not retroactively rebuild existing sessions.

## Session restore and saved layouts

When `startup = restore` is set (or **Settings → Startup → Restore last
session** is enabled), ConMan persists the open tabs and their recursive split
pane layouts locally and reopens them on the next launch:

- **What is restored:** each non-Home tab's split directions, divider ratios,
  focused pane, saved connections (SSH, Telnet, RDP, and Local profiles), and
  genuine local shell panes.
- **What is omitted:** unsaved remote Quick Connect panes (SSH, Telnet, or RDP
  without a saved profile) are never persisted or converted into local shells;
  their parent split collapses so surviving sibling panes take the space, and
  tabs with no persistable panes are skipped. Deleted saved connections are
  pruned the same way on restore.
- **Failure handling:** if one pane fails to connect during restore, sibling
  panes stay open and the failing pane uses the normal connection-failure
  presentation. Corrupt or unreadable stored layout data is ignored safely and
  falls back to a clean Home start.
- **Named layouts:** desktop builds also let you save a tab's split arrangement
  under a name (up to 50 machine-local layouts, stored in local app state and
  not included in connection JSON exports) and reopen, rename, or delete it from
  Home or the Command Palette (`Ctrl+K`).

## Security-sensitive settings

Keep both automatic trust settings disabled on untrusted networks.
`auto-accept-ssh-host-keys` accepts changed keys as well as first-seen keys, and
`auto-accept-rdp-certificates` accepts failures such as an unknown issuer,
expiry, hostname mismatch, or a changed saved certificate. They do not bypass
the underlying protocol's cryptography or authentication. Turning either
setting off does not delete identities accepted while it was enabled.

Enabling `automation-enabled` exposes the configured MCP endpoint. Grant only
the minimum required `automation-scopes`; `write` permits data changes and
`execute` permits connection actions.
