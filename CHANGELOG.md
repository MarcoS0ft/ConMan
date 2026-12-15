# Changelog

Notable changes to Connection Manager, reconstructed from Git history and
maintained here for future builds. Entries describe changes at the time they
were made; later entries can replace earlier behavior.

Dated sections identify the last mainline source checkpoint on each development
date, not published release tags. Versions use that checkpoint's Cargo base,
reachable Git commit count, and ten-character SHA. Headings before 2026-08-28
apply this scheme retrospectively, before Git-derived build versions existed.
Dates come from Git commit dates. Routine merges, formatting, and test-only
follow-ups are grouped with the behavior they support rather than repeated.

Add pending changes under `Unreleased`. For a stable release, move its pending
entries into `## [MAJOR.MINOR.PATCH] - YYYY-MM-DD`, matching the Cargo version and
`vMAJOR.MINOR.PATCH` tag. Stable GitHub releases use the matching version section below as release notes.

## [Unreleased]

## [0.3.0] - 2026-12-14

ConMan 0.3 introduces an experimental browser client for Chromium and a Linux
x86_64 gateway. The Fedora 43 RPM installs the matched gateway and WebAssembly
client. The setup assistant configures the first owner, allowed destinations,
and unattended keyring startup. A separate web archive supports hosting the
same client behind an existing HTTPS reverse proxy.

- [Install the Linux gateway](https://github.com/MarcoS0ft/ConMan/blob/v0.3.0/docs/gateway-setup.md)
- [Integrate the standalone web client](https://github.com/MarcoS0ft/ConMan/blob/v0.3.0/docs/web-client-integration.md)

- Provision a dedicated Linux gateway keyring with an encrypted systemd unlock
  credential for unattended startup and reboot recovery. The headless service
  restarts after keyring failure and stays unavailable when its wallet or unlock
  credential is missing or invalid. Verified on a desktop-less Fedora 43 VM.

### Fixed

- Batch and coalesce browser RDP mouse and keyboard input with admission pacing
  while preserving pointer-button and key-release events.

- Preserve the actual terminal protocol when restoring sessions after browser
  refresh or transport interruption.

- Allow an explicit credential replacement or clear to reconcile its matching
  pending secret-store journal operation.

- Keep WebSocket upgrade responses compatible with HTTPS reverse proxies while
  closing ordinary HTTP connections after their response.

- Keep sequential SSH authentication prompts when the next challenge arrives
  before the previous response acknowledgement.

- Preserve connection ordering when editing a profile within the same group.

### Added

- Saved Telnet sessions through the browser gateway, using the native terminal
  engine, destination policy, and in-terminal login prompts.

- Draggable pane dividers in native and browser split sessions.
- Saved connection references in session snapshots, restoring profile names in
  browser tabs after refresh.

- Explicit Keyboard Interactive authentication for saved SSH profiles, using
  the profile username and server prompts without stored credentials.
- Browser keyboard-interactive SSH challenge responses through bounded,
  session-bound secret uploads with exact prompt order and challenge authority.
- Confirmed deletion of populated groups whose connections use saved credentials,
  inheritance or prompts, without deleting credential objects or OS-store secrets.
  Connections with inline secrets or pending secret recovery need individual cleanup.

- Browser deletion of unencrypted SSH-key credentials through the existing
  recoverable, exact-purpose secret-store transaction. Encrypted-key editing
  and deletion remain unavailable.

- Browser terminal paste through explicit clipboard gestures, with bounded
  session-bound uploads, native bracketed-paste handling and current-session
  completion feedback. Chromium passed menu/shortcut paste into remote SSH and
  paste after a mixed SSH/RDP transport interruption.
- Browser cookie-session resume and 60-second native-session retention across
  transport loss, with authoritative session restoration and fresh surfaces.
  Packaged Chromium SSH interruption and refresh restored the same native PTY;
  a mixed SSH/RDP interruption restored both sessions and accepted fresh input.
- Browser saved-session split placement, per-pane RDP geometry and unencrypted
  SSH-key credential creation, replacement and clearing. Packaged Chromium passed
  actual SSH-key authentication, profile duplication and page-refresh recovery;
  passphrase-protected key editing remains unavailable.
- Bounded terminal-history search with revision-bound pages, cancellation and
  explicit retry after stale, expired or limited results. Native Copy All uses
  a separate bounded export. Browser search is enabled for SSH and Telnet
  sessions; packaged Chromium remote SSH and disposable Telnet history search passed.
- Saved SSH password authentication through the gateway credential store,
  with credential-kind validation before connection dispatch.
- Browser terminal text selection and bounded selection/visible-screen copy
  through explicit browser clipboard actions. Packaged Chromium selection and
  exact clipboard readback passed against remote SSH.
- Browser wire schema 2 with an explicit terminal content revision, separate
  from surface publication sequence, and strict typed history-search operations.

- Browser Quick Connect for temporary SSH and RDP password sessions, without
  saved connection rows or credential-store writes. Session admission and
  password uploads are bounded and canceled on authentication or control loss.
  Chromium live RDP qualification reached the Windows desktop and confirmed
  session close and native resource cleanup. SSH Quick Connect reached a real
  Bash PTY on a temporary local SSH server, with browser command entry and output
  visually confirmed. Chromium also connected to a real remote SSH destination
  and showed typed PowerShell command output through the native gateway.
- Browser ConMan JSON import with a bounded preview and explicit commit, plus
  secret-free JSON export and download. Secret-bearing imports use durable
  gateway recovery records, with exact-reference guards and explicit recovery.
  Lost commit replies can be queried without retrying the mutation. Chromium
  qualification passed preview/cancel, secret-free import with workspace
  refresh, and export/download. A separate campaign passed password-bearing
  import, credential-store persistence across gateway restart, secret-free
  export, and browser UI deletion with native-store absence verified. Live
  crash recovery remains pending.
- Show complete guarded secret references in the workspace recovery summary,
  with explicit confirmation before deleting entries whose metadata is absent.
  Linux service tests cover SIGKILL before and after import commit. Packaged
  browser crash recovery remains unverified.
- Independent browser session tabs, with background frame updates, per-session
  authentication prompts, and exact session routing for input and closure.
- Read-only browser staging usage and peak counters, plus gateway summaries
  after completed native session retirement and stream-binding cleanup.
  These expose allocation credits and teardown evidence separately from RSS.
- Bounded gateway RDP overload summaries on stderr, including shared staging
  usage and peak accounting. These counters describe allocations with explicit
  credits; they do not measure total process RSS.
- Browser Request control action for reclaiming an inactive gateway connection
  after reload and sign-in, before opening a fresh saved session.
- Chromium qualification passed group and SSH Agent-profile creation, editing
  and deletion, plus preference persistence through gateway restart and
  restoration. The isolated workspace ended with no saved rows or recovery
  references; password-bearing connection deletion still needs separate qualification.
- Browser RDP session support through the headless gateway, with certificate
  decisions, bounded keyframe and delta delivery, and keyboard and pointer input.
  Up to two RDP sessions share the eight-session limit, with independent resize
  and clipboard state, a per-session 1920 × 1080 maximum and a combined
  4,147,200-pixel budget. Concurrent live qualification remains pending.
  Profiles use a saved password credential. The browser UI now supports bounded saved
  Password credential creation, replacement, clearing, and deletion through
  the headless gateway's operating-system credential store. Linux requires
  durable private state and an available, unlocked Secret Service provider.
  Unencrypted SSH-key credential editing is implemented with live verification
  pending; passphrase-protected key editing remains unavailable. Chromium qualification passed password creation, replacement,
  clearing and deletion, including an RDP connection using the created credential.
- Browser RDP pixel resize from the active pane's size and display scale, gated
  by DisplayControl readiness and bounded to 1920 × 1080. Resize acceptance
  confirms command admission; acknowledged native frames confirm the actual
  dimensions. Chromium passed pane-size and display-scale changes, visible
  keyboard/pointer input afterward, initial pane sizing, and fresh reopen.
- Browser RDP text clipboard with explicit Paste text and Copy offered text
  actions, a 1 MiB UTF-8 limit, and exact session/control ownership checks.
  Chromium passed visible Windows paste and exact browser clipboard readback
  for one session with origin clipboard permissions and paced fixture input.

### Fixed

- Restore the selected Dark or Light appearance after browser reload.
- Let imported Prompt profiles explicitly choose a saved credential in the
  browser connection editor.

- Saved SSH public-key profiles resolve their selected or inherited key credential
  before persistence, preventing invalid references from blocking workspace loading.
- Browser Duplicate opens a new profile draft and preserves hidden settings;
  unsupported inline credentials and browser Local copies show an actionable error.

- Keep split-pane keyboard focus and session actions on the clicked pane when
  the pointer crosses another pane, and balance captured input on focus changes.
- Search the entire retained terminal history when starting a new Find query.
- Use actual terminal surface dimensions for pointer selection and keep a failed
  split pane's status and close action separate from its live siblings.
- Forward asynchronous gateway commands and completions so browser terminal
  search reaches the native history service.
- Map terminal selection against the displayed surface size and retain separate
  RDP geometry for each split-pane session.
- Dismiss completed browser control-request notifications and wire toast timer
  and dismiss-button callbacks.
- Hide unsupported Inline credential entry in browser connection profiles;
  saved passwords use reusable Password credentials selected by Reference.

- Accept validated SSH and RDP Quick Connect password uploads at the protocol
  handoff instead of rejecting their consumer type as revoked authority.
- Wire the browser Quick Connect button to open its connection form.

- Validate browser startup against manifest schema 2 in both JavaScript and WebAssembly.

- Accept the gateway's Quick Connect password capability during browser sign-in
  so the authenticated workspace can load.

- Keep RDP clipboard staging available when concurrent sessions remove the same
  inspected stale temporary directory during startup.

- Delete saved connections with inline passwords through a typed recovery
  journal, preserving exact connection-secret ownership across interrupted
  deletion and retry. Service tests cover restart and journal-write failures;
  packaged browser qualification remains pending.

- Prevent the browser canvas focus outline from covering the rightmost RDP
  pixel column.
- Disable Quick Connect's Local option when browser terminal capability is
  unavailable, including keyboard and accessibility actions.
- Allow browser deletion of connections without inline secrets while preserving
  reusable credentials and their stored secrets.
- Refresh the browser workspace after a confirmed import so newly imported
  connections and groups appear without reloading the application.
- Defer initial RDP resize requests until the first desktop bitmap, retaining
  the latest requested size while the remote desktop starts rendering.
- Keep the browser connection alive when closing an RDP session with an
  announced frame still in flight. Cancel unsent chunks before acknowledging
  closure and finish exact acknowledgments for frames already sent.
- Acknowledge closure of the exact failed browser session after native
  cancellation or retirement, while rejecting stale or unrelated session
  identities and keeping close acknowledgments separate from native teardown.
- Preserve the browser connection when an exact, recently acknowledged transfer
  receives its one late sender cancellation, allowing RDP frame retries after
  an acknowledgement timeout while other sessions remain active.
- Preserve admissible native session input during brief queue-bookkeeping
  contention instead of reporting a spurious resource-limit failure.
- Restore browser keyboard focus after a session-tab switch once the selected
  session surface has mounted.

- Release browser transfer assembly ownership after final DATA while retaining
  the completed payload until acknowledgement, allowing other sessions to
  receive updates while a presentation ACK is pending.
- Queue browser workspace refresh DATA with ongoing media transfers so a
  refresh can wait for the active transfer without closing the socket.
- Defer browser terminal, RDP, and clipboard DATA while another transfer is
  active on the same socket, preserving queued updates instead of closing
  the gateway connection.
- Report repeated browser RDP frame-acknowledgement timeouts as a visible
  session failure before cancelling the affected session.
- Preserve the exact session binding when completing a browser RDP clipboard
  offer after its ACK, avoiding a connection close before Copy offered text.
- Return the clipboard-specific admission result for browser RDP paste so the
  browser can correlate the accepted upload without a protocol error.
- Register browser RDP clipboard paste transfers once when upload readiness
  arrives, so DATA can be sent without closing the gateway connection.
- Wire the browser RDP session action menu and its keyboard ownership through
  the shared application UI, including local Escape dismissal.
- Report the browser RDP pane's initial geometry after mounting, before the
  first frame, so opening a session can adapt without a user viewport change.
- Preserve password input purpose in the browser's hidden Slint input, and
  clear that input when its field loses focus.
- Allow new browser password credentials through the shared editor and align
  unused credential purposes across the UI, wire validation and gateway.
- Save new browser connection profiles with a selected saved credential without
  sending an invalid inline-secret clear request.

## [0.2.0] - 2026-10-07

### Added

- First stable desktop release for Linux x86_64, macOS arm64, and Windows x86_64,
  including saved Local, SSH, Telnet, and RDP connections, tabs and split panes,
  reconnect, targeted input broadcast, terminal history and search, native
  credential storage, `conman.ini` preferences, and `conmanctl` administration.
- Import ConMan JSON/CSV, RoyalTS JSON, and encrypted mRemoteNG XML connections.
- RDP text/file clipboard redirection, dynamic resizing, secure attention, and
  remote cursor rendering.
- Native Linux packages, signed/notarized macOS DMG, Windows Velopack Setup/MSI
  packages, portable archives, checksums, and dedicated Sparkle signing.

### Limitations

- Automatic updates remain unavailable in the application. Browser and gateway
  foundations do not yet provide a working web client.

### Fixed

- Release workspace locks immediately when their guard drops, even while a
  duplicated or briefly inherited file handle remains open.
- Render remote RDP cursors correctly and return terminal views to the live
  cursor when typing or pasting.
- Allow SSH password logins to servers that require keyboard-interactive
  password challenges, including current FortiMail and FortiAuthenticator
  firmware, without answering OTP or password-change prompts automatically.
- Give Windows MSI packages increasing build versions for development revisions
  and patch releases, with stable builds ordered after the same development
  revision, and verify the generated installer's version.

## [0.1.0-dev.406+g50042eeaa8] - 2026-10-06

### Added

- Add update preferences, signed-manifest validation, update state handling,
  Linux staging and installation detection, Windows lifecycle hooks, and a
  macOS Sparkle bridge. Automatic updates remain unavailable in the application;
  shared update manifests and signatures are not yet published.
- Add shared application-service, browser protocol, and gateway foundations.
  The browser shell remains inert; this is not a usable web client yet.

### Changed

- Replace Windows NSIS installers with pinned Velopack Setup/MSI packages,
  full update packages, and portable ZIPs.
- Package native updater artifacts and publish macOS appcasts after packages.
- Route native workspace operations through the shared application service and
  UI controller, and consume the newest terminal/RDP surfaces during UI ticks.

### Fixed

- Display remote RDP resize, divider, text, and hand cursors, preserving
  hotspots and hidden states across tabs and split panes. Fixes #2.
- Return terminal views to the live cursor immediately when typing or pasting
  from scrollback, including when input is not echoed. Implements #1.
- Preserve full-width connection and credential IDs in UI operations.
- Retain completed workspace/editor results during service failures and UI
  refreshes, and correlate pending editor drafts with their results.
- Correct browser canvas resize sizing in the development shell.

### Security

- Bound application requests, workspace snapshots, and browser frame/control
  records; validate gateway authentication and protocol input strictly.
- Require the application service to use a host-acquired workspace guard and
  reject invalid stored credential-source combinations.
- Require the exact JSON manifest media type and avoid repeated secure
  temporary-directory scans.

## [0.1.0-dev.368+ga3009e882c] - 2026-09-08

### Changed

- Keep the terminal scrollbar visible by default with subtle resting contrast,
  emphasize it on hover or press, and offer activity-triggered fading as an option.

### Fixed

- Make scrollbar tracks clickable across their full width, page by one viewport
  without losing position, keep dragging stable, and synchronize thumb updates.
- Isolate concurrent Zig caches and dependency build graphs, and use a compatible
  macOS SDK for native builds.

## [0.1.0-dev.363+g3622ba33bb] - 2026-09-05

### Fixed

- Wire terminal scrollbar scrubbing to real scrollback offsets and synchronize
  viewport state when switching terminal tabs and panes.

## [0.1.0-dev.362+g03006f1b37] - 2026-08-31

### Changed

- Simplify Home by removing redundant Quick Connect controls, limiting recent
  connections to ten, and allowing vertical scrolling in compact windows.
- Publish project guidance and security reporting instructions.

### Security

- Keep builder home, checkout, and Zig paths out of release executables.

## [0.1.0-dev.352+gc8ca282456] - 2026-08-30

### Added

- Add mouse tab reordering, Ctrl+Tab switching, Ctrl+0 for Home, and Ctrl+1
  through Ctrl+9 for direct access to connection tabs.
- Add native Linux DEB, RPM, AppImage, portable, and static-musl packages;
  macOS DMGs with a bundled `conmanctl` installer; and Windows NSIS installers
  and portable ZIPs. Windows packaging is replaced by Velopack on 2026-10-06.
- Add Developer ID signing, notarization, stapling, and Gatekeeper validation
  for macOS rolling builds, and include licenses, font notices, and checksums
  with native packages.
- Add independent lab-mode settings to automatically trust and remember SSH
  host keys and RDP certificates.

### Changed

- Remove the unused activity-bar placeholder and the hard-coded Launchpad
  split-connection action.
- Store Linux credentials persistently in the freedesktop Secret Service,
  requiring a running, unlocked provider rather than a session-only keyring.
- Use the macOS data-protection Keychain, shared by the signed GUI and bundled
  CLI through an explicitly authorized Keychain Access Group.

### Fixed

- Unify keyboard and mouse tab activation, preserve focus on repeated shortcuts,
  keep Home pinned, and show tab drag source/destination previews.
- Ship required redistribution notices and accept verified static-musl PIE output.

### Security

- Keep identity auto-accept disabled by default, warn and audit when enabled,
  and fail when an accepted identity cannot be remembered.
- Require separate GUI and CLI provisioning profiles authorizing their shared
  Keychain Access Group before producing signed macOS packages.

## [0.1.0-dev.338+gdfd4565397] - 2026-08-28

### Added

- Add editable `conman.ini` preferences, keeping saved connections in SQLite,
  secrets in native credential stores, and machine-local state separate.
- Add `conmanctl` connection/configuration import, export, inspection, validation,
  and shell completion, plus GUI `--config` and `--database` overrides.
- Add application branding, platform-aware local-shell hints, build identity
  display, and Git-derived development versions based on the new `0.1.0` base.
- Add configurable terminal history, plain Ctrl+C/Ctrl+V aliases, tracking-aware
  pointer paste, copy-on-selection, close confirmations, and protocol-specific
  session actions.
- Add versioned cross-platform release archives. Linux and Windows release
  executables use checksum-verified UPX compression; macOS does not use UPX.

### Changed

- Keep terminal colors independent of the application light/dark theme.
- Scope single-instance activation to the selected configuration and database.
- Make connection imports transactional and secret-inclusive exports fail when
  a requested secret cannot be retrieved.
- Bound terminal history to a configurable 10,000-line default with an
  independent 64 MiB backing limit per session.

### Fixed

- Show native error dialogs with sanitized technical details and relevant paths
  when application startup fails.
- Ignore standalone modifier presses without breaking terminal clipboard aliases.
- Preserve physical RDP modifier chords and translate Ctrl+Alt+End at the client;
  Session Actions now sends the actual Ctrl+Alt+Delete sequence.
- Keep session-action menus compact and anchored to their tab-strip trigger.
- Restore command-palette keyboard ownership, Escape handling, and empty search
  state on reopen, without leaking keys to terminal sessions.
- Report consistent physical CSV source-line numbers for LF and CRLF input.

### Security

- Harden configuration and instance coordination against symlink, reparse-point,
  replacement, and concurrent-writer attacks.
- Replace changed SSH trust entries atomically while leaving the user's OpenSSH
  `known_hosts` file read-only.

## [0.0.0-dev.311+g57075f2e79] - 2026-08-27

### Added

- Add reliable bidirectional RDP text and file clipboard redirection, including
  Windows virtual files for nested RDP sessions.
- Add Linux, macOS, and Windows build/test CI jobs.

### Fixed

- Keep dense shell, settings, palette, and dialog layouts reachable, and settle
  split-pane geometry after layout changes.
- Preserve saved profile titles across launches, reconnects, and pane promotion.
- Make Ctrl+K global and forward RDP modifiers without spurious characters.

### Security

- Stage redirected clipboard files securely, bound protocol work, clean up
  transfer leases, and avoid logging clipboard payloads.

## [0.0.0-dev.308+g90b79e1a2e] - 2026-08-26

### Added

- Shape complete terminal graphemes using bundled and installed font fallback,
  and add live system-font selection.
- Import RoyalTS Telnet profiles and confirm recursive connection-group deletion.

### Fixed

- Restore terminal mouse selection and improve font/settings scrolling behavior.

## [0.0.0-dev.306+ge55c422ff1] - 2026-08-25

### Added

- Add Telnet profiles, imports, protocol negotiation, interactive sessions,
  connection editing, and terminal UI integration.

### Fixed

- Keep xrdp sessions connected during RDP resize.
- Dismiss terminal selection on a plain click.
- Preserve promoted split-pane session state.
- Validate Telnet import invariants, bound transport queues, retain progress
  under saturation, and keep buffer search nonblocking.

## [0.0.0-dev.293+gb5b63aa2aa] - 2026-07-10

### Changed

- Build the x86_64 terminal library for the explicit x86_64-v3 CPU baseline,
  rather than the builder's native CPU.
- Disable ANSI console colors when stderr lacks ANSI/VT support.

### Fixed

- Restore connection and credential row context menus.
- Treat clean SSH exit/disconnect as a normal closed session.
- Clear stale remote frames when opening another session.

## [0.0.0-dev.285+g271428707b] - 2026-07-09

### Added

- Add reusable-reference and connection-inline credential modes, with native
  credential-store lookup and cleanup when switching away from inline secrets.
- Wire CSV and mRemoteNG XML import into the file picker, including password
  prompts for encrypted mRemoteNG input and inline per-connection passwords.
- Add optional agent-mode settings, active-state indication, and execution-scope
  enforcement; agent mode remains off by default.
- Add mid-session RDP resizing through DisplayControl, including bounded
  reactivation, timeout diagnostics, and an escape hatch for unsupported servers.
- Add tab context menus, per-pane disconnect, a Home tab pill, and live connection
  status indicators in the saved-connection tree.
- Extend credential, startup, import, and connection timing diagnostics without
  exposing credential values.

### Fixed

- Keep connection/credential hover controls clickable and stable, and prevent
  reconnect, tab-switch, and connecting/error content from bleeding across tabs.
- Keep dialogs opaque and clear inline passwords on cancel or dismissal.
- Copy inline secrets when duplicating connections and count connection secrets
  in import summaries.
- Register the RDP DisplayControl channel so negotiated resize requests are sent.

### Security

- Enforce automation batch/path boundaries and execution scope for launch,
  broadcast, reconnect, and connect-in-split operations.

## [0.0.0-dev.218+g0f7e0a2d85] - 2026-07-08

### Added

- Add accessible roles, labels, stable element identifiers, and in-process UI tests.
- Add optional MCP automation, disabled by default.
- Cache renderer-backend decisions and expose renderer selection in Settings.
- Add RoyalTS JSON, ConMan CSV, and encrypted mRemoteNG XML import support in
  storage; CSV/XML file-picker wiring follows on 2026-07-09.
- Add RDP CredSSP/NLA authentication for NLA-required servers.
- Add file-backed debug logging and credential-backend, database, import/export,
  local-shell, SSH, and RDP timing diagnostics.

### Fixed

- Negotiate RSA SHA-256/SHA-512 signatures for SSH RSA public-key authentication.
- Authenticate credentialed connections with the stored credential's username.
- Keep Home correctly titled and stop seeding demo connections in ordinary builds.
- Render RDP frames opaque to avoid black screens and size connections to their
  actual pane, including connect-in-split.
- Stabilize connection-row hover actions; single click selects and double click
  launches the selected connection.

### Security

- Keep password cleartext out of accessibility values and remove internal
  CredSSP protocol traces from user-facing authentication errors.
- Remove real environment secrets and addresses from tracked QA fixtures.

## [0.0.0-dev.155+g2b2fa219de] - 2026-07-07

### Changed

- Use a two-column application shell with full-height navigation and a separate
  tab, session, and status area.
- Improve profile/group editors with opaque cards, bounded scrolling, reachable
  RDP fields, and quieter light-theme chrome.

### Fixed

- Cancel connecting sessions explicitly and abort them when their tab closes.
- Explain unsupported legacy-only RDP security and wrap long error messages.
- Synchronize native-widget color schemes with the application theme.

## [0.0.0-dev.136+g0a01bb1c7b] - 2026-07-04

### Added

- Probe accelerated rendering at startup and automatically fall back to software
  rendering when the graphics backend is unusable.

## [0.0.0-dev.133+g802ba43bcd] - 2026-07-03

### Added

- Add terminal scrollback scrolling and whole-buffer search.
- Support multiple split panes, RDP inside panes, and targeted input broadcast.
- Add RDP reconnect and protocol selection in Quick Connect.

### Changed

- Route session creation through a shared provider interface.

## [0.0.0-dev.122+gae13b3a509] - 2026-07-02

### Added

- Add structured logging and native file dialogs for connection import/export.
- Add a resizable, collapsible sidebar with persisted width and direct keyboard
  shortcuts for tab navigation and sidebar toggling.
- Add terminal selection, shared clipboard copy/paste, and bracketed paste when
  requested by the running terminal application.
- Resolve stored passwords and SSH keys at connect time, and support SSH
  keyboard-interactive prompts and the Windows SSH agent.
- Add recent connections, a Home launchpad, and optional session restoration.
- Follow the application theme in terminals and expose the OS accent color in
  Settings; independent terminal colors follow on 2026-08-28.
- Add connection/credential context menus and connect-in-split for local/SSH profiles.

### Fixed

- Show actual session status and honest connecting/error overlays.
- Restrict session overlays to their pane and avoid unnecessary selection redraws.

### Security

- Restrict environment-driven identity auto-accept hooks to debug builds.
- Bound single-instance coordination reads and write timeouts.

## [0.0.0-dev.80+ga9848fc1fb] - 2026-07-01

### Added

- Add a single-instance guard and activate the existing application on a
  second launch.
- Add an optional in-app QA endpoint and scripted UI scenarios.

### Changed

- Split UI controller responsibilities into modules and strengthen SSH/RDP
  loopback and certificate-trust regression coverage.

## [0.0.0-dev.66+g652e0a5af8] - 2026-06-28

### Added

- Store connections and credential metadata in SQLite and secrets in native
  credential stores; persist the application database between runs.
- Add connection/credential trees, editors, filtering, keyboard navigation,
  toasts, tooltips, and a searchable command palette.
- Add JSON connection import/export, SSH Quick Connect and host-key prompts,
  and saved-connection launches.
- Add RDP sessions, certificate trust prompts, desktop display, and text clipboard
  redirection; more reliable file/text redirection follows on 2026-08-27.
- Add split panes, input broadcast, detached sessions, and reattachment.
- Add persistent application settings, density controls, theme tokens, and
  cross-platform icon fonts.

### Fixed

- Keep RDP pointer scrolling tied to desktop coordinates and report connection
  failures instead of presenting failed launches as live sessions.
- Restore palette focus, split-session reattachment, broadcast/focus shortcuts,
  background pane-count badges, and first-run initialization guards.

### Security

- Write remembered RDP certificates atomically.

## [0.0.0-dev.16+gb3e08efe3f] - 2026-06-27

### Added

- Create the Rust workspace, connection/credential models, terminal engine,
  native application shell, and local PTY terminal tabs.
- Add SSH session transport and bundled Nerd Font terminal rendering.

### Fixed

- Keep terminal glyphs at fixed cell sizes during resize, avoid stale stretched
  frames, reuse shared font data, and reuse available terminal tab numbers.
- Debounce terminal resize and respond to ConPTY terminal queries to avoid
  delayed Windows shell startup.
- Hide the extra Windows console for release GUI builds.

### Changed

- Automate Zig/terminal-library setup and copy the Windows terminal DLL beside
  the executable during builds.

[Unreleased]: https://github.com/MarcoS0ft/ConMan/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/MarcoS0ft/ConMan/compare/v0.2.0...v0.3.0
[0.1.0-dev.406+g50042eeaa8]: https://github.com/MarcoS0ft/ConMan/commit/50042eeaa8850447c960cad0bde1a7afe9256385
[0.1.0-dev.368+ga3009e882c]: https://github.com/MarcoS0ft/ConMan/commit/a3009e882ca179e652de2923f336fede634d9bff
[0.1.0-dev.363+g3622ba33bb]: https://github.com/MarcoS0ft/ConMan/commit/3622ba33bb5b01884e42165e590aef88cdf74caa
[0.1.0-dev.362+g03006f1b37]: https://github.com/MarcoS0ft/ConMan/commit/03006f1b375fdeafc7958c27b7b601ac1138d8af
[0.1.0-dev.352+gc8ca282456]: https://github.com/MarcoS0ft/ConMan/commit/c8ca282456a8302c571de553321ce8b105719f3e
[0.1.0-dev.338+gdfd4565397]: https://github.com/MarcoS0ft/ConMan/commit/dfd4565397fb62213792668d7d6128e2d5d7f522
[0.0.0-dev.311+g57075f2e79]: https://github.com/MarcoS0ft/ConMan/commit/57075f2e79362a1958b8dfec661f97f49cf25bd8
[0.0.0-dev.308+g90b79e1a2e]: https://github.com/MarcoS0ft/ConMan/commit/90b79e1a2e6e7a3033a1ae764f15afb7d0667878
[0.0.0-dev.306+ge55c422ff1]: https://github.com/MarcoS0ft/ConMan/commit/e55c422ff1eeda0d21d36feeeb5efb7184e6a2d4
[0.0.0-dev.293+gb5b63aa2aa]: https://github.com/MarcoS0ft/ConMan/commit/b5b63aa2aa17e5817bcb55d0fa93599efbda1dab
[0.0.0-dev.285+g271428707b]: https://github.com/MarcoS0ft/ConMan/commit/271428707bfe5363081dad3a17fab613399ae9fb
[0.0.0-dev.218+g0f7e0a2d85]: https://github.com/MarcoS0ft/ConMan/commit/0f7e0a2d850d9d18ca57deb1274a4dbe9a15824f
[0.0.0-dev.155+g2b2fa219de]: https://github.com/MarcoS0ft/ConMan/commit/2b2fa219dede47db3bbe85e0c3bc5baaeecde51a
[0.0.0-dev.136+g0a01bb1c7b]: https://github.com/MarcoS0ft/ConMan/commit/0a01bb1c7b13b28fb096980d2313d33178005e4e
[0.0.0-dev.133+g802ba43bcd]: https://github.com/MarcoS0ft/ConMan/commit/802ba43bcde129202e0a953d53fad46675dc1f6a
[0.0.0-dev.122+gae13b3a509]: https://github.com/MarcoS0ft/ConMan/commit/ae13b3a509fe47c23d92625ed62e0111b83f8b12
[0.0.0-dev.80+ga9848fc1fb]: https://github.com/MarcoS0ft/ConMan/commit/a9848fc1fbb82765779a9469eb781d5299e38045
[0.0.0-dev.66+g652e0a5af8]: https://github.com/MarcoS0ft/ConMan/commit/652e0a5af8e409376379285477841d24abd0f7c0
[0.0.0-dev.16+gb3e08efe3f]: https://github.com/MarcoS0ft/ConMan/commit/b3e08efe3f6d3b6360da8a2df0d39a5087f04e29
