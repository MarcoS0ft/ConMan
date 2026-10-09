# P13 authenticated browser acceptance driver

`browser-w2-e2e.mjs` drives the real gateway package in a fresh headless Chromium
profile through its visible login form and WebSocket. It does not synthesize a
manifest, authenticated bootstrap, WIRE2 record, workspace, or database row. It
observes browser WebSocket frames in memory, reassembles actual
`WorkspaceSnapshot` transfers, and verifies a marker created by trusted browser
pointer/key/text input against both the disposable SQLite database and a later
server snapshot.

## Prerequisites

- Run from the shared ConMan checkout after the integrated browser package and
  gateway launch path have been assembled. Package builds use the existing
  shared Cargo target directory via the required `--cargo-target-dir` argument;
  package output, generated files, and temporary files stay in a fresh external
  output directory. The gateway must be bound only to a loopback address, with
  a disposable SQLite database whose schema has been initialized. Use the exact
  launch command and credentials provisioning from the gateway owner.
- Node.js 22 or newer, Chromium, Python 3 with its standard-library `sqlite3`,
  OpenSSL, and a writable task-owned temporary directory. No npm dependencies
  are used.
- The database must be an isolated E2E fixture, never a user's working
  database. Keep screenshots and JSON evidence outside the source tree.

The driver rejects non-loopback gateway URLs. It launches its own Chromium
process/profile and removes that profile on exit. It never touches a user's
existing browser profile. A constrained `/tmp` can be avoided with
`P13_BROWSER_TMPDIR=/path/to/task-owned/tmp`.

## UI action file

The Slint workspace is drawn to a canvas, so the group editor controls are
operated with real CDP input at coordinates measured from the actual rendered
page. The action file is ordinary test input, not an application hook. Each
item is one of:

```json
[
  {"type":"click","x":420,"y":180},
  {"type":"text","value":"p13-test-group"},
  {"type":"key","key":"ENTER"},
  {"type":"wait","ms":250}
]
```

Supported keys are `ENTER`, `TAB`, `ESCAPE`, and `BACKSPACE`. Action files may
contain at most 128 steps; text values are limited to 256 characters. Build the
file from a screenshot of the integrated disposable fixture and include the
visible steps to open the group editor, type the exact `--mutate-group` marker,
save, then request a fresh workspace refresh. Do not treat DOM `dispatchEvent`
or direct API calls as UI input.

## Run

```sh
P13_BROWSER_TMPDIR=/path/to/task-owned/tmp \
node spikes/p13-browser-tools/browser-w2-e2e.mjs \
  --base-url https://localhost:PORT/ \
  --tls-cert /path/to/task-owned-test-cert.pem \
  --sqlite-db /path/to/disposable/state.sqlite \
  --out-dir /path/to/task-owned/evidence \
  --mutate-group p13-browser-e2e-UNIQUE \
  --actions-file /path/to/task-owned/group-flow.json
```

`out-dir` must not already exist; create its parent first. The driver fixes the
browser viewport at 1280×800 CSS pixels and DPR 1 so the action coordinates are
repeatable. Use an action file measured for that exact viewport.

For HTTPS, pass the gateway owner's exact test certificate with `--tls-cert`.
The runner verifies that the certificate names the loopback host, computes its
SPKI SHA-256 pin, and gives Chromium only that pin through its isolated-process
`--ignore-certificate-errors-spki-list` option. It does not alter OS or browser
trust stores and never uses the broad certificate-ignore option.

The password is read from a terminal prompt with echo disabled, or as one line
from stdin. It is never accepted in argv or an environment variable. The test
first checks a same-origin build mismatch and an actual browser request from a
second loopback origin, then completes the visible login. It requires the
one-use WebSocket ticket to reject replay, a trusted UI mutation to commit once
to SQLite, a later authenticated WIRE2 workspace snapshot to contain that row,
and the page to enter its disconnected state after the active connection is
taken offline.

## Evidence and limits

`qualification.json` stores route/status/type summaries, browser version,
WebGL2 canvas metrics, WIRE2 record kinds, mutation counts, and screenshot
SHA-256 hashes only. It stores no password, CSRF token, cookie, ticket, WebSocket
body, transfer payload, or raw protocol message. The two PNG screenshots and
summary are mode-restricted. The driver deletes only its own Chromium profile.

This checks browser-observed request/response state, actual binary transfer
assembly, database persistence, and visible UI state. WIRE2 decode/reassembly
is a transfer-delivery proxy; it does not claim physical display scanout or
prove secret operations, credential storage, RDP, clipboard, or SSH session
behavior. A completed run must be paired with its exact server/UI/package
revisions and a visual review of `workspace-after.png`.

## SSH challenge and terminal smoke

`browser-ssh-e2e.mjs` extends the live browser proof through the actual SSH
session UI. It logs in through the same visible form, creates a disposable SSH
profile in the real workspace editor, then opens that profile from the visible
connection tree using trusted input. The saved profile uses Agent auth; this
also proves the normal UI open-session path. Use a fresh package and the
isolated SSH agent/server under the task-owned fixture; the server must accept
only that fixture key. Do not reuse a user SSH agent, known-hosts file,
database, or browser profile.

The action sequence is measured from a real screenshot at 1280×800/DPR 1. It
must create a named SSH profile through the workspace editor with the loopback
host, fixture port and username, select Agent auth, and save it. Wait for the
actual mutation commit and a fresh workspace snapshot containing the profile,
then double-click that visible tree row to open the session. Wait for the actual
SSH host-key challenge, capture it, and accept it through the visible
HostKeyDialog. A double-click is sent as two trusted mouse press/release pairs.
After the actual Connected notification, wait for `terminal-ready`, which
requires a terminal surface for the opened SSH session plus one fully
reassembled terminal transfer and its matching browser ACK. Then send the
marker command to the focused terminal with trusted keyboard down/up events,
without clicking the terminal canvas, and press Enter. Wait for the command's
exact standalone output row and its correlated terminal-snapshot ACK. Example
shape (coordinates must come from the current package's screenshot):

Failure evidence includes capped counts for fixed Runtime exception categories;
it never records raw exception text or stacks. A zero count does not rule out
an internal error that did not surface as a browser Runtime exception.

```json
[
  {"type":"click","x":0,"y":0},
  {"type":"click","x":0,"y":0},
  {"type":"key","key":"CTRL+A"},
  {"type":"profile-name"},
  {"type":"click","x":0,"y":0},
  {"type":"text","value":"127.0.0.1"},
  {"type":"click","x":0,"y":0},
  {"type":"key","key":"CTRL+A"},
  {"type":"text","value":"54181"},
  {"type":"click","x":0,"y":0},
  {"type":"text","value":"msaraiva"},
  {"type":"click","x":0,"y":0},
  {"type":"click","x":0,"y":0},
  {"type":"screenshot","name":"ssh-profile"},
  {"type":"click","x":0,"y":0},
  {"type":"wait-for","condition":"profile-save-committed","timeoutMs":15000},
  {"type":"wait-for","condition":"profile-published","timeoutMs":15000},
  {"type":"screenshot","name":"profile-published"},
  {"type":"click","x":0,"y":0,"clickCount":2},
  {"type":"wait-for","condition":"session-opened","timeoutMs":30000},
  {"type":"wait-for","condition":"host-key-challenge","timeoutMs":30000},
  {"type":"screenshot","name":"host-key-challenge"},
  {"type":"click","x":0,"y":0},
  {"type":"wait-for","condition":"challenge-accepted","timeoutMs":15000},
  {"type":"wait-for","condition":"session-connected","timeoutMs":30000},
  {"type":"command-marker"},
  {"type":"key","key":"ENTER"},
  {"type":"wait-for","condition":"terminal-marker","timeoutMs":30000},
  {"type":"wait-for","condition":"terminal-ack","timeoutMs":15000},
  {"type":"screenshot","name":"terminal-marker"}
]
```

The zero coordinates above are placeholders, not a runnable flow. Opening the
new-profile editor, its Host/Port/Username fields, Agent selection, Save,
saved-row double-click, and host-key acceptance need screenshot-measured
trusted clicks. Do not add a terminal focus click: this
run checks that successful SSH open focuses the real terminal surface. The command marker is supplied with
`--terminal-marker`; the driver expands it to a `printf` command and checks the
decoded CMTS snapshot for a row equal to the marker, so the shell's echoed
command line alone cannot satisfy the check. The observer correlates the
marker-named saved profile to its `open_session` request and successful
`SessionOpened` reply. It then requires that exact session UUID and generation
to have its own SSH host-key challenge, accepted response, Connected state,
marker-bearing terminal snapshot, and ACK for that same snapshot transfer.
Events from other sessions cannot satisfy those checks. Observer session state
is capped at eight distinct session identities and sixteen retained transfers
per session; exceeding a bound fails the run closed. It records sanitized JSON
plus private screenshots and excludes challenge payloads. The deliberately
captured challenge screenshot is private evidence. This proves browser-observed
transfer presentation acceptance, not physical display scanout.

The SSH action file also verifies a real terminal resize and scrollback view,
then closes and reopens the saved profile. After resizing the viewport, send
`terminal-size-report` and wait for `session-resized` and `resize-proof`; the
proof matches the WIRE resize result to a newer acknowledged CMTS snapshot and
the shell's `stty size` output. Press Enter after `terminal-size-report`.
`terminal-history-fill` writes 128 numbered rows and a completion sentinel,
which exceeds the expected terminal viewport after the documented resize.
After `history-produced`, a
trusted `wheel` input scrolls the terminal; `history-visible` requires a newer
acknowledged snapshot with a nonzero scroll offset and the marker visible.
Trusted terminal typing is paced at 35 ms per character so the browser UI can
consume keyboard input without filling its bounded input queue.
Click the session tab's close control and wait for `session-closed`, then
double-click the saved profile row again. The reopened session must have a
different exact session identity (session ID plus generation), connect without another host-key challenge,
become terminal-ready, and display and ACK its own marker. The observer rejects
terminal surfaces or data associated with the closed generation. This lifecycle
checks close and fresh reopen; it does not simulate a browser transport reconnect.

The action file must include these additional steps in order after the initial
`terminal-marker` screenshot: `resize-viewport`, `session-resized`,
`terminal-size-report`, `resize-proof`, screenshot `resize-proof`,
`terminal-history-fill`, `history-produced`, trusted `wheel`, `history-visible`,
screenshot `history-viewport`, click the exact session tab close control,
`session-closed`, screenshot `session-closed`, double-click the saved profile,
then wait for `reopened-session`, `reopened-connected`,
`reopened-terminal-ready`, send `reopened-command-marker`,
press Enter, then wait for `reopened-terminal-marker` and
`reopened-terminal-ack`, and capture
`reopened-marker`. All click and wheel coordinates must be measured from the
current fixture screenshot. Keep the terminal focused for terminal commands;
the lifecycle flow must not add a terminal focus click.

Login waits for visible, enabled controls in the `login-required` state.
Failure evidence includes allowlisted command/result/error counts, the last
sixteen pointer targets, and thirty-two pointer/focus events with their trust flags. These
diagnostics retain categorized DOM targets and canvas bounds, without field
values, arbitrary DOM text, or protocol bodies.

Observer-only correlation and bound regressions can be run without launching a
browser or gateway:

```sh
node --test spikes/p13-browser-tools/browser-ssh-observer.test.mjs
```

These tests check that cross-session evidence cannot complete proof and that
observer state overflow fails closed. They are component tests, not live browser
qualification.

```sh
P13_BROWSER_TMPDIR=/path/to/task-owned/tmp \
node spikes/p13-browser-tools/browser-ssh-e2e.mjs \
  --base-url https://localhost:PORT/ \
  --tls-cert /path/to/task-owned-test-cert.pem \
  --out-dir /path/to/task-owned/evidence-ssh \
  --actions-file /path/to/task-owned/ssh-flow.json \
  --terminal-marker P13SSH20261008
```

The password uses the same hidden terminal/stdin path as the metadata driver.
The qualification JSON excludes passwords, SSH key material, authentication
challenge payloads, cookies, tickets, and transfer bodies. Review the private
`host-key-challenge.png` and
`terminal-marker.png` against the exact package and disposable fixture before
reporting a pass.
