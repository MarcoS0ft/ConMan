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

## RDP trust, frame, and input qualification

`browser-rdp-e2e.mjs` is a separate live qualification for the packaged
Chromium application. It drives trusted CDP pointer and keyboard input through
the visible profile editor to rename an existing saved RDP profile. Fixture
setup must preseed that profile and its password credential in the real native
keyring; this driver never creates, replaces, or reads credential material.
Pass the exact existing connection and credential IDs with `--connection-id`
and `--credential-id`. The UI mutation must preserve that object reference and
use `Keep`, then a later WIRE2 workspace snapshot must show the renamed profile
bound to that credential and its username metadata. DTO metadata does not prove
that secret bytes exist: only a correlated RDP `Connected` event for the exact
saved connection, paired with human review of the Windows desktop screenshots,
supports credential-use evidence.

The required action sequence rejects the first certificate challenge, reopens
the saved profile, accepts the second challenge, and closes/reopens a fresh
session. It correlates the same authenticated WebSocket request through WIRE1
ticket/bootstrap, exact profile ID + `Keep` mutation + subsequent snapshot,
saved-row `open_session`, RDP session/generation, CMRF keyframe/delta, and exact
transfer ACKs. The only secret read from stdin is the gateway password. Do not
put it in argv, action JSON, environment variables, or logs.

The action file must be measured from the current package screenshot at
1280×800 CSS pixels and DPR 1. It must include `gateway-password` and
`profile-name` actions, the `wait-for` conditions listed in the harness, one
measured edit-profile path followed by three trusted double-clicks on the
actual saved profile row, and
explicit trusted clicks to reject then accept the certificate. After rejecting
the first certificate, explicitly close that failed session tab and wait for
the correlated `SessionClosed` reply for the exact first session identity. Keep
the bounded 1500 ms actor-reap pause after that reply and before the second
double-click; a delay alone does not prove the backend released the session.
Between
`rdp-before-input` and `delta-acked`, include at least one visible-canvas
pointer action and a keyboard action. `delta-acked` waits for both input classes
to be admitted and a later acknowledged delta whose input ordinal includes
those admissions; an acknowledged startup delta cannot satisfy this stage. The
after-input screenshot must differ from the pre-input screenshot; the evidence
also records admitted pointer/key input and an acknowledged delta frame
correlated to that session. Capture the
`certificate-reject`, `certificate-accept`, `rdp-before-input`,
`rdp-after-input`, and `rdp-reopened` screenshots. The pre-input and reopened
screenshots bind to the latest acknowledged frame for that exact session. That
frame may be a delta after startup; it is accepted only when an acknowledged
keyframe for the same session, stream epoch, and dimensions is retained, and
the latest assembled frame itself is acknowledged. This prevents a screenshot
from being labeled with an older keyframe after newer unacknowledged output.
Coordinates are fixture specific and are not provided as a reusable template.

An optional `viewport` action exercises browser-driven RDP pixel resize after
the accepted session's first acknowledged keyframe and before the pre-input
screenshot. It changes only Chromium's emulated viewport; it does not inject
application or WIRE commands. Use integer CSS dimensions 320–1920 by 240–1080,
DPR 0.5–2, and a physical viewport area no greater than 1920×1080×4 pixels.
The DPR may change while CSS width and height remain the same. A viewport action
produces a target from the RDP pane's physical size; the browser rounds its
target width down to an even value to match DisplayControl encoding.
Follow each action with `rdp-resize-admitted` and
`rdp-resize-frame-acked` waits before another viewport action or the pre-input
screenshot. The observer correlates `ResizeRdpSession` and exact
`RdpResizeAccepted` dimensions to the active session generation, then requires
a complete no-base keyframe in a strictly newer epoch, a greater sequence,
different actual framebuffer dimensions, and its exact ACK. The actual frame
dimensions are reported as server-observed output and need not equal the
requested dimensions because RDP may align or constrain the target size.
Example syntax (geometry only; the UI action file still needs measured trusted
clicks for the fixture):

```json
[
  { "type": "viewport", "width": 1280, "height": 800, "dpr": 2 },
  { "type": "wait-for", "condition": "rdp-resize-admitted", "timeoutMs": 30000 },
  { "type": "wait-for", "condition": "rdp-resize-frame-acked", "timeoutMs": 30000 }
]
```

The profile-edit portion must click the existing profile’s edit control, focus
the name field, send trusted `CTRL+A`, insert the marker, and click Save before
the `profile-saved` wait. Keep the target host, port, and selected credential
unchanged. The profile edit is a context-menu action: right-click the existing
profile row, then left-click its Edit item. Right-click double-clicks are
rejected, and all three saved-session opens must be left double-clicks. Example
action syntax (coordinates are illustrative only):

```json
[
  { "type": "click", "x": 180, "y": 220, "button": "right" },
  { "type": "click", "x": 225, "y": 258, "button": "left" },
  { "type": "key", "key": "CTRL+A" },
  { "type": "profile-name" },
  { "type": "click", "x": 690, "y": 690, "button": "left" }
]
```

Run only against the current disposable package and the live fixture owner’s
loopback certificate and measured action file:

```sh
P13_BROWSER_TMPDIR=/path/to/task-owned/tmp \
node spikes/p13-browser-tools/browser-rdp-e2e.mjs \
  --base-url https://localhost:PORT/ \
  --tls-cert /path/to/task-owned-test-cert.pem \
  --out-dir /path/to/task-owned/evidence \
  --actions-file /path/to/task-owned/rdp-flow.json \
  --marker RDP-UNIQUE-MARKER \
  --connection-id 123 \
  --credential-id 456
```

Provide only the gateway password as one stdin line. IDs must identify the
preseeded profile and its password credential; fixture setup and Windows-side
evidence are owned by the live fixture provider. `--out-dir` must be new and
outside the source tree. The runner uses a fresh private Chromium profile and
removes only that profile on exit.

The observer is deliberately bounded and secret-minimizing: it reassembles
WIRE2 CMRF bytes in memory, records structural metadata and payload hashes, and
discards assembled PNG payloads after ACK correlation. It validates PNG
signatures and IHDR declarations only; it does not verify PNG CRCs or decode
pixels. A changed browser screenshot plus correlated inputs/frame/ACK is
evidence for human review, not a pixel-to-frame decode proof or physical
display timestamp. It does not measure burst behavior or backpressure. A live
run must retain its exact package/server revisions, actions file hash, and
screenshots for review; synthetic observer unit tests do not count as a live
browser result.

The observer also keeps a bounded command trace for `open_session` and
`close_session`: send count, command type, request ID, target or session
identity, and the correlated canonical success type or error code plus a
recognized session failure reason. It discards error messages and all other
reply details. This lets a failed-session retry distinguish a close that was
never sent from a rejected/stale close or a successful close that the runner
did not recognize.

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
  --flow ssh-lifecycle \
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

## Browser transport recovery

Use `--flow ssh-recovery` with an action file that contains the complete
`ssh-lifecycle` sequence above and appends these recovery actions after the
`reopened-marker` screenshot:

```json
[
  {"type":"network-offline"},
  {"type":"wait-for","condition":"transport-disconnected","timeoutMs":30000},
  {"type":"screenshot","name":"transport-disconnected"},
  {"type":"network-online"},
  {"type":"reload-application"},
  {"type":"wait-for","condition":"login-form-visible","timeoutMs":20000},
  {"type":"recovery-password"},
  {"type":"recovery-login"},
  {"type":"wait-for","condition":"workspace-reloaded","timeoutMs":45000},
  {"type":"screenshot","name":"recovery-workspace"},
  {"type":"request-control-click","x":0,"y":0},
  {"type":"wait-for","condition":"recovery-control-granted","timeoutMs":30000},
  {"type":"screenshot","name":"recovery-control-granted"},
  {"type":"click","x":0,"y":0,"clickCount":2},
  {"type":"wait-for","condition":"recovery-session-opened","timeoutMs":30000},
  {"type":"wait-for","condition":"recovery-connected","timeoutMs":30000},
  {"type":"wait-for","condition":"recovery-terminal-ready","timeoutMs":30000},
  {"type":"recovery-command-marker"},
  {"type":"key","key":"ENTER"},
  {"type":"wait-for","condition":"recovery-terminal-marker","timeoutMs":30000},
  {"type":"wait-for","condition":"recovery-terminal-ack","timeoutMs":15000},
  {"type":"screenshot","name":"recovery-marker"}
]
```

The click coordinates for the saved SSH row must be measured from
`recovery-control-granted.png`. Measure a single trusted `request-control-click`
from `recovery-workspace.png` against the visible `Request control` button first.
The runner requires the real outgoing `request_control`, its matching
`control_transfer_requested` result, and `ControlChanged` to
`controlled_by_this_browser` at the incremented lease generation on the exact
replacement WebSocket. Both must follow the request, but the result and
notification may arrive in either order. The authoritative notification is
required to grant control. The runner then captures `recovery-control-granted.png`
before the saved-row double-click; verify that the read-only banner has disappeared.
The fresh SSH open must use that claimed lease generation. A successful request
result by itself never satisfies the recovery gate. `network-offline` uses Chromium's CDP network
emulation and requires the original authenticated WebSocket to close and the
page to show its disconnected state. `reload-application` clicks the visible
Reload control through trusted pointer input. The runner retains the entered
password only in process memory until `recovery-password` places it in the
visible login form through CDP trusted text input; it is then cleared. The
browser process and isolated user-data profile remain the same across reload.

The replacement WSS must be a new CDP WebSocket request ID created after the
trusted Reload action, on the exact loopback gateway origin, and receive HTTP
101. Frames from any other request ID are discarded before either WIRE observer
sees them. The recovery marker is derived uniquely from `--terminal-marker`;
the recovery proof requires the fresh saved-profile session identity, Connected
status, terminal-ready transfer, that marker in a CMTS snapshot, and its matching
ACK on the replacement transport. Gateway sessions are socket-owner-bound, so
the flow opens a fresh SSH session after reauthentication; it does not claim
same-session reattachment. If Chromium's offline emulation does not close the
old socket in the current fixture, the flow fails at `transport-disconnected`.

For a real TCP cut controlled by the isolated fixture runner, replace the
`network-offline` and `network-online` actions in that flow with one
`fixture-transport-cut` action:

```json
[
  {"type":"fixture-transport-cut"},
  {"type":"wait-for","condition":"transport-disconnected","timeoutMs":30000},
  {"type":"screenshot","name":"transport-disconnected"},
  {"type":"reload-application"}
]
```

The driver writes the bounded, secret-free
`transport-cut-request.json` signal in its new evidence directory. The
task-owned external fixture controller consumes that signal to terminate and
restart only the TLS forwarding process while keeping the gateway process
alive. The browser proof still waits for Chromium to report the exact old
WebSocket closed and for the visible disconnected state before using Reload;
the signal file itself is not transport-loss evidence. Do not emulate a
transport cut with application JavaScript, gateway APIs, or injected WIRE
frames. CDP commands have a ten-second request deadline and fail closed if the
page or browser stops responding during reload.

For the control-transfer step in the complete flow, measure the
`request-control-click` point from `recovery-workspace.png` over the visible
Connections or Credentials `Request control` button. The driver fails unless
that trusted click produces one correlated request, its successful result, and
a newer `ControlChanged` on the replacement socket. The result and notification
may arrive in either order, but both must follow the request. The separate
`recovery-control-granted.png` screenshot captures the UI after the authoritative
notification and before opening the saved profile; review it to confirm the
read-only banner is gone. The saved-session open must use the notified lease
generation.

Run the lifecycle-only acceptance mode with `--flow ssh-lifecycle`; run the
reload/re-auth recovery extension with `--flow ssh-recovery` and the appended
steps. Component observer tests validate correlation and rejection rules but
do not establish live transport recovery.

## Browser credential lifecycle qualification

`browser-credential-e2e.mjs` drives Password credential create, replace,
clear, replace, and delete through the real visible Credentials UI. It then
creates the target RDP profile through the visible UI, assigns the created
credential, proves Connected plus a keyframe ACK for that exact profile, closes
the session, clears the credential, replaces it with the target password,
unlinks the profile reference, and deletes the credential. A private native
verifier checks equality or absence through the `--credential-verifier` stdin
contract. The RDP connection and credential IDs are checked against fixture
IDs so the test cannot silently qualify another row.

Provide two newline-separated stdin values in this order: gateway password,
target RDP password. The initial credential password is generated randomly in
process memory; the test never tries it against RDP. Secret actions in the
measured action file use only fixed symbols (`initial-create`, `target-replace`,
`target-replace-again`), and the driver inserts them only into a visible,
focused, empty password field. Do not put passwords in action files, arguments,
environment variables, logs, or screenshots. The WIRE observer reads only
CMW2 headers for `SecretPassword`; it does not retain, hash, or assemble secret
payload bytes. Workspace snapshots are reduced to credential IDs/kinds and
connection object references before evidence is written.

The driver waits for the configured origin and a loaded login form. Click the
gateway password field before `gateway-password`, then click the submit button;
password insertion checks that the exact visible, enabled, empty login field is
focused. A `wheel` action accepts viewport coordinates and a nonzero `deltaY`
up to 4096 pixels in either direction for scrolling the profile editor.
A `click` defaults to the left button; `button: "right"` opens row context menus.
Right-button clicks must be single clicks.

The action file must include the ordered waits `gateway-ready`,
`credential-created`, `create-upload-committed`, `create-verified`,
`credential-replaced`, `replace-upload-committed`, `replace-verified`,
`profile-saved`, `profile-visible`, `certificate-pending`, `challenge-accepted`,
`session-connected`, `keyframe-acked`,
`session-closed`, `credential-cleared`, `clear-verified`,
`credential-replaced-again`, `replace-again-verified`, `profile-unlinked`,
`credential-deleted`, `delete-verified`, and `metadata-clean`. Include
`credential-rdp-connected` screenshot after the acknowledged keyframe. Use
measured coordinates from the actual 1280×800 package UI to open Credentials,
create/edit/delete the credential, create the RDP profile with the symbolic
`target-host` (`10.200.0.103`) and `target-port` (`3389`) fields, choose the
created credential, close the session, and clear the profile reference before
deletion. Between profile visibility and connection, the action file includes
one `certificate-accept` coordinate. The runner clicks it only when the exact
active session has a pending certificate challenge; if the session is already
connected because trust was previously established, it does not click. The
`certificate-pending` and `challenge-accepted` waits bracket that conditional
action. Fixture launch, private verifier, target, and workspace paths remain
owned by the external test setup. Node tests do not establish live browser or
Windows visual proof; review the saved desktop screenshot.

## RDP text clipboard round-trip

`browser-clipboard-e2e.mjs` qualifies both directions of the frozen P13.4
browser/RDP text clipboard contract against the integrated disposable gateway.
It requires a preseeded saved RDP profile, an authenticated fixture that
advertises `text_clipboard`, and coordinates measured from that exact package.
Choose `--scenario small-markers` or `--scenario max-roundtrip` explicitly.
Before opening, the driver verifies the saved profile's connection ID, password
credential ID and exact authorized endpoint `10.200.0.103:3389` against the
authenticated workspace snapshot.
It does not seed an app session or synthesize WIRE1/WIRE2 traffic. The saved
profile must open through the Slint UI and its exact `session_opened` reply
binds the observer to the returned session ID and generation.

The action file is a bounded JSON sequence. It uses named coordinate targets
`password-field`, `login`, `profile`, `certificate-accept`, `paste-menu`,
`paste-text`, `remote-focus`, `copy-menu`, and `copy-offered`; the profile is
opened with a trusted double-click. The fresh fixture's exact RDP session must
issue one certificate challenge; the driver waits for it, performs one trusted
Slint acceptance click, and requires the correlated `ChallengeResponded` before
waiting for Connected and an ACKed keyframe for that exact session generation.
The keyframe wait must complete before the first Windows+R input. The
`remote-focus` click returns focus to Notepad after
the Paste menu action and before trusted Ctrl+V. The
remaining allowed steps are `gateway-password`, fixed `text` tokens (`notepad`
or `remote-marker`), trusted `key` actions (`WIN+R`, `WIN+UP`, `ENTER`,
`CTRL+A`, `CTRL+V`, `CTRL+C`), bounded `wait`/`wait-for` steps, explicit
fixture-only
`seed-browser-clipboard` and `clipboard-readback`, and screenshots named
`notepad-open`, `browser-to-remote`, and `remote-to-browser`. Arbitrary text,
unknown actions, extra properties, out-of-viewport coordinates, and reordered
stages are rejected. The flow opens Notepad using Windows+R, then sends one
balanced Windows+Up chord before the `notepad-open` screenshot to maximize the
new foreground window and keep later measured remote-focus coordinates stable.
It seeds one non-secret browser clipboard marker, invokes the Slint Paste text
action, and uses Ctrl+V in the remote desktop. It then selects/types/copies a distinct
remote marker in Notepad, invokes Copy offered text, and compares the browser
clipboard to that marker without writing the clipboard contents to evidence.
Notepad and the bounded ASCII remote marker use individual trusted key pairs,
including physical Shift presses for capital letters and underscores.
Immediately before trusted Ctrl+C, the observer arms the remote-copy proof.
The fixture drains correlated input replies between balanced characters and waits
150 milliseconds before the next character. It also allows one second after paste
admission for native clipboard publication. This paced test does not qualify
high-rate keyboard throughput; admission alone does not prove a visible paste.
Only the first exact-session clipboard offer notified after that point can
qualify; earlier offers remain protocol-checked, and their later-arriving DATA
cannot satisfy the marker proof.
Failure evidence includes bounded error counts, fixed error categories, and
WebSocket close codes; it never stores raw exception text or close reasons.
Clipboard startup gives isolated Chromium up to 45 seconds to expose DevTools,
including bounded metadata reads. Startup failure labels distinguish waiting for
the port file from waiting for valid metadata. Failures retain a fixed phase and
action index, with a bounded PNG only when the gateway password field is empty.

Example invocation (the test markers are non-secret ASCII fixture values):

```sh
P13_BROWSER_TMPDIR=/path/to/task-owned/tmp \
node spikes/p13-browser-tools/browser-clipboard-e2e.mjs \
  --scenario small-markers \
  --base-url https://localhost:PORT/ \
  --tls-cert /path/to/task-owned-test-cert.pem \
  --out-dir /path/to/task-owned/clipboard-evidence \
  --actions-file /path/to/task-owned/clipboard-flow.json \
  --connection-id 73 \
  --credential-id 74 \
  --expected-host 10.200.0.103 --expected-port 3389 \
  --paste-marker BROWSER_TO_REMOTE_UNIQUE \
  --remote-marker REMOTE_TO_BROWSER_UNIQUE \
  < /path/to/one-line-password-input
```

For `--scenario max-roundtrip`, omit both marker options and use its distinct
action file. The driver requires an advertised 1,048,576-byte clipboard cap,
generates exactly that many ASCII `A` characters locally, and pastes them through
the UI into Notepad. It then selects and copies the received text remotely and
uses Copy offered text to verify the entire browser readback. It requires four
complete WIRE2 DATA records and an ACK in each direction. The action sequence
clears prior Notepad text before paste and never types a million characters.
This gate covers maximum-sized plain text for one session; it does not qualify
high-rate input, simultaneous RDP sessions, or other browsers.

The driver grants `clipboardReadWrite` and `clipboardSanitizedWrite` only to
the exact HTTPS origin in its isolated Chromium process, and resets browser
permissions during cleanup. The browser password comes from stdin only; it is
not accepted in argv/environment and is not persisted. Test markers may appear
in the actual Notepad screenshots, but never in qualification JSON. WIRE2
payload text is compared transiently, transfer buffers are cleared, and the
JSON keeps request/session/transfer identity, byte lengths, hashes and result
flags only. Paste proof requires the matching browser upload request,
`clipboard_upload_ready`, complete `ClipboardText` DATA, server ACK, and
correlated `ClipboardAccepted`; the result explicitly describes that final
message as native actor admission only. Copy proof requires a current offer,
full `ClipboardText` assembly, browser ACK, trusted UI action, and exact
clipboard readback. The captured Notepad screenshots still require
visual review; the script reports `PASS_AUTOMATED_VISUAL_REVIEW_REQUIRED` so
queue admission is not presented as visible remote paste.

For native clipboard diagnosis, set `CONMAN_RDP_CLIPBOARD_DIAGNOSTICS=1` on the
headless gateway process. The disabled-by-default release diagnostic writes
fixed protocol counters and state booleans to stderr every five seconds, capped
at twelve periodic summaries and one final summary per RDP session. It records
no clipboard contents, byte counts, hashes, destinations or session identifiers.
These counters describe protocol stages and do not establish visible clipboard
delivery. Keep diagnostic stderr with the task-owned qualification evidence.

For native resize diagnosis, set `CONMAN_RDP_RESIZE_DIAGNOSTICS=1` on the
headless gateway. Each RDP session reports its first admitted resize once on
stderr, with dimensions and fixed encode, write and frame outcomes. The probe
waits up to 30 seconds for a changed-size published frame; same-size frames
keep that window open. Session teardown also completes the record. It includes
no destination, session identity, protocol payload or raw error text. A socket
write or observed server activation does not establish the requested resize;
qualification still requires the exact acknowledged framebuffer dimensions.

## Native RDP redirect rejection fixture

The [scripted active peer](../../crates/cm-session/src/rdp/tests/redirect_peer.rs)
completes X.224/TLS/MCS/licensing/activation, receives actual Fast-Path input,
and then sends an Enhanced Server Redirection PDU. It checks the pinned decoder
rejection and measures actual accepts on the original endpoint while probing
a same-port loopback redirect canary. Both listeners remain open through the
bounded post-failure window. Run the two tests with
`cargo test -p cm-session --lib rdp::tests::rdp_redirect_peer::`.

An opt-in standalone loopback peer is available through
`cargo run -p cm-session --features rdp-redirect-test-peer --example rdp-redirect-peer`.
Its bounded READY record names the initial and monitored redirect endpoints on
one ephemeral port. It allows up to 120 seconds for the initial browser connection;
subsequent protocol steps retain their five-second deadlines. After activation,
it sends a valid one-pixel bitmap to establish a drawable surface. After decoded
mouse input, it sends the
scripted redirect and monitors both endpoints until exactly
`{"command":"STOP"}` plus a newline and stdin EOF. RESULT reports total accepts
and joined-task flags; success requires one initial connection, zero redials and
zero redirect-destination connections. The feature is excluded from default
production builds.

`browser-rdp-redirect-e2e.mjs` qualifies the browser side against that exact
loopback endpoint. Supply `--rdp-connection-id`, `--rdp-credential-id` and the peer's
`--rdp-port` along with the gateway URL, a fresh output directory, trusted action
file and HTTPS certificate. It checks the saved profile endpoint before opening
with a trusted double-click, then requires a 500 ms settle.
It requires Connected and the exact RDP session's first complete, CMRF-validated
keyframe with its ordinary WIRE ACK before an accepted trusted pointer move. It
then requires that session's failed/setup transition and captures
`redirect-rejected.png` before GUI closure.
Its outcome is `RUN_COMPLETE_AWAITING_NATIVE_RETIREMENT_AND_PEER_REVIEW`; the
coordinator must review the screenshot, actual peer accept totals/join flags and
native gateway retirement. The fixture tests one Enhanced Server Redirection
payload, not every redirection variant.
This is native approved-address/fail-closed protocol proof; it does not enable
redirect support or establish browser presentation, soak or multi-session proof.

## Mixed RDP/SSH ACK fault qualification

`browser-stream-fairness-e2e.mjs` requires `--scenario normal|ack-hold` and opens
exact saved RDP and SSH profiles through trusted browser input. The `normal`
scenario installs no fault hook. It requires one designated accepted RDP key, a
fresh complete frame and its ordinary ACK, fresh SSH marker output and ACK on the
same socket, and exact GUI closure of both sessions. Normal evidence is labeled
`NORMAL_MIXED_MODE`; native actor retirement remains a separate wrapper check.
The `ack-hold` scenario uses the following fault-injection flow. It holds one correlated RDP frame ACK for three seconds
while requiring trusted SSH marker input, rendered output and its presentation
ACK on the same gateway socket. The bounded transport wrapper copies binary
records and adjusts their global record sequence while the ACK is held; it
preserves payloads and fails closed on invalid or discontinuous records.
The SSH command prints two marker fragments through trusted ASCII key events
paced at 70 ms per character, so the complete marker is absent from command
input. The marker must contain 8–16 uppercase letters, digits, `_` or `-`, start
with a letter, and fit the bounded input budget. Invalid markers fail before setup. Its exact output row must
be acknowledged after Enter submission begins and while the RDP ACK remains held.
A page capture listener correlates accepted input and the exact frame notification
before application handlers can send its ACK; the driver independently validates
the completed frame and matching session tuple. The run then requires the released
RDP ACK and exact GUI closure of both sessions.

Run `node browser-stream-fairness-e2e.mjs --help` for fixture arguments. The
private action file must wait for both sessions before `rdp-key`, then perform
`ssh-marker-command` and wait for `ssh-marker-acked` during `fault-ack-held`.
If the RDP profile may need certificate approval, optionally wait for
`rdp-certificate-pending`, wait 400–1000 ms for the prompt to settle, then accept
with a trusted `click` before waiting for `rdp-connected`. Omit that sequence for
a profile whose certificate is already trusted. `DOWNARROW` is a trusted key
event for normal GUI navigation: it focuses the connection tree and selects the
profile rows before Enter opens them. Use measured tab/profile coordinates and
a fresh evidence directory. The gateway password is read from stdin. Chromium
shutdown is verified before deleting its private profile. Evidence is explicitly labeled `FAULT_INJECTION`: this checks
protocol fairness under a bounded ACK stall, not normal GUI acceptance, staging
allocation limits, sustained throughput or the resource soak.

The observer tests use the Rust WIRE2 golden fixtures to validate command nesting
and request/epoch/lease correlation:
`node --test browser-stream-fairness-e2e.test.mjs`.


## Integrated RDP ACK timeout probe

`browser-rdp-timeout-e2e.mjs` is an opt-in Chromium fault probe for one saved
RDP profile and a separate saved SSH profile whose configured host is loopback.
It drops three exact RDP frame ACKs across the existing five-second deadlines,
requires the exact session's `SessionFailed(timeout)` notification, then proves
fresh SSH output and its transfer ACK before closing both exact sessions. The
marker command uses trusted ASCII input paced at 70 ms per character and splits
its output across arguments so echoed input cannot satisfy
the output check. A page capture listener correlates the designated accepted key
and arms each exact frame before application handlers can send its ACK; the
driver independently validates completed frames and retry timing. Bounded transfer
bindings retain each exact frame tuple; retries must be advancing keyframes with
matching session generations. Failure evidence records fixed hook-error labels and
bounded sequence, drop-count, and timing scalars. Browser errors retain only fixed
authenticated-WIRE categories; close diagnostics retain code and reason-byte count
without reason text or payloads. Unrelated WIRE2 records preserve
contiguous sequence numbers.

Run with `--base-url`, `--out-dir`, `--actions-file`, `--rdp-connection-id`,
`--ssh-connection-id`, `--ssh-profile-name`, and `--marker`; HTTPS additionally
requires an absolute `--tls-cert`. `--browser` selects Chromium. The owner password
must arrive through stdin as one bounded newline-terminated line followed by EOF.
Use a fresh private evidence directory outside the checkout and measured GUI
coordinates for the fixed 1280 × 800 viewport at scale 1. `DOWNARROW` is a trusted GUI key event used to focus the connection
tree and select profile rows before Enter opens them. If the RDP profile may need
certificate approval, optionally wait for `rdp-certificate-pending`, wait
400–1000 ms for the prompt to settle, then accept with a trusted `click` before
waiting for `rdp-connected`; omit that sequence for a pre-trusted profile. The
action flow must open both sessions, perform the one designated `rdp-key` and
wait for its exact accepted input before fault injection, then wait for
`rdp-timeout-failed`, select SSH, perform `ssh-marker-command`, wait for
`ssh-marker-acked`, then close each session and wait for its corresponding
`rdp-session-closed` or `ssh-session-closed` condition.

Completion is `RUN_COMPLETE_AWAITING_NATIVE_RETIREMENT_REVIEW`, not a release
PASS. Review the timeout screenshot for visible failure and verify native actor
retirement independently; correlated browser close replies do not prove actor
join. The hook and driver have automated Node coverage; packaged live timeout
qualification remains pending.


## Gateway RDP overload diagnostics

The gateway reports RDP frame coalescing and deferred delivery on stderr with a
fixed scalar schema. Periodic summaries occur no more than once every 30 seconds
when overload occurred; a final summary records remaining offer activity. Fields
include stored/replaced latest frames, awaiting-ACK and rate-limited offers, active
streams, and shared staging ledger used/peak/limit. No payload, destination, session
or transfer identity is logged. Staging counts cover explicitly credited allocations
and remain separate from RSS. Three repeated frame-ACK timeouts produce the
existing visible session Timeout failure and cancel only that generation.

## Concurrent two-RDP qualification

`browser-rdp-two-session-e2e.mjs` requires two distinct saved profile IDs,
credential IDs and expected hosts. Use `--connection-id-a`, `--credential-id-a`,
`--expected-host-a` and the matching `-b` arguments, alongside `--base-url`,
`--tls-cert`, `--out-dir` and `--coordinates-file`. The gateway password is read
from stdin. Profiles and native credentials belong to the private fixture.
The package must advertise RDP, pixel resize and text clipboard.

The strict private coordinate JSON contains `{x,y}` points named
`passwordField`, `login`, `profileA`, `profileB`, `certificateA`, `certificateB`,
`tabA`, `tabB`, `canvasA`, `canvasB`, `pasteMenu`, `pasteText`, `copyMenu`,
`copyOffered`, `closeA` and `closeB`. Its `viewports` object contains separate
`a` and `b` values, each `{width,height,dpr}`. Keep CSS dimensions and measured
points consistent while choosing distinct resize targets.

The driver requires overlapping connected sessions and complete frame ACKs,
per-session trusted input, resize and explicit clipboard round trips. After B
closes, A must pass fresh input/frame and clipboard checks before closing.
`PASS_AUTOMATED_VISUAL_REVIEW_REQUIRED` remains provisional until root reviews
all foreground screenshots. Protocol ACKs alone do not prove visible delivery.

## Read-only process RSS sampling

Run the sampler beside the packaged live workload:

```sh
python3 sample-process-rss.py --gateway-pid PID --browser-driver-pid PID \
  --duration-seconds 1800 --interval-seconds 5 --out NEW_PRIVATE_DIR
```

It records gateway RSS/HWM, driver RSS and the current
Chromium descendants' aggregate RSS/count in `samples.csv` and `summary.json`.
Root PID identities are checked using process start times; reused PIDs or
unreadable live descendants fail the measurement. Output uses private permissions.

This is measurement evidence, not a soak PASS. Reparented processes outside the
driver's current descendant tree are excluded, and summed process RSS may count
shared pages more than once. A passing resource soak also needs the frozen RSS
criteria, staging ledger observations, real input/presentation over the full
interval and session cleanup. Never infer total RSS from the staging budget.


## Staging and native teardown evidence

The packaged generated module `/assets/pkg/conman_web.js` exports read-only
`browser_staging_peak_bytes()` and `browser_staging_used_bytes()`. They measure
credited allocations in the shared 128 MiB browser budget, not process RSS.
An absent authenticated runtime returns `undefined`, distinct from an idle zero.
Read both after exact session closes and before logout drops the runtime; do not
call initialization again when importing the already-loaded module.

The same module exports `browser_rdp_geometry_diagnostic_enable(enabled)` and
`browser_rdp_geometry_diagnostic()`. The diagnostic defaults off; enable it
after the authenticated runtime exists. Its fixed scalar record contains the
active wire session UUID/generation, surface CSS coordinates and dimensions, DPR,
and the latest acknowledged frame epoch/sequence/dimensions. It returns
`undefined` when disabled or when geometry, authority, transport or frame
identity is unavailable. Invalid geometry and session/control transitions
invalidate the cached sample. Diagnostic bounds do not change normal resizing.
Use this record to investigate capture failures; it does not prove exact pixel
equality, compositor presentation or input-to-display latency.

An RDP session close must leave the authenticated WebSocket open. The gateway
cancels partially sent frames before its close reply and retains fully sent
frames under their existing transfer permits until exact ACK, CANCEL, expiry,
or socket teardown. A retiring frame does not promote another frame from the
closed stream. Unknown transfers and ACKs after local cancellation remain
protocol errors. Record socket-close metadata and the fixed wire-error category
when a post-close ledger read is unavailable; an earlier read does not prove
post-close cleanup.

The gateway emits a fixed `native_retirement_summary` on stderr after consuming
completed provider/actor retirement events and removing all session and stream
bindings. Its scalar fields are cumulative retirement total, session/terminal/RDP
binding counts, and native staging used/peak/limit. A session-close reply is not
native retirement proof. Summaries contain no session identities or payloads.
The measurements supplement independent live workload, RSS and visual review.


## Multi-session presentation

The browser UI keeps one active input surface and independent session tabs,
within the advertised eight-session/two-RDP limits. Each tab retains its latest
rendered image and exact session generation. Input, resize and clipboard actions
route to the selected session; authentication decisions and drafts remain bound
to their own sessions. Closing a tab retires only its image credits and session.

A background frame ACK means the complete decoded image was published into that
tab's UI model and is ready for selection. It does not establish that the image
was visible on the active canvas or scanned out by the GPU. Selecting the cached
image does not ACK the same frame twice. Live visual qualification must select
each tested tab and review its foreground screenshots separately.


## Eight-session resource soak

`browser-resource-soak-e2e.mjs` opens two saved RDP profiles and six saved
agent-authenticated SSH profiles in one Chromium page and gateway socket.
The SSH profiles need distinct IDs, names and marker prefixes; they may share a
destination. Native credentials and agent keys belong to the private fixture.
Use the two-RDP arguments/coordinate file above plus `--ssh-profiles-file`.
Run `node browser-resource-soak-e2e.mjs --help` for the complete CLI.

The strict SSH JSON contains `logout: {x,y}` and six `profiles`, labelled `a`
through `f`. Each profile has `label`, `connectionId`, `expectedHost`,
`profileName`, `markerPrefix`, and `{x,y}` points `open`, `challengeAccept`,
`tab`, `canvas`, and `close`. Saved SSH host and ID must match the observed
workspace profile. Measure trusted targets for the complete eight-tab fixture.
Keep fixtures and new evidence directories outside the checkout.

Send the gateway password as the first stdin line. After all eight initial
input/output checks and both RDP clipboard round trips, the driver emits
`RESOURCE_SOAK_READY` with its PID. Start the RSS sampler as a sibling process,
then send one exact newline-terminated JSON line `{"command":"GO"}`. EOF after
that complete GO is valid; incomplete input and trailing bytes are rejected.
The driver emits a steady-state start timestamp for sampling-skew review.

The fixed 1,800-second phase performs 30 cycles with fresh exact-session output
ACKs and checks session and browser health throughout the final idle interval.
SSH markers are split across command arguments, so command echo alone cannot
prove execution. Both RDP sessions require accepted input and a new frame.
After exact closure, it reads browser staging before logout and rechecks browser
errors afterward. The result is
`RUN_COMPLETE_AWAITING_RESOURCE_AND_VISUAL_REVIEW`, never a resource PASS.
Review the frozen pre-run RSS ceilings/growth criteria, both staging ledgers,
actual gateway retirement summaries and foreground screenshots separately.
The harness does not establish browser compatibility or high-rate throughput.

## Browser import and export

Use Import to select a ConMan JSON file, review its profile counts, warnings,
and whether it contains secrets, then choose Commit import. Imports are
additive and limited to 16 MiB; other native import formats are unavailable in
the browser. Cancel discards the preview. Workspace changes or preview expiry
require a new preview before committing.

Use Export, then Download, for a JSON file without passwords or private keys.
The browser does not download automatically. A secret-free export is not a
credential backup.

Secret-bearing imports require an available gateway credential store and
durable recovery state. If the gateway cannot confirm a commit, the browser
queries its outcome rather than replaying the import. If recovery is required,
refresh the workspace and replace, clear, or delete the affected credentials;
unresolved references remain unavailable to sessions. On restart the gateway
retains those guards rather than guessing whether the import committed.

The Connections and Credentials panels show a recovery notice when guarded
references remain. Choose Review to inspect their owners and purposes. Existing
password rows retain their edit and delete actions; SSH key and passphrase rows
can be deleted through recovery. References without metadata offer only a
confirmed removal of the matching secure-store entry. Cancel leaves the entry
guarded. A successful action remains visible until an authoritative workspace
refresh confirms that its guard is gone.

Linux service tests kill an isolated child at durable Prepared, Stored, and
post-commit checkpoints, including an uncertain result after a real SQLite
commit. They verify rollback or committed metadata, persisted test-store state,
and exact-reference guards on reopen. The test store is isolated from the
operating-system credential store; this is not packaged Chromium crash proof.

Component tests and native/WebAssembly compilation pass. Chromium qualification
passed secret-bearing preview/cancel, secret-free commit with an authoritative
workspace refresh, and export/download on the package built from `d6e8ba9`.
The downloaded compact ConMan JSON contained one connection and group, zero
credentials, and no secrets. Two final browser staging reads returned zero use,
with a 16,777,220-byte peak below the 128 MiB cap. Owned browser/gateway/TLS
processes, temporary input/download files, and loopback listeners were cleaned
up. The extra page-unload observation was unavailable; no native destination
session was opened, so the native gateway retirement ledger was unavailable.
A separate Chromium campaign against the same package passed a one-password
credential import, exact native-store value verification, persistence across an
actual gateway restart, explicit secret-free export/download, and deletion
through the browser UI. The final workspace had zero rows in every domain table;
the exact native credential was absent, pending-secret journals were clean, and
SQLite WAL/SHM/journal sidecars were absent. Both browser phases passed mandatory
HTTP-response and wire secret scans with zero runtime exceptions. Synthetic
input/export files, browser profiles, owner-verifier configuration, processes,
and loopback listeners were cleaned up. This proves normal restart persistence;
live crash recovery, calibrated performance, and browser compatibility remain
separate pending gates.
