# P13 authenticated browser acceptance driver

`browser-w2-e2e.mjs` drives the real gateway package in a fresh headless Chromium
profile through its visible login form and WebSocket. It does not synthesize a
manifest, authenticated bootstrap, WIRE2 record, workspace, or database row. It
observes browser WebSocket frames in memory, reassembles actual
`WorkspaceSnapshot` transfers, and verifies a marker created by trusted browser
pointer/key/text input against both the disposable SQLite database and a later
server snapshot.

## Prerequisites

- Run from the `browser-live` worktree after the integrated browser package and
  gateway launch path have been assembled. The gateway must be bound only to a
  loopback address, with a disposable SQLite database whose schema has been
  initialized. Use the exact launch command and credentials provisioning from
  the gateway owner.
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
