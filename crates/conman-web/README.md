# conman-web browser composition

This crate hosts the Slint WebAssembly application and browser-owned gateway
adapter. Startup validates the content-derived build identity before loading
the WASM module. The app consumes the authenticated workspace snapshot and
continues through the common UI controller.

WIRE/C1 conversion is deliberately bounded to the currently composed routes.
Session IDs are local C1 handles backed by registered gateway UUID and exact
generation pairs; stale or unknown handles fail. Session lifecycle results,
session status/failure notifications, and active challenge issue/cancel are
mapped. Challenge bindings are active-only, capped at one per session
generation and eight total; completion, cancellation, lease change, and
session retirement clear them. Detach/attach are DTO conversions only, not an
enabled product capability. Terminal key, mouse, and viewport-scroll events
map to the frozen input DTO and carry no client sequence; the native admission
sequence is returned unchanged. Terminal surfaces are decoded from bounded
WIRE2 transfers, presented through the common UI, and acknowledged after
presentation acceptance. Saved SSH profiles using Agent or PublicKey auth
are composed by the gateway. Paste, RDP input, and clipboard payloads remain
unavailable. Mapping code does not advertise capabilities.

If the gateway connection closes, reload the application and sign in again.
The recovered browser starts read-only. Use **Request control** to claim the
workspace when no other browser currently controls it, then open the saved
profile to start a fresh session. Signing in does not transfer control, and
requesting control does not preempt an active browser or reattach an old
session. The UI enables session actions only after authoritative control state
arrives from the gateway.

The static files are `assets/index.html`, `assets/bootstrap.js`, and
`assets/bootstrap.css`. The canvas uses viewport-owned CSS dimensions with
`!important` so Winit’s inline pixel sizing cannot freeze it at the initial
window size. Winit observes the canvas size and updates the Slint/WebGL backing
surface when the browser viewport changes; the startup shield remains layered
over the canvas. The package root is `/`; wasm-bindgen's `--target web`
output is served below `/assets/pkg/`, including only exact snippet import
paths present in its generated JS. The gateway package route manifest maps
each exact path to a digest and MIME type and verifies bytes before serving.
Gateway code and root-owned packaging/build-stamp scripts are outside this
crate.

The required `CONMAN_BROWSER_BUILD_ID` compile-time variable has no fallback.
The package assembler substitutes that same content-derived P13.5 digest for
the exact `__CONMAN_BROWSER_BUILD_ID__` token in `assets/bootstrap.js`; startup
rejects a malformed or mismatched identity before importing the WASM module.
It must be the coordinator-generated digest for operational builds. Tests may
substitute an explicitly test-only valid digest in a temporary fixture; that
does not authorize packaging such an artifact.
