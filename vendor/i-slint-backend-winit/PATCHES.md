# Local patches

This directory is copied from the crates.io source package
`i-slint-backend-winit` 1.17.0. The copy preserves the upstream source and
license files; only Cargo's local cache metadata (`.cargo-ok` and
`.cargo_vcs_info.json`) is omitted.

The source is covered by the package's declared license expression:
`GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR
LicenseRef-Slint-Software-3.0`. The corresponding license texts are retained
in `LICENSES/`.

## Password input purpose in WebAssembly

`wasm_input_helper.rs` maps Slint's `InputType::Password` to the hidden DOM
input's `type=password`, and all other input types to `type=text`. The purpose
is synchronized before the helper focuses the DOM input. Updates change the
DOM type only when it differs, preserving an active same-type composition.
Disable clears the DOM value, restores `type=text`, and hides the helper.

Slint sends Disable when a focused text input loses focus. This clears the
shared DOM input when moving between fields, including two password fields.
A repeated Enable for an already-focused field can occur when the user clicks
it again to request the virtual keyboard; it must not clear an in-progress
composition.

Manual browser acceptance (not yet recorded as verified): focus a password
field and confirm its DOM input has `type=password` before typing; switch to a
username field and confirm the input is `type=text`; cancel or close the form
and confirm the helper is hidden, empty, and reset to `type=text`. Also click
an already-focused password field during composition and confirm the
composition remains intact.
