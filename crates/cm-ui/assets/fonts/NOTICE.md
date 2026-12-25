# Bundled font assets — redistribution licenses

These fonts are compiled into `cm-ui` via `include_bytes!` (see
`src/terminal_renderer.rs`) and rendered by the software glyph atlas. All are
redistributable under permissive font licenses compatible with ConMan's
royalty-free and proprietary-compatible posture (**no GPL/LGPL**).

Source archives:
- JetBrains Mono **v2.304** (https://github.com/JetBrains/JetBrainsMono/releases/download/v2.304/JetBrainsMono-2.304.zip,
  SHA-256 `6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf`),
  unpatched official TTFs.
- Nerd Fonts release **v3.4.0** (https://github.com/ryanoasis/nerd-fonts),
  downloaded 2026-06-27 (symbols fallback only).

## JetBrains Mono — base font (regular / bold / italic / bold-italic)

- Files:
  - `JetBrainsMono-Regular.ttf` (SHA-256 `a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f`)
  - `JetBrainsMono-Bold.ttf` (SHA-256 `5590990c82e097397517f275f430af4546e1c45cff408bde4255dad142479dcb`)
  - `JetBrainsMono-Italic.ttf` (SHA-256 `9d0a1f7a708e6af183f1193b7e81d40da294f5c67682c085d8401c60aac8ded4`)
  - `JetBrainsMono-BoldItalic.ttf` (SHA-256 `4039d5ce0ed225bf9c8b2c8c6436290ae2f356b7e90d70fa666227238324aa3b`)
- Upstream typeface: JetBrains Mono **v2.304** (unmodified official build).
- **License: SIL Open Font License, Version 1.1** — see `JetBrainsMono-OFL.txt`
  (SHA-256 `30f0c136e3c88e422d0791acd97238870f9054a9729bc34cf2ff0d4ed8cac4ad`).
  Copyright 2020 The JetBrains Mono Project Authors
  (https://github.com/JetBrains/JetBrainsMono).

  > JetBrains Mono 1.x used Apache-2.0. **JetBrains relicensed JetBrains Mono
  > to SIL OFL-1.1 starting with the 2.x
  > series**. OFL-1.1 is a permissive font license that explicitly permits bundling
  > and redistribution inside applications (including commercial/proprietary
  > software); the only material constraints are (a) the font may not be sold on
  > its own, (b) the license/copyright must travel with it (this file), and (c)
  > the OFL Reserved-Font-Name clause — which only restricts *modified* copies
  > from reusing the reserved name. We redistribute the font **verbatim**
  > (unmodified) and ship the license, so OFL-1.1 imposes no problem. It is
  > **not** GPL/LGPL.

## Symbols Nerd Font Mono — universal icon fallback

- File: `SymbolsNerdFontMono-Regular.ttf`
- **License: MIT** — see `SymbolsNerdFont-LICENSE-MIT.txt`.
  Copyright (c) 2014 Ryan L McIntyre (the Nerd Fonts project).
- Note: the *aggregated icon glyphs* inside the Nerd Fonts symbol set originate
  from multiple upstream icon projects (e.g. Font Awesome, Material Design Icons,
  Devicons, Octicons, Weather Icons, Powerline), each under its own permissive
  license (mixes of MIT, SIL OFL-1.1, and CC-BY-4.0). The Nerd Fonts
  distribution wrapper is MIT. None are copyleft/GPL.

## Why these two

The renderer's atlas looks up **base font → Symbols Nerd Font Mono**, so any
base font (including the bundled unpatched JetBrains Mono and any user-selected
font) gains full Powerline and Nerd Font icon coverage from the single fallback
without duplicating ~10k icon glyphs across all four base weights. The setting
alias `"JetBrainsMono Nerd Font Mono"` maps internally to the bundled
`"JetBrains Mono"` faces for backwards compatibility.
