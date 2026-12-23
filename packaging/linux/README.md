# ConMan Linux packages

Linux ships Debian (DEB), RPM, split Arch (`conman-cli` and `conman-gui`
`.pkg.tar.zst`), AppImage, generic portable tarball, and static-musl archive
formats. All package builders consume an already built `conman` and
`conmanctl`; they never mutate Cargo's output directory.
Every artifact also contains the root `LICENSE-MIT` and `LICENSE-APACHE` plus
the bundled-font notice, OFL, and Symbols Nerd Font MIT license.

Saved credentials use the freedesktop Secret Service over the user's desktop
D-Bus session. A Secret Service provider such as GNOME Keyring or KWallet must
be running and its default collection must be unlocked. The binaries embed their
D-Bus client library, so no additional client-side shared library is required;
Linux package formats do not declare one particular provider because desktop
environments supply different compatible implementations.

`conmanctl` uses the same Secret Service entries as the GUI. When invoked from
SSH, a service, container, or another headless environment it must be given a
working user D-Bus session and Secret Service provider. Otherwise it fails with
an actionable error instead of silently placing credentials in an ephemeral
kernel keyring.

```sh
scripts/package/linux/build-portable-container.sh
```

This builds on a reproducible Debian 12 glibc baseline in a digest-pinned Rust
container. The wrapper derives a local builder-image tag from the checked-in
Containerfile, so OS packages, Rust 1.96.0, and Zig 0.17.1 are provisioned once
and reused until that definition changes. It runs the repository release
finalizer (including UPX and its integrity/version checks), then creates the
DEB, RPM, Arch, AppImage, and generic Linux tar archive from that one finalized
stage:

```sh
scripts/package/linux/build-portable-container.sh dist/packages
# Cross-compile the aarch64 set on the x86_64 runner:
ARCH=aarch64 scripts/package/linux/build-portable-container.sh dist/packages
```

The aarch64 build uses the same Bookworm container with the arm64 sysroot,
`aarch64-linux-gnu` cross compiler, arm64 Rust target, and QEMU user-mode
emulation for staging/package smoke checks. All packaging runs inside the
container so neither Debian/Fedora hosts nor the GitHub self-hosted runner need
ARM64 system libraries installed. AppImage tooling is pinned per architecture
(x86_64 and aarch64); the aarch64 flavors run under the container's QEMU user
interpreter.

The DEB and RPM install both programs in `/usr/bin`, plus the desktop entry,
AppStream metadata, and icon. Build native packages on the oldest distribution
release supported by the release; package metadata cannot make a binary built
against a newer glibc run on an older one.

The DEB and RPM packages also install the root-owned marker
`/usr/share/conman/install-context.json`. The Linux update primitives recognize
this exact marker and provide a desktop installer handoff without invoking
`sudo`, `dpkg`, `rpm`, `apt`, or `dnf`. The Arch packages deliberately omit this
marker: the update primitives currently recognize only the DEB and RPM install
contexts, so an Arch installation remains package-manager owned via `pacman`
and is not an automatic-update handoff channel. AppImage staging requires a
writable runtime-resolved image parent. These primitives are not yet connected
to the application's update worker, so automatic updates remain unavailable.

## Arch packages

`scripts/package/linux/build-arch.sh` splits the same finalized release stage
into two pacman packages:

- `conman-cli-<pkgver>-1-<arch>.pkg.tar.zst` contains `/usr/bin/conmanctl` and
  the CLI license files.
- `conman-gui-<pkgver>-1-<arch>.pkg.tar.zst` contains `/usr/bin/conman`, the
  desktop entry, AppStream metadata, hicolor icon, and the project/font license
  files.

The packages share no files, so each installs alone or both together with
`pacman -U conman-cli-*.pkg.tar.zst conman-gui-*.pkg.tar.zst`. The GUI package
declares `conman-cli` as an optional dependency and its AppStream metadata
describes only the `conman` binary it ships. Both packages depend on `glibc`
and `libgcc`; the GUI additionally declares the runtime X11, Wayland,
xkbcommon, EGL/GL, fontconfig, and hicolor icon packages that its dynamically
loaded libraries require. Package metadata and file layout live in
`packaging/arch/PKGBUILD`.

The default pure builder evaluates the PKGBUILD package functions and writes
deterministic `.pkg.tar.zst` archives (`.PKGINFO`, `.BUILDINFO`, gzipped
`.MTREE`, and payload) with `scripts/package/linux/arch_package.py` using
`python3`, `zstd`, `binutils`, `desktop-file-utils`, `file`, and `tar`. It
works on Debian and Fedora runners without an Arch host, container, or
`makepkg`. On an Arch host, `CONMAN_ARCH_BACKEND=makepkg` runs the same PKGBUILD
through `makepkg` instead, and both backends get the same post-build
verification. Set `SOURCE_DATE_EPOCH` to pin the build date (default: the HEAD
commit timestamp) and `CONMAN_ARCH_PACKAGER` to override the maintainer field.
When the stage binaries are UPX-compressed, set
`CONMAN_ARCH_DEPENDENCY_BINARY_DIR` to the matching uncompressed Cargo output
directory so the builder can audit their `DT_NEEDED` libraries; the portable
container wrapper does this automatically.

Both the x86_64 and aarch64 sets are produced on the self-hosted x86_64 Linux
runner from the same Containerfile definitions; no paid hosted runner or ARM64
machine is required. `scripts/package/linux/check-arch-container.sh aarch64`
runs a fast `cargo check` compile gate inside the cached Bookworm image for CI.

The AppImage contains both programs. It launches ConMan normally and provides
the following CLI workflow:

```sh
./ConMan-*.AppImage --conmanctl --version
./ConMan-*.AppImage --install-cli       # installs to ~/.local/bin/conmanctl
./ConMan-*.AppImage --uninstall-cli
```

`build-appimage.sh` uses `linuxdeploy` and `appimagetool`. Set
`LINUXDEPLOY`/`APPIMAGETOOL` to vetted local copies; otherwise it downloads the
official continuous AppImage builds into `TOOLS_DIR`.

Cargo sources, target outputs, UPX, and AppImage tools are stored outside the
checkout so workspace cleanup does not turn every package job into a cold
build. CI uses `RUNNER_TOOL_CACHE`; local builds use
`${XDG_CACHE_HOME:-$HOME/.cache}/conman/linux-packaging`. Set
`CONMAN_LINUX_CACHE_ROOT` to choose another root. Debian and musl keep distinct
target directories but intentionally share Cargo's target-independent registry
and source cache.

## Static archive

The static archive builder deliberately refuses ordinary dynamically linked
release binaries:

```sh
scripts/package/linux/build-static-container.sh
```

This builds both programs natively in a cached Alpine/musl builder image for
x86_64. `ARCH=aarch64 scripts/package/linux/build-static-container.sh
dist/packages` cross-compiles the aarch64 musl artifacts in the same Alpine
image using Zig's bundled musl compiler for C/C++ and the arm64 Alpine GCC
(under `qemu-aarch64`) for the final link so Alpine's GCC LTO static libraries
can be consumed, then proves that neither ELF has an interpreter nor
`DT_NEEDED` entries before creating
`conman-<version>-linux-<arch>-static.tar.gz`. “Static” describes the ELF binaries, not an embedded desktop: a graphical application still needs a
running display server and working host graphics/input services.

The static release disables link-time optimization and uses 16 code-generation
units. Its modest size cost is intentional: the workspace's size-focused
release profile makes this final fully static link disproportionately slow
without changing its portability.
