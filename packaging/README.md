# Release packages

ConMan publishes native packages from the exact Git revision tested by CI. The
reusable release workflow runs only on the organization-owned Linux, macOS, and
Windows runners; tracked workflow files contain no runner hostnames, network
addresses, account names, or machine-specific paths.

## Deliverables

- Linux x86_64 and aarch64: DEB, RPM, split Arch packages
  (`conman-cli-<pkgver>-1-<arch>.pkg.tar.zst` and
  `conman-gui-<pkgver>-1-<arch>.pkg.tar.zst`), AppImage, UPX-compressed portable
  archive, and a separately built static-musl archive containing `conman` and
  `conmanctl`. The Arch packages install independently or together (`pacman -U
  conman-cli-*.pkg.tar.zst conman-gui-*.pkg.tar.zst`) and share no files. The
  aarch64 artifacts are cross-compiled on the self-hosted x86_64 Linux runner
  from the same Debian 12 glibc 2.36 baseline. Stable releases additionally
  publish matching headless browser gateway RPMs for x86_64 and aarch64
  (`conman-gateway-<version>-1.<arch>.rpm`), one shared standalone WebAssembly
  client archive (`conman-web-<version>.tar.gz`), and
  `SHA256SUMS-conman-web-gateway`.
- macOS arm64: a signed `ConMan.app` inside a DMG, with an opt-in installer for
  `/usr/local/bin/conmanctl`. Downloadable rolling builds and stable tags use
  the organization Developer ID and notarization secrets; packaging fails
  rather than publishing an unsigned or unnotarized DMG. Local and disposable
  validation builds may continue to use an explicit ad-hoc signature, but do
  not receive access to production Keychain items.
- Windows x86_64 and arm64: Velopack 1.2.0 Setup/MSI installed packages
  supporting per-user and per-machine installs, plus a portable ZIP. Installed
  packages include `conmanctl`; ConMan adds its scoped `bin` directory to the
  matching `PATH` and removes only its own entry. Portable ZIPs are never
  replaced in place. The arm64 artifacts are cross-compiled on the self-hosted
  x86_64 Windows runner with the ARM64 MSVC tools and Clang components.

Every format includes the project licenses and notices for bundled fonts.
Linux and Windows x86_64 release executables are compressed with the pinned
UPX build and verified before packaging. Windows arm64 executables are staged
uncompressed because UPX 5.2.0 rejects `win64/arm64` PE input. macOS
executables are never UPX-compressed.
The macOS distribution path signs the nested executables and app with hardened
runtime and secure timestamps, signs the final DMG, submits only that outermost
container to Apple's notary service, staples its ticket, and requires the final
Gatekeeper assessment to pass before the asset can be published.
The GUI and app-like `conmanctl` helper embed distinct Developer ID provisioning
profiles and are signed with one shared Keychain Access Group. Both profiles
are mandatory because Apple authorizes restricted entitlements per executable
bundle; the release scripts never fall back to the legacy file-based Keychain.
CI supplies their base64-encoded contents through the
`CONMAN_MACOS_APP_PROVISIONING_PROFILE` and
`CONMAN_MACOS_CLI_PROVISIONING_PROFILE`
organization secrets; profile files and signing credentials are never stored
in the repository.

## Local entrypoints

Run these commands from the repository root:

```text
scripts/package/linux/build-portable-container.sh dist/packages
scripts/package/linux/build-static-container.sh dist/packages
scripts/package/gateway/build-release-container.sh dist/packages
scripts/package/macos/release.sh --target-dir target/release --output-dir dist/packages --sign-identity -
scripts/package/windows/bootstrap-velopack.ps1
scripts/package/windows/build.ps1 -StageDir dist/stage -OutputDir dist/packages
```

`scripts/package/linux/build-portable-container.sh` also produces the split
Arch `conman-cli` and `conman-gui` `.pkg.tar.zst` packages from the same
finalized Debian 12 Bookworm stage. Set `ARCH=aarch64` to cross-compile the
aarch64 Linux artifacts on the self-hosted x86_64 runner using the cached
Bookworm cross toolchain, arm64 runtime libraries, and QEMU user mode for
version/package smoke checks; no ARM64 runner, Arch host, or `makepkg` is
required. On Debian/Fedora hosts the builder evaluates `packaging/arch/PKGBUILD`
and assembles the pacman archives directly with `python3`, `zstd`, `binutils`,
`desktop-file-utils`, and `file`; `CONMAN_ARCH_BACKEND=makepkg` runs the same
`PKGBUILD` through `makepkg` on Arch instead.

## Cross-compiled aarch64 builds

The self-hosted GitHub Actions runners are all x86_64 Linux/Windows machines
plus an arm64 macOS runner, so Linux aarch64 and Windows arm64 releases are
cross-compiled on those existing Linux x86_64 and Windows x86_64 runners
instead of depending on paid hosted runners or additional ARM64 machines.

- Linux aarch64: the cached Debian 12 Bookworm builder image adds the
  `aarch64-unknown-linux-gnu` Rust target, the arm64 multiarch runtime and
  development libraries, the `aarch64-linux-gnu` cross compiler, and
  `qemu-user-static`. `ARCH=aarch64 scripts/package/linux/build-portable-container.sh`
  compiles and packages the complete Linux set in that container, sharing the
  persistent Cargo registry/target caches by target directory. The cached
  Alpine musl image similarly cross-builds the static archive in the same
  container: Zig compiles C/C++ sources against an arm64 static sysroot, and
  Rust final links run the arm64 Alpine GCC under `qemu-aarch64` so Alpine's
  GCC LTO static libraries are consumed correctly. CI runs a fast `cargo check`
  gate via `scripts/package/linux/check-arch-container.sh aarch64` and the
  release workflow builds the actual aarch64 artifacts only from the release
  matrix.
- Windows arm64: the existing x86_64 Windows runner adds the
  `aarch64-pc-windows-msvc` Rust target and requires the Visual Studio
  components `Microsoft.VisualStudio.Component.VC.Tools.ARM64` and
  `Microsoft.VisualStudio.Component.VC.Llvm.Clang` (providing both the ARM64
  linker and `clang`/`clang-cl`). Zig 0.17.1 builds `ghostty-vt.dll` for
  `aarch64-windows-msvc`; Velopack packages with `--runtime win-arm64` and
  writes `windows-arm64`-named assets so x64 and arm64 installers never share
  a lineage. UPX remains enabled for x86_64 and Linux aarch64; Windows arm64 is
  intentionally uncompressed because pinned UPX 5.2.0 rejects `win64/arm64` PE
  input.
- The Linux gateway stable-build job builds both x86_64 and aarch64 gateway
  binaries from one source stamp in one container invocation, compiles the
  WebAssembly client once, and publishes one shared `conman-web` archive plus
  per-architecture gateway RPMs in one checksum manifest.

CI keeps the full test suites once per native platform (Linux x86_64, macOS
arm64, Windows x86_64). The additional aarch64 CI job is a compile-only gate
for Linux and Windows so architecture-specific build regressions fail fast
without duplicating the architecture-independent test workload.

The Linux entrypoints use digest-pinned baseline containers. For the headless
gateway and WebAssembly client, `scripts/package/gateway/build-release-container.sh`
builds inside `packaging/linux/Containerfile.gateway` (Debian 12 / `glibc >= 2.36`
baseline) by orchestrating `scripts/package/browser/build.py` (matched gateway
binary + WebAssembly package with deterministic path remapping) followed by
`scripts/package/gateway/build-release.py` (RPM, standalone `conman-web`
tarball, and `SHA256SUMS-conman-web-gateway`). Both lower-level Python
entrypoints can also be invoked directly on a host with the pinned toolchains;
see `scripts/package/browser/README.md` and `scripts/package/gateway/README.md`.
The macOS and Windows entrypoints consume native release binaries. Windows
first uses `scripts/dist/prepare_release.py` to produce its verified staging
tree. Platform-specific prerequisites and validation commands are documented in
each platform directory.
