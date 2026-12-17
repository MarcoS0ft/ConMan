# Release packages

ConMan publishes native packages from the exact Git revision tested by CI. The
reusable release workflow runs only on the organization-owned Linux, macOS, and
Windows runners; tracked workflow files contain no runner hostnames, network
addresses, account names, or machine-specific paths.

## Deliverables

- Linux x86_64: DEB, RPM, split Arch packages (`conman-cli-<pkgver>-1-x86_64.pkg.tar.zst`
  and `conman-gui-<pkgver>-1-x86_64.pkg.tar.zst`), AppImage, UPX-compressed
  portable archive, and a separately built static-musl archive containing
  `conman` and `conmanctl`. The Arch packages install independently or together
  (`pacman -U conman-cli-*.pkg.tar.zst conman-gui-*.pkg.tar.zst`) and share no
  files. Stable releases additionally publish the matched headless browser gateway RPM
  (`conman-gateway-<version>-1.x86_64.rpm`), the standalone WebAssembly client
  archive (`conman-web-<version>.tar.gz`), and `SHA256SUMS-conman-web-gateway`.
- macOS arm64: a signed `ConMan.app` inside a DMG, with an opt-in installer for
  `/usr/local/bin/conmanctl`. Downloadable rolling builds and stable tags use
  the organization Developer ID and notarization secrets; packaging fails
  rather than publishing an unsigned or unnotarized DMG. Local and disposable
  validation builds may continue to use an explicit ad-hoc signature, but do
  not receive access to production Keychain items.
- Windows x86_64: Velopack 1.2.0 Setup/MSI installed packages supporting
  per-user and per-machine installs, plus a portable ZIP. Installed packages
  include `conmanctl`; ConMan adds its scoped `bin` directory to the matching
  `PATH` and removes only its own entry. Portable ZIPs are never replaced in place.

Every format includes the project licenses and notices for bundled fonts.
Linux and Windows release executables are compressed with the pinned UPX build
and verified before packaging. macOS executables are never UPX-compressed.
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
finalized Debian 12 Bookworm stage. On Debian/Fedora hosts the builder
evaluates `packaging/arch/PKGBUILD` and assembles the pacman archives directly
with `python3`, `zstd`, `binutils`, `desktop-file-utils`, and `file`, so no Arch
host, container, or `makepkg` is required; `CONMAN_ARCH_BACKEND=makepkg` runs
the same `PKGBUILD` through `makepkg` on Arch instead.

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
