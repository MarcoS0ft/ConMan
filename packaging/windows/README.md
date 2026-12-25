# Windows packages

The installed Windows lineage is Velopack 1.2.0. The same layout is produced
for `windows-x86_64` (`win-x64`) and `windows-arm64` (`win-arm64`):

- `conman-<version>-windows-<arch>-<channel>-setup.exe` is the per-user
  one-click Setup. It installs under `%LocalAppData%` without UAC.
- `conman-<version>-windows-<arch>-<channel>.msi` is the per-machine package.
  It installs under the explicit Program Files root and requests ordinary UAC.
- `conman-<version>-windows-<arch>-<channel>-full.nupkg` is the full update
  package. It is the only installed-update asset authorized by the signed
  `conman-update.json` manifest; Velopack does not select a channel or version.
- `conman-<version>-windows-<arch>.zip` is the standalone portable package.
  Portable installs are check/download-only and are never replaced in place.

The Windows arm64 artifacts are cross-compiled on the self-hosted x86_64
Windows runner with the `aarch64-pc-windows-msvc` Rust target, the Microsoft
Visual Studio **MSVC v143 ARM64 build tools** component
(`Microsoft.VisualStudio.Component.VC.Tools.ARM64`), and the **C++ Clang
Compiler for Windows** component (`Microsoft.VisualStudio.Component.VC.Llvm.Clang`,
providing `clang`/`clang-cl` required by `ring` and `aws-lc-sys`). Zig 0.17.1
targets `aarch64-windows-msvc` for `ghostty-vt.dll`. UPX 5.2.0 does not support
`win64/arm64` PE input, so Windows arm64 binaries remain uncompressed and
`release-metadata.json` records `packed_with_upx: false`; x86_64 keeps the
existing UPX path. `validate.ps1` checks the PE machine type of the staged
executables/DLL, the MSI ProductVersion, and the Velopack nuspec
`machineArchitecture`/`rid` for the selected architecture.

The full package contains only `conman.exe`, `bin/conmanctl.exe`,
`ghostty-vt.dll`, sideloaded `conpty.dll` + `OpenConsole.exe`, and the six
distribution notices/licenses. Velopack owns its
versioned layout, updater, shortcut, and uninstall registration. ConMan's
Windows hooks own only the exact install-scope PATH fragment and the visible
64-bit MSI ARP version entry. Configuration, SQLite state, credentials, logs,
and update staging remain outside versioned package content.

`conpty.dll` and `OpenConsole.exe` come from Microsoft's official
`Microsoft.Windows.Console.ConPTY` NuGet package pinned in
[conpty-toolchain.json](conpty-toolchain.json) (MIT license in
[WindowsConPTY-LICENSE-MIT.txt](WindowsConPTY-LICENSE-MIT.txt)).
`scripts/package/windows/fetch-conpty.ps1` downloads the pinned `.nupkg` into a
user cache outside the repository (`%LOCALAPPDATA%\ConMan\conpty-cache` by
default), verifies the package SHA-256, extracts only the target
architecture's `conpty.dll` and `OpenConsole.exe`, checks both files' SHA-256
and PE machine header, and verifies their `Microsoft Corporation` Authenticode
signatures on Windows before `build.ps1` stages them right beside `conman.exe`
(so `portable-pty` prefers the bundled ConPTY over inbox `kernel32.dll`).
`validate.ps1` re-verifies the packaged copies inside both the portable `.zip`
and the Velopack `.nupkg`.

Velopack is pinned by [velopack-toolchain.json](velopack-toolchain.json),
including the SHA-256 of the `vpk.1.2.0.nupkg` tool. Provision a runner or
bootstrap a local cache with:

```powershell
./scripts/package/windows/bootstrap-velopack.ps1
./scripts/package/windows/build.ps1 -StageDir dist/stage -OutputDir dist/packages
```

Pass `-VpkPath` to the checked tool package or `vpk.exe`. When a package is
passed, the script extracts and executes only its pinned `net8.0/vpk.dll` with
dotnet 8. There is no floating `latest` tool or network feed in the build.

Build after `scripts/dist/prepare_release.py` has finalized the staged binaries
(UPX-compressed for x86_64, uncompressed for arm64 with `--reported-version`
derived from `scripts/dist/release_version.py` because arm64 binaries cannot run
on the x86_64 cross-build host).
Velopack keeps the full SemVer package version. MSI uses
`major.minor.(2 * Git revision + stable)`, where `stable` is `1` for a stable
version and `0` for a development build. For example, development revision 406
is `0.1.812`; a stable `0.1.0` at that revision is `0.1.813`. Patch releases
advance through Git revisions. This changes one of the three fields Windows
Installer actually compares; a fourth field is ignored. Major and minor must
fit `0..255`, and revisions must fit `1..32767`; packaging fails outside those
bounds or when a development binary's revision differs from the checkout.
Validation reads the generated MSI's `ProductVersion` and checks this mapping.

The required signing order remains build -> UPX -> sign shipped executables ->
Velopack package -> optionally sign Setup/MSI. Signing inputs are optional and
must be injected only by a trusted release workflow.

Validate all output with:

```powershell
./scripts/package/windows/validate.ps1 -StageDir dist/stage -OutputDir dist/packages
```

The install smoke test is intentionally opt-in and requires an isolated,
nonexistent scratch directory. It verifies the payload, shortcut, ARP, PATH,
CLI startup, and clean uninstall in either scope:

```powershell
./scripts/package/windows/install-smoke.ps1 `
  -Installer dist/packages/conman-<version>-windows-x86_64-stable-setup.exe `
  -InstallMode CurrentUser `
  -InstallDir dist/install-smoke-current-user
```

Automatic update discovery and download are not yet connected to the application.
The shared manifest generator exists, but release workflows do not yet publish
its manifest/signature assets. See [update status](../../docs/updates.md).
