## Microsoft.Windows.Console.ConPTY — sideloaded ConPTY runtime

Windows packages bundle `conpty.dll` and `OpenConsole.exe` from Microsoft's
official `Microsoft.Windows.Console.ConPTY` NuGet package:

- Package: `Microsoft.Windows.Console.ConPTY` **1.25.261218001**
- Source: https://api.nuget.org/v3-flatcontainer/microsoft.windows.console.conpty/1.25.261218001/microsoft.windows.console.conpty.1.25.261218001.nupkg
- `.nupkg` SHA-256: `86e2d70f26646b6d717471d31d3c66651de9c2d96fd3e893a798e1682c9054ed`
- Project: https://github.com/microsoft/terminal
- **License: MIT** — see `WindowsConPTY-LICENSE-MIT.txt`.
  Copyright (c) Microsoft Corporation. All rights reserved.

### Pinned per-architecture binaries

- `windows-x86_64` (`x64`):
  - `conpty.dll` (`117,048` bytes, SHA-256 `0942fb3251d93a0da10fdb14a67addd841ed884fa2e3198edebcf11a226d6a12`)
  - `OpenConsole.exe` (`1,084,256` bytes, SHA-256 `df8593637a0609b291633c5652bdf887b3d7375c2e68194f56a6593525744980`)
- `windows-arm64` (`arm64`):
  - `conpty.dll` (`113,976` bytes, SHA-256 `d062c80c15ac6ddf588e87ea0a1c7932b2105d59645c3b7459a24ea8d7236eba`)
  - `OpenConsole.exe` (`1,149,240` bytes, SHA-256 `21188193fb0927959b3d52dcb0cf9d45a2ed02a86dab88c8bd807dd9a3f39cad`)

On Windows packaging builds, each binary's Authenticode signature is verified
against the exact leaf signer DN
(`CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`),
simple name (`Microsoft Corporation`), and pinned Microsoft Root Certificate
Authority 2011 thumbprint (`8F43288AD272F3103B6FB1428485EA3014C0BCFE`).
