[CmdletBinding()]
param(
    [Parameter()]
    [string] $StageDir = "dist/stage",

    [Parameter()]
    [string] $OutputDir = "dist/packages",

    [Parameter()]
    [string] $VpkPath,

    [Parameter()]
    [string] $DotNetPath,

    [Parameter()]
    [string] $ConPtyCacheDir,

    [Parameter()]
    [string] $ConPtyPackagePath
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repo = (Resolve-Path (Join-Path $PSScriptRoot "../../..")).Path
. (Join-Path $PSScriptRoot "version.ps1")
function Resolve-RepositoryPath {
    param([Parameter(Mandatory)] [string] $Path, [switch] $MustExist)

    $candidate = if ([System.IO.Path]::IsPathRooted($Path)) { $Path } else { Join-Path $repo $Path }
    $full = [System.IO.Path]::GetFullPath($candidate)
    if ($MustExist) { return (Resolve-Path -LiteralPath $full).Path }
    return $full
}

$stage = Resolve-RepositoryPath -Path $StageDir -MustExist
$output = Resolve-RepositoryPath -Path $OutputDir
$metadataPath = Join-Path $stage "release-metadata.json"
if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) {
    throw "Release metadata not found: $metadataPath"
}
$metadata = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
$platform = [string]$metadata.platform
$platformRuntime = @{
    "windows-x86_64" = "win-x64"
    "windows-arm64" = "win-arm64"
}
if (-not $platformRuntime.ContainsKey($platform)) {
    throw "Expected windows-x86_64 or windows-arm64 release metadata, got '$platform'"
}
$runtime = $platformRuntime[$platform]
if ($metadata.version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$') {
    throw "Invalid release version in metadata: '$($metadata.version)'"
}
if ($metadata.sanitized_version -notmatch '^[0-9A-Za-z._-]+$') {
    throw "Invalid artifact version in metadata: '$($metadata.sanitized_version)'"
}
foreach ($name in @("conman.exe", "conmanctl.exe", "ghostty-vt.dll")) {
    $path = Join-Path $stage $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required staged file not found: $path"
    }
}

$toolchain = Get-Content -LiteralPath (Join-Path $repo "packaging/windows/velopack-toolchain.json") -Raw | ConvertFrom-Json
if ($toolchain.version -ne "1.2.0") { throw "This packaging script is pinned to Velopack 1.2.0" }

function Optional-Property {
    param([Parameter(Mandatory)] $Object, [Parameter(Mandatory)] [string] $Name)
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Resolve-Vpk {
    param([string] $RequestedPath)

    $path = $RequestedPath
    if (-not $path) { $path = $env:CONMAN_VPK_PATH }
    if (-not $path) { $path = Join-Path $repo ".cache/velopack/vpk.1.2.0.nupkg" }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Pinned Velopack package/tool not found: $path. Run bootstrap-velopack.ps1 or pass -VpkPath."
    }
    $resolved = (Resolve-Path -LiteralPath $path).Path
    $actualHash = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash.ToLowerInvariant()
    $acceptedHashes = @([string]$toolchain.sha256)
    $exeHash = Optional-Property -Object $toolchain -Name "exe_sha256"
    if ($exeHash) { $acceptedHashes += [string]$exeHash }
    if ($actualHash -notin $acceptedHashes) {
        throw "Velopack 1.2.0 checksum mismatch: expected $($acceptedHashes -join ', '), got $actualHash"
    }
    if ([IO.Path]::GetExtension($resolved) -ieq ".exe") {
        return [pscustomobject]@{ File = $resolved; Prefix = @() }
    }
    if ([IO.Path]::GetExtension($resolved) -ine ".nupkg") {
        throw "-VpkPath must identify the pinned vpk.exe or vpk.1.2.0.nupkg"
    }
    $extract = Join-Path ([IO.Path]::GetTempPath()) ("conman-vpk-1.2.0-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $extract | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($resolved, $extract)
    $dll = Get-ChildItem -LiteralPath $extract -Filter "vpk.dll" -Recurse -File |
        Where-Object { $_.FullName -match "[\\/]tools[\\/]net8\.0[\\/]any[\\/]vpk\.dll$" } |
        Select-Object -First 1
    if (-not $dll) { throw "Pinned vpk package contains no net8.0 vpk.dll" }
    $dotnet = if ($DotNetPath) {
        $DotNetPath
    } else {
        $dotnetCmd = Get-Command dotnet.exe -ErrorAction SilentlyContinue
        if ($dotnetCmd) { $dotnetCmd.Source } else { $null }
    }
    if (-not $dotnet -or -not (Test-Path -LiteralPath $dotnet -PathType Leaf)) {
        throw "dotnet 8 is required to run pinned Velopack vpk.dll"
    }
    $sdkOut = & { $ErrorActionPreference = "Continue"; & $dotnet --version 2>$null }
    $sdkCode = $LASTEXITCODE
    $sdkVersion = ($sdkOut -join " ").Trim()
    if ($sdkCode -ne 0 -or -not $sdkVersion) { $sdkVersion = "unknown" }
    $runtimeLines = @(& { $ErrorActionPreference = "Continue"; & $dotnet --list-runtimes 2>$null })
    $rtCode = $LASTEXITCODE
    if ($rtCode -ne 0) {
        throw "Failed to list dotnet runtimes using '$dotnet' (exit code $rtCode)"
    }
    $netCoreRuntimes = @()
    $net8Versions = @()
    foreach ($line in $runtimeLines) {
        $trimmed = ([string]$line).Trim()
        if ($trimmed -match '^Microsoft\.NETCore\.App\s+(\S+)\s+\[') {
            $ver = $Matches[1]
            $netCoreRuntimes += $ver
            if ($ver -match '^(8\.\d+\.\d+)$') {
                $net8Versions += [version]$Matches[1]
            }
        }
    }
    $bestNet8 = $net8Versions | Sort-Object -Descending | Select-Object -First 1
    if (-not $bestNet8) {
        $foundRuntimes = if ($netCoreRuntimes.Count -gt 0) { $netCoreRuntimes -join ", " } else { "none" }
        throw "Pinned vpk.dll requires Microsoft.NETCore.App 8.x runtime; dotnet --version='$sdkVersion'; Microsoft.NETCore.App runtimes=[$foundRuntimes]"
    }
    return [pscustomobject]@{ File = $dll.FullName; Prefix = @($dotnet, "exec", "--fx-version", $bestNet8.ToString()) }
}

function Invoke-Vpk {
    param([Parameter(Mandatory)] $Command, [Parameter(Mandatory)] [string[]] $Arguments)
    $all = @($Command.Prefix) + @($Command.File) + $Arguments
    & $all[0] $all[1..($all.Count - 1)]
    if ($LASTEXITCODE -ne 0) { throw "Velopack 1.2.0 packaging failed with exit code $LASTEXITCODE" }
}

New-Item -ItemType Directory -Path $output -Force | Out-Null
$vpk = Resolve-Vpk -RequestedPath $VpkPath
$conptyArch = if ($runtime -eq "win-x64") { "x64" } else { "arm64" }
$conptyArgs = @{ Arch = $conptyArch }
if ($ConPtyCacheDir) { $conptyArgs["CacheDir"] = $ConPtyCacheDir }
if ($ConPtyPackagePath) { $conptyArgs["PackagePath"] = $ConPtyPackagePath }
$conptyOutput = @(& (Join-Path $PSScriptRoot "fetch-conpty.ps1") @conptyArgs)
$conptyDll = ($conptyOutput | Where-Object { $_ -like "CONPTY_DLL=*" } | Select-Object -First 1) -replace '^CONPTY_DLL=', ''
$openConsoleExe = ($conptyOutput | Where-Object { $_ -like "OPENCONSOLE_EXE=*" } | Select-Object -First 1) -replace '^OPENCONSOLE_EXE=', ''
if (-not $conptyDll -or -not (Test-Path -LiteralPath $conptyDll -PathType Leaf)) {
    throw "fetch-conpty.ps1 did not produce a verified conpty.dll"
}
if (-not $openConsoleExe -or -not (Test-Path -LiteralPath $openConsoleExe -PathType Leaf)) {
    throw "fetch-conpty.ps1 did not produce a verified OpenConsole.exe"
}
$conptyLicense = Join-Path $repo "packaging/windows/WindowsConPTY-LICENSE-MIT.txt"
if (-not (Test-Path -LiteralPath $conptyLicense -PathType Leaf)) {
    throw "Windows ConPTY MIT license file not found: $conptyLicense"
}
$conptyNotice = Join-Path $repo "packaging/windows/CONPTY-NOTICE.md"
if (-not (Test-Path -LiteralPath $conptyNotice -PathType Leaf)) {
    throw "Windows ConPTY notice file not found: $conptyNotice"
}
$fontsNotice = Join-Path $repo "crates/cm-ui/assets/fonts/NOTICE.md"
if (-not (Test-Path -LiteralPath $fontsNotice -PathType Leaf)) {
    throw "Bundled font notice file not found: $fontsNotice"
}
$metadataChannel = Optional-Property -Object $metadata -Name "channel"
$channel = if ($metadataChannel) { [string]$metadataChannel } elseif ($metadata.version -match "-dev(?:[.+-]|$)") { "dev" } else { "stable" }
if ($channel -notin @("stable", "dev")) { throw "Expected release channel stable or dev, got '$channel'" }
$revision = & git -C $repo rev-list --count HEAD
if ($LASTEXITCODE -ne 0) { throw "Could not determine the MSI build's Git revision" }
$msiVersion = Get-ConManMsiVersion -Version ([string]$metadata.version) -Revision $revision

$composedNotice = Join-Path ([IO.Path]::GetTempPath()) ("conman-windows-notice-" + [guid]::NewGuid().ToString("N") + ".md")
try {
    $noticeContent = (Get-Content -LiteralPath $fontsNotice -Raw).TrimEnd() + "`n`n" + (Get-Content -LiteralPath $conptyNotice -Raw).TrimStart()
    [IO.File]::WriteAllText($composedNotice, $noticeContent, [System.Text.UTF8Encoding]::new($false))

    $velopackStage = Join-Path ([IO.Path]::GetTempPath()) ("conman-velopack-stage-" + [guid]::NewGuid().ToString("N"))
    $velopackOutput = Join-Path ([IO.Path]::GetTempPath()) ("conman-velopack-output-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path (Join-Path $velopackStage "bin"), (Join-Path $velopackStage "licenses"), $velopackOutput | Out-Null
    try {
        Copy-Item -LiteralPath (Join-Path $stage "conman.exe") -Destination $velopackStage
        Copy-Item -LiteralPath (Join-Path $stage "ghostty-vt.dll") -Destination $velopackStage
        Copy-Item -LiteralPath $conptyDll -Destination (Join-Path $velopackStage "conpty.dll")
        Copy-Item -LiteralPath $openConsoleExe -Destination (Join-Path $velopackStage "OpenConsole.exe")
        Copy-Item -LiteralPath (Join-Path $stage "conmanctl.exe") -Destination (Join-Path $velopackStage "bin/conmanctl.exe")
        Copy-Item -LiteralPath (Join-Path $repo "LICENSE-MIT") -Destination (Join-Path $velopackStage "licenses/LICENSE-MIT")
        Copy-Item -LiteralPath (Join-Path $repo "LICENSE-APACHE") -Destination (Join-Path $velopackStage "licenses/LICENSE-APACHE")
        Copy-Item -LiteralPath $composedNotice -Destination (Join-Path $velopackStage "licenses/NOTICE.md")
        Copy-Item -LiteralPath (Join-Path $repo "crates/cm-ui/assets/fonts/JetBrainsMono-OFL.txt") -Destination (Join-Path $velopackStage "licenses/JetBrainsMono-OFL.txt")
        Copy-Item -LiteralPath (Join-Path $repo "crates/cm-ui/assets/fonts/SymbolsNerdFont-LICENSE-MIT.txt") -Destination (Join-Path $velopackStage "licenses/SymbolsNerdFont-LICENSE-MIT.txt")
        Copy-Item -LiteralPath $conptyLicense -Destination (Join-Path $velopackStage "licenses/WindowsConPTY-LICENSE-MIT.txt")
        Invoke-Vpk -Command $vpk -Arguments @(
            "pack", "--packId", "com.marcos0ft.conman", "--packVersion", [string]$metadata.version,
            "--packDir", $velopackStage, "--mainExe", "conman.exe", "--packAuthors", "MarcoS0ft",
            "--packTitle", "Connection Manager", "--icon", (Join-Path $repo "resources/ConMan.ico"),
            "--shortcuts", "StartMenuRoot", "--channel", $channel, "--runtime", $runtime,
            "--delta", "None", "--msi", "true", "--msiVersion", $msiVersion, "--instLocation", "Either",
            "--outputDir", $velopackOutput, "--yes", "true", "--skip-updates", "true"
        )
        $fullPackages = @(Get-ChildItem -LiteralPath $velopackOutput -Filter "*.nupkg" -File | Where-Object { $_.Name -match "-full\.nupkg$" })
        $setups = @(Get-ChildItem -LiteralPath $velopackOutput -Filter "*.exe" -File | Where-Object { $_.Name -match "(?i)setup" })
        $msis = @(Get-ChildItem -LiteralPath $velopackOutput -Filter "*.msi" -File)
        if ($fullPackages.Count -ne 1 -or $setups.Count -ne 1 -or $msis.Count -ne 1) {
            throw "Velopack produced unexpected artifacts (full=$($fullPackages.Count), setup=$($setups.Count), msi=$($msis.Count))"
        }
        $velopackBase = "conman-$($metadata.sanitized_version)-$platform"
        $full = Join-Path $output "$velopackBase-$channel-full.nupkg"
        $setup = Join-Path $output "$velopackBase-$channel-setup.exe"
        $msi = Join-Path $output "$velopackBase-$channel.msi"
        foreach ($destination in @($full, $setup, $msi)) { if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Force } }
        Move-Item -LiteralPath $fullPackages[0].FullName -Destination $full
        Move-Item -LiteralPath $setups[0].FullName -Destination $setup
        Move-Item -LiteralPath $msis[0].FullName -Destination $msi
        foreach ($artifact in @($full, $setup, $msi)) {
            $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
            Set-Content -LiteralPath "$artifact.sha256" -Encoding utf8 -NoNewline -Value "$hash  $(Split-Path $artifact -Leaf)`n"
        }
    } finally {
        if (Test-Path -LiteralPath $velopackStage) { Remove-Item -LiteralPath $velopackStage -Recurse -Force }
        if (Test-Path -LiteralPath $velopackOutput) { Remove-Item -LiteralPath $velopackOutput -Recurse -Force }
    }

    $base = "conman-$($metadata.sanitized_version)-$platform"
    $portableFiles = [ordered]@{
        "conman.exe" = Join-Path $stage "conman.exe"
        "conmanctl.exe" = Join-Path $stage "conmanctl.exe"
        "ghostty-vt.dll" = Join-Path $stage "ghostty-vt.dll"
        "conpty.dll" = $conptyDll
        "OpenConsole.exe" = $openConsoleExe
        "licenses/LICENSE-MIT" = Join-Path $repo "LICENSE-MIT"
        "licenses/LICENSE-APACHE" = Join-Path $repo "LICENSE-APACHE"
        "licenses/NOTICE.md" = $composedNotice
        "licenses/JetBrainsMono-OFL.txt" = Join-Path $repo "crates/cm-ui/assets/fonts/JetBrainsMono-OFL.txt"
        "licenses/SymbolsNerdFont-LICENSE-MIT.txt" = Join-Path $repo "crates/cm-ui/assets/fonts/SymbolsNerdFont-LICENSE-MIT.txt"
        "licenses/WindowsConPTY-LICENSE-MIT.txt" = $conptyLicense
    }
    foreach ($source in $portableFiles.Values) { if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Required portable file not found: $source" } }
    $archive = Join-Path $output "$base.zip"
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [System.IO.File]::Open($archive, [System.IO.FileMode]::CreateNew)
    $zip = [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($relative in @($portableFiles.Keys | Sort-Object)) {
            $source = $portableFiles[$relative]
            $entry = $zip.CreateEntry("$base/$relative", [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = (Get-Item -LiteralPath $source).LastWriteTime
            $sourceStream = [System.IO.File]::OpenRead($source)
            $entryStream = $entry.Open()
            try { $sourceStream.CopyTo($entryStream) } finally { $entryStream.Dispose(); $sourceStream.Dispose() }
        }
    } finally { $zip.Dispose(); $stream.Dispose() }
    $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$archive.sha256" -Encoding utf8 -NoNewline -Value "$archiveHash  $(Split-Path $archive -Leaf)`n"
} finally {
    if (Test-Path -LiteralPath $composedNotice) { Remove-Item -LiteralPath $composedNotice -Force }
}

& (Join-Path $PSScriptRoot "validate.ps1") -StageDir $stage -OutputDir $output
if ($LASTEXITCODE -ne 0) { throw "Windows package validation failed with exit code $LASTEXITCODE" }
Write-Output "VELOPACK_FULL=$full"
Write-Output "VELOPACK_SETUP=$setup"
Write-Output "VELOPACK_MSI=$msi"
Write-Output "PORTABLE_ZIP=$archive"
