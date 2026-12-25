<#
.SYNOPSIS
    Fetch, verify, and optionally stage Microsoft's official ConPTY runtime
    (conpty.dll + OpenConsole.exe) from the pinned NuGet package.

.DESCRIPTION
    Downloads the exact pinned Microsoft.Windows.Console.ConPTY .nupkg into a
    user cache directory outside the repository, verifies its SHA-256 checksum,
    extracts only conpty.dll and OpenConsole.exe for the requested architecture,
    verifies both files' SHA-256 checksums and PE machine headers, and verifies
    their Microsoft Corporation Authenticode signatures on Windows.

.EXAMPLE
    ./scripts/package/windows/fetch-conpty.ps1 -Arch x64
    ./scripts/package/windows/fetch-conpty.ps1 -Arch arm64 -OutputDir dist/stage
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet("x64", "arm64", "win-x64", "win-arm64", "windows-x86_64", "windows-arm64")]
    [string] $Arch = "x64",

    [Parameter()]
    [string] $CacheDir,

    [Parameter()]
    [string] $OutputDir,

    [Parameter()]
    [string] $PackagePath
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repo = (Resolve-Path (Join-Path $PSScriptRoot "../../..")).Path
$toolchainPath = Join-Path $repo "packaging/windows/conpty-toolchain.json"
$toolchain = Get-Content -LiteralPath $toolchainPath -Raw | ConvertFrom-Json

$ConPtyVersion = [string]$toolchain.version
$ConPtyUrl = [string]$toolchain.url
$ConPtySha256 = ([string]$toolchain.sha256).ToLowerInvariant()
$ConPtyPublisher = [string]$toolchain.publisher_subject

if ($ConPtyVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or $ConPtyUrl -match '(?i)latest') {
    throw "ConPTY toolchain must pin a stable version and immutable URL"
}
if ($ConPtySha256 -notmatch '^[0-9a-f]{64}$') {
    throw "ConPTY toolchain has an invalid SHA-256 pin: $ConPtySha256"
}

$archKey = switch ($Arch) {
    { $_ -in @("x64", "win-x64", "windows-x86_64") } { "x64" }
    { $_ -in @("arm64", "win-arm64", "windows-arm64") } { "arm64" }
    default { throw "Unsupported ConPTY architecture: $Arch" }
}
$archSpec = $toolchain.architectures.PSObject.Properties[$archKey].Value
if ($null -eq $archSpec) {
    throw "ConPTY toolchain is missing architecture specification for '$archKey'"
}
$expectedMachine = [Convert]::ToUInt16([string]$archSpec.pe_machine, 16)

$isWindowsHost = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
    [System.Runtime.InteropServices.OSPlatform]::Windows
)

if (-not $CacheDir) {
    $localAppData = [Environment]::GetEnvironmentVariable("LOCALAPPDATA")
    if ($isWindowsHost -and $localAppData) {
        $CacheDir = Join-Path $localAppData "ConMan\conpty-cache"
    } else {
        $homeDir = [Environment]::GetEnvironmentVariable("HOME")
        if (-not $homeDir) { throw "Cannot determine default ConPTY cache directory; pass -CacheDir" }
        $CacheDir = Join-Path $homeDir ".cache/conman/conpty-cache"
    }
}
$cache = [IO.Path]::GetFullPath($CacheDir)
New-Item -ItemType Directory -Path $cache -Force | Out-Null

function Get-PeMachine([string] $Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $reader = New-Object IO.BinaryReader($stream)
        $stream.Position = 0x3c
        $peOffset = $reader.ReadInt32()
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550) { throw "Not a PE file: $Path" }
        return $reader.ReadUInt16()
    } finally {
        $stream.Dispose()
    }
}

function Assert-ConPtyBinary {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $ExpectedSha256,
        [Parameter(Mandatory)] [long] $ExpectedSize,
        [Parameter(Mandatory)] [uint16] $ExpectedPeMachine,
        [Parameter(Mandatory)] [string] $ExpectedPublisher,
        [Parameter(Mandatory)] [bool] $VerifyAuthenticode
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "ConPTY binary missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    if ($item.Length -ne $ExpectedSize) {
        throw "ConPTY binary size mismatch for $($item.Name): expected $ExpectedSize bytes, got $($item.Length)"
    }
    $actualSha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "ConPTY binary SHA-256 mismatch for $($item.Name): expected $ExpectedSha256, got $actualSha256"
    }
    $actualMachine = Get-PeMachine -Path $Path
    if ($actualMachine -ne $ExpectedPeMachine) {
        throw ("ConPTY binary PE machine mismatch for $($item.Name): expected 0x{0:X4}, got 0x{1:X4}" -f $ExpectedPeMachine, $actualMachine)
    }
    if ($VerifyAuthenticode) {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
        if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            throw "ConPTY Authenticode signature invalid for $($item.Name): status=$($sig.Status) ($($sig.StatusMessage))"
        }
        $subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { "" }
        if ($subject -notlike "*$ExpectedPublisher*") {
            throw "ConPTY Authenticode signer mismatch for $($item.Name): expected subject containing '$ExpectedPublisher', got '$subject'"
        }
    }
}

$package = if ($PackagePath) { [IO.Path]::GetFullPath($PackagePath) } else { Join-Path $cache ([string]$toolchain.package) }
if (-not (Test-Path -LiteralPath $package -PathType Leaf)) {
    if ($PackagePath) {
        throw "Specified ConPTY package not found: $package"
    }
    $partial = "$package.partial"
    if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
    Invoke-WebRequest -UseBasicParsing -Uri $ConPtyUrl -OutFile $partial
    $partialHash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($partialHash -ne $ConPtySha256) {
        Remove-Item -LiteralPath $partial -Force
        throw "Microsoft.Windows.Console.ConPTY $ConPtyVersion SHA-256 mismatch: expected $ConPtySha256, got $partialHash"
    }
    Move-Item -LiteralPath $partial -Destination $package
}
$packageHash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageHash -ne $ConPtySha256) {
    throw "Cached Microsoft.Windows.Console.ConPTY $ConPtyVersion SHA-256 mismatch: expected $ConPtySha256, got $packageHash"
}

$extractDir = Join-Path $cache (Join-Path "extracted" (Join-Path $ConPtyVersion $archKey))
$dllPath = Join-Path $extractDir "conpty.dll"
$openConsolePath = Join-Path $extractDir "OpenConsole.exe"

$dllSpec = $archSpec.conpty_dll
$exeSpec = $archSpec.open_console_exe

$needsExtract = $true
if ((Test-Path -LiteralPath $dllPath -PathType Leaf) -and (Test-Path -LiteralPath $openConsolePath -PathType Leaf)) {
    try {
        Assert-ConPtyBinary -Path $dllPath -ExpectedSha256 ([string]$dllSpec.sha256) -ExpectedSize ([long]$dllSpec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedPublisher $ConPtyPublisher -VerifyAuthenticode $isWindowsHost
        Assert-ConPtyBinary -Path $openConsolePath -ExpectedSha256 ([string]$exeSpec.sha256) -ExpectedSize ([long]$exeSpec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedPublisher $ConPtyPublisher -VerifyAuthenticode $isWindowsHost
        $needsExtract = $false
    } catch {
        $needsExtract = $true
    }
}

if ($needsExtract) {
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($package)
    try {
        foreach ($pair in @(
            @{ Entry = [string]$dllSpec.entry; Dest = $dllPath },
            @{ Entry = [string]$exeSpec.entry; Dest = $openConsolePath }
        )) {
            $entry = $zip.GetEntry($pair.Entry)
            if ($null -eq $entry) {
                throw "ConPTY package is missing expected entry: $($pair.Entry)"
            }
            $tmp = "$($pair.Dest).partial"
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmp, $true)
            Move-Item -LiteralPath $tmp -Destination $pair.Dest -Force
        }
    } finally {
        $zip.Dispose()
    }
    Assert-ConPtyBinary -Path $dllPath -ExpectedSha256 ([string]$dllSpec.sha256) -ExpectedSize ([long]$dllSpec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedPublisher $ConPtyPublisher -VerifyAuthenticode $isWindowsHost
    Assert-ConPtyBinary -Path $openConsolePath -ExpectedSha256 ([string]$exeSpec.sha256) -ExpectedSize ([long]$exeSpec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedPublisher $ConPtyPublisher -VerifyAuthenticode $isWindowsHost
}

if ($OutputDir) {
    $outFull = [IO.Path]::GetFullPath($OutputDir)
    New-Item -ItemType Directory -Path $outFull -Force | Out-Null
    Copy-Item -LiteralPath $dllPath -Destination (Join-Path $outFull "conpty.dll") -Force
    Copy-Item -LiteralPath $openConsolePath -Destination (Join-Path $outFull "OpenConsole.exe") -Force
    $dllPath = Join-Path $outFull "conpty.dll"
    $openConsolePath = Join-Path $outFull "OpenConsole.exe"
}

Write-Output "CONPTY_VERSION=$ConPtyVersion"
Write-Output "CONPTY_ARCH=$archKey"
Write-Output "CONPTY_PACKAGE=$((Resolve-Path -LiteralPath $package).Path)"
Write-Output "CONPTY_SHA256=$packageHash"
Write-Output "CONPTY_DLL=$((Resolve-Path -LiteralPath $dllPath).Path)"
Write-Output "OPENCONSOLE_EXE=$((Resolve-Path -LiteralPath $openConsolePath).Path)"
Write-Output "CONPTY_AUTHENTICODE=$(if ($isWindowsHost) { 'Valid' } else { 'SkippedNonWindows' })"
