<#
.SYNOPSIS
    Fetch, verify, and optionally stage Microsoft's official ConPTY runtime
    (conpty.dll + OpenConsole.exe) from the pinned NuGet package.

.DESCRIPTION
    Downloads the exact pinned Microsoft.Windows.Console.ConPTY .nupkg into a
    user cache directory outside the repository, verifies its SHA-256 checksum,
    extracts only conpty.dll and OpenConsole.exe for the requested architecture,
    verifies both files' SHA-256 checksums, PE machine headers, and (on Windows)
    exact Authenticode leaf DN, SimpleName, and pinned X509Chain root CA
    thumbprint before atomically moving them into place.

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
$ConPtyPackage = [string]$toolchain.package
$ConPtySha256 = ([string]$toolchain.sha256).ToLowerInvariant()
$ConPtyPublisherSubject = [string]$toolchain.publisher_subject
$ConPtyPublisherSimpleName = [string]$toolchain.publisher_simple_name
$ConPtyRootThumbprint = ([string]$toolchain.publisher_root_thumbprint).ToUpperInvariant()

if ($ConPtyVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or $ConPtyUrl -match '(?i)latest') {
    throw "ConPTY toolchain must pin a stable version and immutable URL"
}
$conPtyUri = [uri]$ConPtyUrl
$expectedPathPrefix = "/v3-flatcontainer/microsoft.windows.console.conpty/$ConPtyVersion/"
if ($conPtyUri.Scheme -cne "https" -or $conPtyUri.Host -cne "api.nuget.org" -or
    -not $conPtyUri.AbsolutePath.StartsWith($expectedPathPrefix, [StringComparison]::Ordinal)) {
    throw "ConPTY toolchain URL must use https://api.nuget.org$expectedPathPrefix, got '$ConPtyUrl'"
}
if ([IO.Path]::GetFileName($ConPtyPackage) -cne $ConPtyPackage -or
    $ConPtyPackage -match '[\\/]' -or $ConPtyPackage -in @(".", "..")) {
    throw "ConPTY toolchain package must be a basename only, got '$ConPtyPackage'"
}
if ($ConPtySha256 -notmatch '^[0-9a-f]{64}$') {
    throw "ConPTY toolchain has an invalid SHA-256 pin: $ConPtySha256"
}
if ($ConPtyRootThumbprint -notmatch '^[0-9A-F]{40}$') {
    throw "ConPTY toolchain has an invalid root CA SHA-1 thumbprint: $ConPtyRootThumbprint"
}
if (-not $ConPtyPublisherSubject -or -not $ConPtyPublisherSimpleName) {
    throw "ConPTY toolchain must pin publisher_subject and publisher_simple_name"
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

function Assert-AuthenticodeMicrosoft {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [string] $ExpectedSubject,
        [Parameter(Mandatory)] [string] $ExpectedSimpleName,
        [Parameter(Mandatory)] [string] $ExpectedRootThumbprint
    )

    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "ConPTY Authenticode signature invalid for ${Label}: status=$($sig.Status) ($($sig.StatusMessage))"
    }
    $leaf = $sig.SignerCertificate
    if ($null -eq $leaf) {
        throw "ConPTY Authenticode signature missing leaf certificate for $Label"
    }
    $actualSimpleName = $leaf.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($actualSimpleName -cne $ExpectedSimpleName) {
        throw "ConPTY Authenticode SimpleName mismatch for ${Label}: expected '$ExpectedSimpleName', got '$actualSimpleName'"
    }
    $actualSubject = [string]$leaf.Subject
    if ($actualSubject -cne $ExpectedSubject) {
        throw "ConPTY Authenticode leaf Subject mismatch for ${Label}: expected '$ExpectedSubject', got '$actualSubject'"
    }
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    try {
        if (-not $chain.Build($leaf) -or $chain.ChainElements.Count -lt 1) {
            throw "ConPTY Authenticode X509Chain build failed for $Label"
        }
        $rootCert = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
        $actualRootThumbprint = ([string]$rootCert.Thumbprint).ToUpperInvariant()
        if ($actualRootThumbprint -cne $ExpectedRootThumbprint.ToUpperInvariant()) {
            throw "ConPTY Authenticode root CA thumbprint mismatch for ${Label}: expected '$ExpectedRootThumbprint', got '$actualRootThumbprint'"
        }
    } finally {
        $chain.Dispose()
    }
}

function Assert-ConPtyBinary {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $ExpectedName,
        [Parameter(Mandatory)] [string] $ExpectedSha256,
        [Parameter(Mandatory)] [long] $ExpectedSize,
        [Parameter(Mandatory)] [uint16] $ExpectedPeMachine,
        [Parameter(Mandatory)] [string] $ExpectedSubject,
        [Parameter(Mandatory)] [string] $ExpectedSimpleName,
        [Parameter(Mandatory)] [string] $ExpectedRootThumbprint,
        [Parameter(Mandatory)] [bool] $VerifyAuthenticode
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "ConPTY binary missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path
    if ($item.Length -ne $ExpectedSize) {
        throw "ConPTY binary size mismatch for ${ExpectedName}: expected $ExpectedSize bytes, got $($item.Length)"
    }
    $actualSha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha256 -ne $ExpectedSha256.ToLowerInvariant()) {
        throw "ConPTY binary SHA-256 mismatch for ${ExpectedName}: expected $ExpectedSha256, got $actualSha256"
    }
    $actualMachine = Get-PeMachine -Path $Path
    if ($actualMachine -ne $ExpectedPeMachine) {
        throw ("ConPTY binary PE machine mismatch for ${ExpectedName}: expected 0x{0:X4}, got 0x{1:X4}" -f $ExpectedPeMachine, $actualMachine)
    }
    if ($VerifyAuthenticode) {
        Assert-AuthenticodeMicrosoft -Path $Path -Label $ExpectedName -ExpectedSubject $ExpectedSubject -ExpectedSimpleName $ExpectedSimpleName -ExpectedRootThumbprint $ExpectedRootThumbprint
    }
}

$package = if ($PackagePath) { [IO.Path]::GetFullPath($PackagePath) } else { Join-Path $cache $ConPtyPackage }
if (-not (Test-Path -LiteralPath $package -PathType Leaf)) {
    if ($PackagePath) {
        throw "Specified ConPTY package not found: $package"
    }
    [System.Net.ServicePointManager]::SecurityProtocol =
        [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $partial = "$package.$PID.$([guid]::NewGuid().ToString('N')).partial"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $ConPtyUrl -OutFile $partial
        $partialHash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($partialHash -ne $ConPtySha256) {
            throw "Microsoft.Windows.Console.ConPTY $ConPtyVersion SHA-256 mismatch: expected $ConPtySha256, got $partialHash"
        }
        try {
            Move-Item -LiteralPath $partial -Destination $package -Force
        } catch {
            if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw }
            $racedHash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($racedHash -ne $ConPtySha256) { throw }
        }
    } finally {
        if (Test-Path -LiteralPath $partial) {
            Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
        }
    }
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

$pairs = @(
    @{ Name = "conpty.dll"; Entry = [string]$dllSpec.entry; Dest = $dllPath; Spec = $dllSpec },
    @{ Name = "OpenConsole.exe"; Entry = [string]$exeSpec.entry; Dest = $openConsolePath; Spec = $exeSpec }
)

$needsExtract = $false
foreach ($pair in $pairs) {
    if (-not (Test-Path -LiteralPath $pair.Dest -PathType Leaf)) {
        $needsExtract = $true
        break
    }
    try {
        Assert-ConPtyBinary -Path $pair.Dest -ExpectedName $pair.Name -ExpectedSha256 ([string]$pair.Spec.sha256) -ExpectedSize ([long]$pair.Spec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $ConPtyPublisherSubject -ExpectedSimpleName $ConPtyPublisherSimpleName -ExpectedRootThumbprint $ConPtyRootThumbprint -VerifyAuthenticode $isWindowsHost
    } catch {
        $needsExtract = $true
        break
    }
}

if ($needsExtract) {
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($package)
    try {
        foreach ($pair in $pairs) {
            $entry = $zip.GetEntry($pair.Entry)
            if ($null -eq $entry) {
                throw "ConPTY package is missing expected entry: $($pair.Entry)"
            }
            $tmp = "$($pair.Dest).$PID.$([guid]::NewGuid().ToString('N')).partial"
            try {
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmp, $true)
                Assert-ConPtyBinary -Path $tmp -ExpectedName $pair.Name -ExpectedSha256 ([string]$pair.Spec.sha256) -ExpectedSize ([long]$pair.Spec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $ConPtyPublisherSubject -ExpectedSimpleName $ConPtyPublisherSimpleName -ExpectedRootThumbprint $ConPtyRootThumbprint -VerifyAuthenticode $isWindowsHost
                try {
                    Move-Item -LiteralPath $tmp -Destination $pair.Dest -Force
                } catch {
                    if (-not (Test-Path -LiteralPath $pair.Dest -PathType Leaf)) { throw }
                    Assert-ConPtyBinary -Path $pair.Dest -ExpectedName $pair.Name -ExpectedSha256 ([string]$pair.Spec.sha256) -ExpectedSize ([long]$pair.Spec.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $ConPtyPublisherSubject -ExpectedSimpleName $ConPtyPublisherSimpleName -ExpectedRootThumbprint $ConPtyRootThumbprint -VerifyAuthenticode $isWindowsHost
                }
            } finally {
                if (Test-Path -LiteralPath $tmp) {
                    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } finally {
        $zip.Dispose()
    }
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
