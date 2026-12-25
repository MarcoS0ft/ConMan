[CmdletBinding()]
param(
    [Parameter()]
    [string] $StageDir = "dist/stage",

    [Parameter()]
    [string] $OutputDir = "dist/packages"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$repo = (Resolve-Path (Join-Path $PSScriptRoot "../../..")).Path
. (Join-Path $PSScriptRoot "version.ps1")
function Existing([string] $Path) {
    $candidate = if ([IO.Path]::IsPathRooted($Path)) { $Path } else { Join-Path $repo $Path }
    return (Resolve-Path -LiteralPath ([IO.Path]::GetFullPath($candidate))).Path
}
$stage = Existing $StageDir
$output = Existing $OutputDir
$metadata = Get-Content -LiteralPath (Join-Path $stage "release-metadata.json") -Raw | ConvertFrom-Json
$platform = [string]$metadata.platform
$platformRuntime = @{
    "windows-x86_64" = "win-x64"
    "windows-arm64" = "win-arm64"
}
if (-not $platformRuntime.ContainsKey($platform)) {
    throw "Expected windows-x86_64 or windows-arm64 release metadata, got '$platform'"
}
$runtime = $platformRuntime[$platform]
$base = "conman-$($metadata.sanitized_version)-$platform"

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

$expectedMachine = if ($runtime -eq "win-x64") { 0x8664 } elseif ($runtime -eq "win-arm64") { 0xAA64 } else { throw "Unsupported runtime: $runtime" }
$conptyArch = if ($runtime -eq "win-x64") { "x64" } else { "arm64" }
$conptyToolchain = Get-Content -LiteralPath (Join-Path $repo "packaging/windows/conpty-toolchain.json") -Raw | ConvertFrom-Json
$conptySpec = $conptyToolchain.architectures.PSObject.Properties[$conptyArch].Value
$conptyPublisherSubject = [string]$conptyToolchain.publisher_subject
$conptyPublisherSimpleName = [string]$conptyToolchain.publisher_simple_name
$conptyRootThumbprint = ([string]$conptyToolchain.publisher_root_thumbprint).ToUpperInvariant()
$isWindowsHost = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
    [System.Runtime.InteropServices.OSPlatform]::Windows
)
foreach ($name in @("conman.exe", "conmanctl.exe", "ghostty-vt.dll")) {
    $path = Join-Path $stage $name
    if ((Get-PeMachine $path) -ne $expectedMachine) {
        throw "Staged $name PE machine does not match $runtime"
    }
}

function Assert-PackagedConPtyEntry {
    param(
        [Parameter(Mandatory)] $ZipArchive,
        [Parameter(Mandatory)] [string] $EntryName,
        [Parameter(Mandatory)] [string] $ExpectedSha256,
        [Parameter(Mandatory)] [long] $ExpectedSize,
        [Parameter(Mandatory)] [uint16] $ExpectedPeMachine,
        [Parameter(Mandatory)] [string] $ExpectedSubject,
        [Parameter(Mandatory)] [string] $ExpectedSimpleName,
        [Parameter(Mandatory)] [string] $ExpectedRootThumbprint,
        [Parameter(Mandatory)] [string] $Context
    )
    $entry = $ZipArchive.GetEntry($EntryName)
    if ($null -eq $entry) { throw "$Context missing $EntryName" }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("conman-verify-" + [guid]::NewGuid().ToString("N") + "-" + [IO.Path]::GetFileName($EntryName))
    try {
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmp, $true)
        $item = Get-Item -LiteralPath $tmp
        if ($item.Length -ne $ExpectedSize) {
            throw "$Context $EntryName size mismatch: expected $ExpectedSize, got $($item.Length)"
        }
        $actualHash = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "$Context $EntryName SHA-256 mismatch: expected $ExpectedSha256, got $actualHash"
        }
        if ((Get-PeMachine $tmp) -ne $ExpectedPeMachine) {
            throw "$Context $EntryName PE machine does not match $runtime"
        }
        if ($isWindowsHost) {
            $sig = Get-AuthenticodeSignature -LiteralPath $tmp
            if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
                throw "$Context $EntryName Authenticode signature invalid: $($sig.Status)"
            }
            $leaf = $sig.SignerCertificate
            if ($null -eq $leaf) {
                throw "$Context $EntryName Authenticode signature missing leaf certificate"
            }
            $actualSimpleName = $leaf.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            if ($actualSimpleName -cne $ExpectedSimpleName) {
                throw "$Context $EntryName Authenticode SimpleName mismatch: expected '$ExpectedSimpleName', got '$actualSimpleName'"
            }
            $actualSubject = [string]$leaf.Subject
            if ($actualSubject -cne $ExpectedSubject) {
                throw "$Context $EntryName Authenticode leaf Subject mismatch: expected '$ExpectedSubject', got '$actualSubject'"
            }
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            try {
                if (-not $chain.Build($leaf) -or $chain.ChainElements.Count -lt 1) {
                    throw "$Context $EntryName Authenticode X509Chain build failed"
                }
                $rootCert = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
                $actualRootThumbprint = ([string]$rootCert.Thumbprint).ToUpperInvariant()
                if ($actualRootThumbprint -cne $ExpectedRootThumbprint.ToUpperInvariant()) {
                    throw "$Context $EntryName Authenticode root CA thumbprint mismatch: expected '$ExpectedRootThumbprint', got '$actualRootThumbprint'"
                }
            } finally {
                $chain.Dispose()
            }
        }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

function Assert-PackagedNoticeContainsConPty {
    param(
        [Parameter(Mandatory)] $ZipArchive,
        [Parameter(Mandatory)] [string] $EntryName,
        [Parameter(Mandatory)] [string] $Context
    )
    $entry = $ZipArchive.GetEntry($EntryName)
    if ($null -eq $entry) { throw "$Context missing $EntryName" }
    $reader = New-Object IO.StreamReader($entry.Open())
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
    foreach ($marker in @("Microsoft.Windows.Console.ConPTY", "WindowsConPTY-LICENSE-MIT.txt")) {
        if ($text -notlike "*$marker*") {
            throw "$Context $EntryName is missing ConPTY attribution marker '$marker'"
        }
    }
}

function Optional-Property {
    param([Parameter(Mandatory)] $Object, [Parameter(Mandatory)] [string] $Name)
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}
# Build the exact expected names without accepting arbitrary executable or MSI
# output from the tool. A Velopack full nupkg is the only installed-update asset; Setup
# and MSI are initial-install artifacts and are never independently selected.
$metadataChannel = Optional-Property -Object $metadata -Name "channel"
$channel = if ($metadataChannel) { [string]$metadataChannel } elseif ($metadata.version -match "-dev(?:[.+-]|$)") { "dev" } else { "stable" }
$expected = @(
    "$base.zip", "$base.zip.sha256",
    "$base-$channel-full.nupkg", "$base-$channel-full.nupkg.sha256",
    "$base-$channel-setup.exe", "$base-$channel-setup.exe.sha256",
    "$base-$channel.msi", "$base-$channel.msi.sha256"
)
foreach ($name in $expected) {
    $path = Join-Path $output $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Expected Windows artifact missing: $path" }
    if ((Get-Item -LiteralPath $path).Length -eq 0) { throw "Windows artifact is empty: $path" }
}
foreach ($name in @("$base.zip", "$base-$channel-full.nupkg", "$base-$channel-setup.exe", "$base-$channel.msi")) {
    $artifact = Join-Path $output $name
    $checksum = "$artifact.sha256"
    $line = (Get-Content -LiteralPath $checksum -Raw).Trim()
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "Malformed SHA-256 file: $checksum" }
    $actual = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Matches[1] -or $Matches[2] -cne $name) { throw "Checksum mismatch or wrong name for $artifact" }
}

# Verify the MSI database itself, not just the version supplied to vpk.
$revision = & git -C $repo rev-list --count HEAD
if ($LASTEXITCODE -ne 0) { throw "Could not determine the MSI build's Git revision" }
$expectedMsiVersion = Get-ConManMsiVersion -Version ([string]$metadata.version) -Revision $revision
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase((Join-Path $output "$base-$channel.msi"), 0)
$view = $database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductVersion'")
$record = $null
try {
    $view.Execute()
    $record = $view.Fetch()
    if ($null -eq $record -or $record.StringData(1) -cne $expectedMsiVersion) {
        throw "MSI ProductVersion does not match expected $expectedMsiVersion"
    }
} finally {
    $view.Close()
    foreach ($comObject in @($record, $view, $database, $installer)) {
        if ($null -ne $comObject) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($comObject) }
    }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $output "$base.zip"))
try {
    $members = @($archive.Entries | ForEach-Object { $_.FullName })
    $zipExpected = @(
        "$base/conman.exe", "$base/conmanctl.exe", "$base/ghostty-vt.dll",
        "$base/conpty.dll", "$base/OpenConsole.exe",
        "$base/licenses/LICENSE-MIT", "$base/licenses/LICENSE-APACHE",
        "$base/licenses/NOTICE.md", "$base/licenses/JetBrainsMono-OFL.txt",
        "$base/licenses/SymbolsNerdFont-LICENSE-MIT.txt",
        "$base/licenses/WindowsConPTY-LICENSE-MIT.txt"
    )
    $difference = Compare-Object -ReferenceObject $zipExpected -DifferenceObject $members
    if ($difference) { throw "Portable ZIP contents differ from the required runtime set: $($difference | Out-String)" }
    Assert-PackagedConPtyEntry -ZipArchive $archive -EntryName "$base/conpty.dll" -ExpectedSha256 ([string]$conptySpec.conpty_dll.sha256) -ExpectedSize ([long]$conptySpec.conpty_dll.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $conptyPublisherSubject -ExpectedSimpleName $conptyPublisherSimpleName -ExpectedRootThumbprint $conptyRootThumbprint -Context "Portable ZIP"
    Assert-PackagedConPtyEntry -ZipArchive $archive -EntryName "$base/OpenConsole.exe" -ExpectedSha256 ([string]$conptySpec.open_console_exe.sha256) -ExpectedSize ([long]$conptySpec.open_console_exe.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $conptyPublisherSubject -ExpectedSimpleName $conptyPublisherSimpleName -ExpectedRootThumbprint $conptyRootThumbprint -Context "Portable ZIP"
    Assert-PackagedNoticeContainsConPty -ZipArchive $archive -EntryName "$base/licenses/NOTICE.md" -Context "Portable ZIP"
} finally { $archive.Dispose() }

# Inspect the nupkg payload itself. This protects the package lineage from an
# accidental extra helper/config/cache file and proves that conmanctl remains
# beside its bundled runtime only where the package layout requires it.
$nupkg = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $output "$base-$channel-full.nupkg"))
try {
    $payload = @($nupkg.Entries | Where-Object { -not $_.FullName.EndsWith('/') } | ForEach-Object { $_.FullName })
    $requiredPayload = @(
        "lib/app/conman.exe", "lib/app/ghostty-vt.dll",
        "lib/app/conpty.dll", "lib/app/OpenConsole.exe",
        "lib/app/bin/conmanctl.exe",
        "lib/app/licenses/LICENSE-MIT", "lib/app/licenses/LICENSE-APACHE",
        "lib/app/licenses/NOTICE.md", "lib/app/licenses/JetBrainsMono-OFL.txt",
        "lib/app/licenses/SymbolsNerdFont-LICENSE-MIT.txt",
        "lib/app/licenses/WindowsConPTY-LICENSE-MIT.txt"
    )
    foreach ($required in $requiredPayload) {
        if ($required -notin $payload) { throw "Velopack package payload missing $required" }
    }
    Assert-PackagedConPtyEntry -ZipArchive $nupkg -EntryName "lib/app/conpty.dll" -ExpectedSha256 ([string]$conptySpec.conpty_dll.sha256) -ExpectedSize ([long]$conptySpec.conpty_dll.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $conptyPublisherSubject -ExpectedSimpleName $conptyPublisherSimpleName -ExpectedRootThumbprint $conptyRootThumbprint -Context "Velopack package"
    Assert-PackagedConPtyEntry -ZipArchive $nupkg -EntryName "lib/app/OpenConsole.exe" -ExpectedSha256 ([string]$conptySpec.open_console_exe.sha256) -ExpectedSize ([long]$conptySpec.open_console_exe.size_bytes) -ExpectedPeMachine $expectedMachine -ExpectedSubject $conptyPublisherSubject -ExpectedSimpleName $conptyPublisherSimpleName -ExpectedRootThumbprint $conptyRootThumbprint -Context "Velopack package"
    Assert-PackagedNoticeContainsConPty -ZipArchive $nupkg -EntryName "lib/app/licenses/NOTICE.md" -Context "Velopack package"
    # These are the only files vpk 1.2.0 is allowed to add around the exact
    # application payload. In particular, config/database/credential/cache
    # files must never become versioned package content by accident.
    $allowedPayload = @(
        "[Content_Types].xml", "com.marcos0ft.conman.nuspec", "setup.ico", "_rels/.rels",
        "lib/app/conman_ExecutionStub.exe", "lib/app/conman.exe", "lib/app/ghostty-vt.dll",
        "lib/app/conpty.dll", "lib/app/OpenConsole.exe",
        "lib/app/sq.version", "lib/app/Squirrel.exe", "lib/app/bin/conmanctl.exe",
        "lib/app/licenses/LICENSE-MIT", "lib/app/licenses/LICENSE-APACHE",
        "lib/app/licenses/NOTICE.md", "lib/app/licenses/JetBrainsMono-OFL.txt",
        "lib/app/licenses/SymbolsNerdFont-LICENSE-MIT.txt",
        "lib/app/licenses/WindowsConPTY-LICENSE-MIT.txt"
    )
    $unexpected = @($payload | Where-Object { $_ -notin $allowedPayload })
    if ($unexpected.Count -ne 0) {
        throw "Velopack package contains unexplained members: $($unexpected -join ', ')"
    }
    $nuspecEntry = $nupkg.GetEntry("com.marcos0ft.conman.nuspec")
    if ($null -eq $nuspecEntry) { throw "Velopack package is missing its nuspec manifest" }
    $reader = New-Object IO.StreamReader($nuspecEntry.Open())
    try { $nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
    $expectedArchitecture = if ($runtime -eq "win-x64") { "x64" } elseif ($runtime -eq "win-arm64") { "arm64" } else { throw "Unsupported runtime: $runtime" }
    if ($nuspec -notmatch "<machineArchitecture>$expectedArchitecture</machineArchitecture>") {
        throw "Velopack nuspec machineArchitecture does not match $runtime"
    }
    if ($nuspec -notmatch "<rid>$([regex]::Escape($runtime))</rid>") {
        throw "Velopack nuspec runtime identifier does not match $runtime"
    }
} finally { $nupkg.Dispose() }

Write-Output "VALIDATED=$output"
