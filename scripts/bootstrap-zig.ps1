<#
.SYNOPSIS
    Bootstrap the EXACT Zig toolchain required to build Ghostty's libghostty-vt (0.17.1) on Windows.

.DESCRIPTION
    The pinned Ghostty vt-1.1.0 release requires Zig 0.17.1.
    Downloads Zig 0.17.1 to a project-local .zig\ directory, verifies its pinned SHA-256
    checksum, and prints how to put it on PATH. Idempotent: reuses an existing correct copy.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\bootstrap-zig.ps1
    # then, as printed:
    $env:PATH = "<repo>\.zig\zig-x86_64-windows-0.17.1;$env:PATH"
#>
$ErrorActionPreference = "Stop"
$ZigVersion = "0.17.1"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DestRoot = Join-Path $RepoRoot ".zig"

function Show-Result($dir) {
    Write-Host ""
    Write-Host "Zig $ZigVersion ready at: $dir"
    Write-Host "Add it to PATH for this shell:"
    Write-Host "    `$env:PATH = `"$dir;`$env:PATH`""
}

# 1. Already correct on PATH?
$zigCmd = Get-Command zig -ErrorAction SilentlyContinue
if ($zigCmd) {
    $have = (& $zigCmd.Source version) 2>$null
    if ($have -eq $ZigVersion) {
        Write-Host "Zig $ZigVersion already on PATH ($($zigCmd.Source)). Nothing to do."
        return
    }
    Write-Host "Note: 'zig' on PATH is $have (need $ZigVersion); installing a project-local copy."
}

# 2. Target triple (Windows; arch from the OS).
$arch = if ([Environment]::Is64BitOperatingSystem) { "x86_64" } else { "x86" }
if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { $arch = "aarch64" }
$triple = "$arch-windows"
$ExpectedSha256 = @{
    "x86_64-windows"  = "b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e"
    "aarch64-windows" = "4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15"
    "x86-windows"     = "a93f48164339ecc3c2d8f470d5b5d8ec54895db3aabdd1737c216ddf9284fd8d"
}
if (-not $ExpectedSha256.ContainsKey($triple)) {
    throw "Unsupported Zig target triple: $triple"
}
$want = $ExpectedSha256[$triple]
$name = "zig-$triple-$ZigVersion"
$zigDir = Join-Path $DestRoot $name
$zigExe = Join-Path $zigDir "zig.exe"

# 3. Already downloaded?
if ((Test-Path $zigExe) -and ((& $zigExe version) 2>$null) -eq $ZigVersion) {
    Show-Result $zigDir
    return
}

# 4. Download + verify + extract.
$url = "https://ziglang.org/download/$ZigVersion/$name.zip"
New-Item -ItemType Directory -Force -Path $DestRoot | Out-Null
$zip = Join-Path $DestRoot "$name.zip"
Write-Host "Downloading $url ..."
Invoke-WebRequest -Uri $url -OutFile $zip

# Verify sha256 against the pinned official ziglang.org checksum.
$got = (Get-FileHash -Algorithm SHA256 -Path $zip).Hash.ToLower()
if ($got -ne $want.ToLower()) {
    Remove-Item $zip -Force
    throw "sha256 mismatch for $name.zip (expected $want, got $got)"
}
Write-Host "sha256 verified."

Write-Host "Extracting ..."
if (Test-Path $zigDir) { Remove-Item -Recurse -Force $zigDir }
# tar (bsdtar) ships with Windows 10+ and extracts the zip far faster than Expand-Archive.
tar -xf $zip -C $DestRoot
Remove-Item $zip -Force

# 5. Confirm and report.
$gotVer = (& $zigExe version) 2>$null
if ($gotVer -ne $ZigVersion) { throw "Extracted Zig reports '$gotVer', expected $ZigVersion." }
Show-Result $zigDir
