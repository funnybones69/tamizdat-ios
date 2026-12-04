<#
.SYNOPSIS
Syncs the minimal self-contained Rust core workspace + vendored rustls from
tamizdat-rs into ./rust-core/ so this iOS repository builds 100% self-contained
on GitHub Actions (macos-15) with zero external private repository tokens.

.DESCRIPTION
Excludes server/tooling/docs/golden/panel/target artifacts:
  - target/
  - crates/tamizdat-server
  - crates/tamizdat-tools
  - panel/, golden/, docs/, tools/

Rewrites rust-core/Cargo.toml to strip excluded workspace members while
preserving [workspace.dependencies], [profile.release], and [patch.crates-io].
#>
[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$DestDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Join-Path (Split-Path $RepoRoot -Parent) "tamizdat-rs"
}
if ([string]::IsNullOrWhiteSpace($DestDir)) {
    $DestDir = Join-Path $RepoRoot "rust-core"
}

$SourceDir = (Resolve-Path $SourceDir).Path
if (-not (Test-Path (Join-Path $SourceDir "Cargo.toml"))) {
    throw "Source Cargo.toml not found at $SourceDir"
}
if (-not (Test-Path (Join-Path $SourceDir "crates\tamizdat-ios-ffi\Cargo.toml"))) {
    throw "Expected crates\tamizdat-ios-ffi\Cargo.toml in $SourceDir"
}
if (-not (Test-Path (Join-Path $SourceDir "vendor\rustls\Cargo.toml"))) {
    throw "Expected vendor\rustls\Cargo.toml in $SourceDir"
}

Write-Host "Syncing Rust core:"
Write-Host "  Source: $SourceDir"
Write-Host "  Dest:   $DestDir"

New-Item -ItemType Directory -Force -Path $DestDir | Out-Null

# Preserve rust-core/target if present locally; recreate crates/ and vendor/ cleanly.
$DestCrates = Join-Path $DestDir "crates"
$DestVendor = Join-Path $DestDir "vendor"
if (Test-Path $DestCrates) { Remove-Item -Recurse -Force $DestCrates }
if (Test-Path $DestVendor) { Remove-Item -Recurse -Force $DestVendor }
New-Item -ItemType Directory -Force -Path $DestCrates | Out-Null
New-Item -ItemType Directory -Force -Path $DestVendor | Out-Null

function Copy-TreeFiltered {
    param(
        [string]$From,
        [string]$To,
        [string[]]$ExcludeDirs = @("target", ".git", "node_modules")
    )
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    $args = @(
        $From,
        $To,
        "/E",
        "/NFL", "/NDL", "/NJH", "/NJS", "/NP",
        "/R:2", "/W:1"
    )
    if ($ExcludeDirs.Count -gt 0) {
        $args += "/XD"
        $args += $ExcludeDirs
    }
    $null = & robocopy @args
    # Robocopy exit codes 0..7 indicate success; >=8 indicate failure.
    if ($LASTEXITCODE -ge 8) {
        throw "robocopy failed ($LASTEXITCODE) copying $From -> $To"
    }
}

$ExcludedCrates = @("tamizdat-server", "tamizdat-tools")
$CopiedCrates = New-Object System.Collections.Generic.List[string]

Get-ChildItem -Path (Join-Path $SourceDir "crates") -Directory | Sort-Object Name | ForEach-Object {
    if ($ExcludedCrates -contains $_.Name) {
        Write-Host "  [skip] crates/$($_.Name)"
        return
    }
    Write-Host "  [copy] crates/$($_.Name)"
    Copy-TreeFiltered -From $_.FullName -To (Join-Path $DestCrates $_.Name)
    $CopiedCrates.Add($_.Name)
}

$CopiedVendors = New-Object System.Collections.Generic.List[string]
Get-ChildItem -Path (Join-Path $SourceDir "vendor") -Directory | Sort-Object Name | ForEach-Object {
    Write-Host "  [copy] vendor/$($_.Name)"
    Copy-TreeFiltered -From $_.FullName -To (Join-Path $DestVendor $_.Name)
    $CopiedVendors.Add($_.Name)
}

# Copy root metadata files.
foreach ($file in @("rust-toolchain.toml", "NOTICE.md")) {
    $srcFile = Join-Path $SourceDir $file
    if (Test-Path $srcFile) {
        Copy-Item -Force $srcFile (Join-Path $DestDir $file)
    }
}

# Rewrite Cargo.toml to exclude server/tools crates and ensure ios-ffi is included.
$CargoTomlRaw = Get-Content -Raw -Encoding UTF8 (Join-Path $SourceDir "Cargo.toml")
$Lines = $CargoTomlRaw -split "`r?`n"
$OutLines = New-Object System.Collections.Generic.List[string]
$HasIosFfiMember = $false
$InMembers = $false

foreach ($line in $Lines) {
    if ($line -match '^\s*members\s*=\s*\[') {
        $InMembers = $true
        $OutLines.Add($line)
        continue
    }
    if ($InMembers) {
        if ($line -match '^\s*\]') {
            if (-not $HasIosFfiMember) {
                $OutLines.Add('    "crates/tamizdat-ios-ffi",')
                $HasIosFfiMember = $true
            }
            $InMembers = $false
            $OutLines.Add($line)
            continue
        }
        $skip = $false
        foreach ($ex in $ExcludedCrates) {
            if ($line -match [regex]::Escape("crates/$ex")) {
                $skip = $true
                break
            }
        }
        if ($skip) {
            continue
        }
        if ($line -match 'crates/tamizdat-ios-ffi') {
            $HasIosFfiMember = $true
        }
    }
    $OutLines.Add($line)
}

$FinalToml = ($OutLines -join "`n").TrimEnd() + "`n"
if ($FinalToml -notmatch '\[profile\.release-ios\]') {
    $FinalToml += @"

# Size-optimized release profile for iOS NetworkExtension (50 MiB jetsam cap).
[profile.release-ios]
inherits = "release"
opt-level = "z"
lto = "thin"
codegen-units = 1
strip = "debuginfo"
panic = "abort"
"@
}

# Write UTF-8 without BOM so Cargo on Linux/macOS parses cleanly.
[System.IO.File]::WriteAllText(
    (Join-Path $DestDir "Cargo.toml"),
    $FinalToml,
    (New-Object System.Text.UTF8Encoding($false))
)

# Strip server/e2e dev-dependencies (keeping tempfile for unit tests) +
# server-dependent e2e test from synced tamizdat-ios-ffi so rust-core/ builds
# and runs unit tests 100% self-contained without pulling tamizdat-server or
# rusqlite into the iOS repo.
$IosFfiCargo = Join-Path $DestCrates "tamizdat-ios-ffi\Cargo.toml"
$IosFfiTomlRaw = Get-Content -Raw -Encoding UTF8 $IosFfiCargo
$IosFfiLines = $IosFfiTomlRaw -split "`r?`n"
$IosFfiOut = New-Object System.Collections.Generic.List[string]
$InDevDeps = $false
foreach ($line in $IosFfiLines) {
    if ($line -match '^\s*\[dev-dependencies\]') {
        $InDevDeps = $true
        $IosFfiOut.Add('[dev-dependencies]')
        $IosFfiOut.Add('tempfile.workspace = true')
        continue
    }
    if ($InDevDeps -and $line -match '^\s*\[') {
        $InDevDeps = $false
    }
    if (-not $InDevDeps) {
        $IosFfiOut.Add($line)
    }
}
[System.IO.File]::WriteAllText(
    $IosFfiCargo,
    (($IosFfiOut -join "`n").TrimEnd() + "`n"),
    (New-Object System.Text.UTF8Encoding($false))
)
$ServerE2eTest = Join-Path $DestCrates "tamizdat-ios-ffi\tests\ios_ffi_e2e.rs"
if (Test-Path $ServerE2eTest) {
    Remove-Item -Force $ServerE2eTest
}

# Copy Cargo.lock if present so dependency versions remain pinned.
$SrcLock = Join-Path $SourceDir "Cargo.lock"
if (Test-Path $SrcLock) {
    Copy-Item -Force $SrcLock (Join-Path $DestDir "Cargo.lock")
}

# Sanity-check frozen C-ABI headers inside synced rust-core.
$HeaderPath = Join-Path $DestCrates "tamizdat-ios-ffi\include\TamizdatCore.h"
$ModuleMapPath = Join-Path $DestCrates "tamizdat-ios-ffi\include\module.modulemap"
if (-not (Test-Path $HeaderPath)) {
    throw "Missing C-ABI header after sync: $HeaderPath"
}
if (-not (Test-Path $ModuleMapPath)) {
    throw "Missing module.modulemap after sync: $ModuleMapPath"
}

Write-Host ""
Write-Host "OK — synced $($CopiedCrates.Count) crates + $($CopiedVendors.Count) vendor crate(s) into $DestDir"
Write-Host "  Crates: $($CopiedCrates -join ', ')"
Write-Host "  Vendor: $($CopiedVendors -join ', ')"
Write-Host "  Header: $HeaderPath"
