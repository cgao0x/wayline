<#
.SYNOPSIS
    OpenTruth Windows development environment check & bootstrap helper.
.DESCRIPTION
    Verifies prerequisites for React UI preview (Bun/Node) and native Tauri 2 + Rust builds
    (Rustup/Cargo, MSVC C++ Build Tools, WebView2, Tauri CLI, and mihomo sidecar).
#>

[CmdletBinding()]
param(
    [switch]$InstallUiDeps
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$UiDir = Join-Path $RepoRoot 'apps\ot-app\ui'
$SidecarDir = Join-Path $RepoRoot 'apps\ot-app\src-tauri\binaries'

function Write-Check {
    param([string]$Name, [bool]$Ok, [string]$Detail)
    if ($Ok) {
        Write-Host "[OK]   $Name - $Detail" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $Name - $Detail" -ForegroundColor Yellow
    }
}

Write-Host "=== OpenTruth Dev Environment Check ===" -ForegroundColor Cyan
Write-Host "Workspace: $RepoRoot`n"

# 1. Bun
$bunCmd = Get-Command bun -ErrorAction SilentlyContinue
if ($bunCmd) {
    $bunVer = (& bun --version 2>$null)
    Write-Check "Bun" $true "v$bunVer ($($bunCmd.Source))"
} else {
    Write-Check "Bun" $false "Install via: powershell -c `"irm bun.sh/install.ps1 | iex`""
}

# 2. Rust toolchain
$cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
$rustcCmd = Get-Command rustc -ErrorAction SilentlyContinue
if ($cargoCmd -and $rustcCmd) {
    $rustVer = (& rustc --version 2>$null)
    Write-Check "Rust/Cargo" $true "$rustVer"
} else {
    Write-Check "Rust/Cargo" $false "Install Rustup (x86_64-pc-windows-msvc) from https://rustup.rs"
}

# 3. MSVC Build Tools (cl.exe / link.exe via vswhere)
$vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$hasMsvc = $false
if (Test-Path $vsWhere) {
    $vsPath = & $vsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    if ($vsPath) {
        $hasMsvc = $true
        Write-Check "MSVC Build Tools" $true "$vsPath"
    }
}
if (-not $hasMsvc) {
    Write-Check "MSVC Build Tools" $false "Install Visual Studio Build Tools with 'Desktop development with C++'"
}

# 4. WebView2 Runtime
$wv2Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$hasWv2 = Test-Path $wv2Key
Write-Check "WebView2 Runtime" $hasWv2 $(if ($hasWv2) { "Installed" } else { "Install Microsoft Edge WebView2 Evergreen Runtime" })

# 5. Tauri CLI
$hasTauriCli = $false
if ($cargoCmd) {
    $tauriHelp = & cargo tauri --version 2>$null
    if ($LASTEXITCODE -eq 0 -and $tauriHelp) {
        $hasTauriCli = $true
        Write-Check "cargo-tauri" $true "$tauriHelp"
    }
}
if (-not $hasTauriCli) {
    Write-Check "cargo-tauri" $false "Install via: cargo install tauri-cli --version ^2.0"
}

# 6. mihomo sidecar binary
$mihomoExe = Join-Path $SidecarDir 'mihomo-x86_64-pc-windows-msvc.exe'
$hasMihomo = Test-Path $mihomoExe
Write-Check "mihomo sidecar" $hasMihomo $(if ($hasMihomo) { $mihomoExe } else { "Place mihomo Windows amd64 binary at $mihomoExe" })

if ($InstallUiDeps -and $bunCmd) {
    Write-Host "`nInstalling UI dependencies via bun install..." -ForegroundColor Cyan
    Push-Location $UiDir
    try {
        & bun install
    } finally {
        Pop-Location
    }
}

Write-Host "`nNext steps:" -ForegroundColor Cyan
Write-Host "  1. UI preview:  cd apps\ot-app\ui; bun install; bun run dev"
Write-Host "  2. Rust tests:  cargo test --workspace"
Write-Host "  3. Tauri app:   cd apps\ot-app; cargo tauri dev"
