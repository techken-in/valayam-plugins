# =============================================================================
# scripts/build-all.ps1
# Build all Valayam WASM plugins and collect artifacts into dist/
# Usage: pwsh scripts/build-all.ps1 [-Profile Release|Debug]
# =============================================================================
param(
    [ValidateSet("Release", "Debug")]
    [string]$Profile = "Release"
)

$ErrorActionPreference = "Stop"
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir    = Split-Path -Parent $ScriptDir
$PluginsDir = Join-Path $RootDir "plugins-wasm"
$DistDir    = Join-Path $RootDir "dist"
$Target     = "wasm32-wasip1"
$CargoProfile = $Profile.ToLower()

Write-Host "==> Valayam Plugin Builder (PowerShell)" -ForegroundColor Yellow
Write-Host "    Target  : $Target"
Write-Host "    Profile : $CargoProfile"
Write-Host "    Dist    : $DistDir"
Write-Host ""

# Ensure target is installed
$installed = rustup target list --installed 2>&1
if ($installed -notmatch [regex]::Escape($Target)) {
    Write-Host "==> Installing target $Target ..." -ForegroundColor Yellow
    rustup target add $Target
}

New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# Discover plugin crates (exclude test-runner, bin, target)
$Exclude = @("test-runner", "bin", "target")
$Plugins = Get-ChildItem -Path $PluginsDir -Directory |
    Where-Object { $Exclude -notcontains $_.Name } |
    Where-Object { Test-Path (Join-Path $_.FullName "Cargo.toml") }

Write-Host "==> Found $($Plugins.Count) plugin(s) to build" -ForegroundColor Yellow
Write-Host ""

$Pass = @()
$Fail = @()

foreach ($plugin in $Plugins) {
    $manifest = Join-Path $plugin.FullName "Cargo.toml"
    Write-Host "-- Building: $($plugin.Name)" -ForegroundColor Yellow

    $buildArgs = @(
        "build",
        "--manifest-path", $manifest,
        "--target", $Target,
        "--$CargoProfile"
    )

    & cargo @buildArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "   ✗ $($plugin.Name) — cargo build failed" -ForegroundColor Red
        $Fail += $plugin.Name
        continue
    }

    # Resolve crate name (hyphens → underscores)
    $crateName = (Select-String -Path $manifest -Pattern '^name\s*=\s*"(.+)"' |
        Select-Object -First 1).Matches[0].Groups[1].Value -replace '-', '_'

    $wasmSrc = Join-Path $RootDir "target" $Target $CargoProfile "$crateName.wasm"

    if (Test-Path $wasmSrc) {
        $dest = Join-Path $DistDir "$crateName.wasm"
        Copy-Item $wasmSrc $dest -Force
        $size = [math]::Round((Get-Item $dest).Length / 1KB, 1)
        $Pass += "$($plugin.Name) (${size} KB)"
        Write-Host "   ✓ $($plugin.Name) → dist/$crateName.wasm ($size KB)" -ForegroundColor Green
    } else {
        Write-Host "   ✗ $($plugin.Name) — .wasm not found at $wasmSrc" -ForegroundColor Red
        $Fail += $plugin.Name
    }
    Write-Host ""
}

# Generate SHA-256 checksums
if ($Pass.Count -gt 0) {
    Write-Host "==> Generating checksums ..." -ForegroundColor Yellow
    $checksumsFile = Join-Path $DistDir "checksums.sha256"
    $checksums = Get-ChildItem -Path $DistDir -Filter "*.wasm" | ForEach-Object {
        $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
        "$hash  $($_.Name)"
    }
    $checksums | Set-Content -Path $checksumsFile -Encoding UTF8
    Write-Host "    checksums.sha256 written" -ForegroundColor Green
}

Write-Host ""
Write-Host "==============================="
Write-Host "✓ Built: $($Pass.Count)" -ForegroundColor Green
if ($Fail.Count -gt 0) {
    Write-Host "✗ Failed: $($Fail.Count)" -ForegroundColor Red
    $Fail | ForEach-Object { Write-Host "   - $_" }
    exit 1
}
Write-Host "==============================="
