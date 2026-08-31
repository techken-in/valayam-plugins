$ErrorActionPreference = "Stop"

$root = if ($PSScriptRoot) { $PSScriptRoot } else { "c:\Users\venthan\Desktop\Project\Rust\valayam\plugins_ext" }
$workspaceRoot = "$root\plugins-wasm"
$distDir = "$root\dist"
$keyPath = "$root\keys\official_signer.pem"
$cliPath = "c:\Users\venthan\Desktop\Project\Rust\valayam\target\debug\valayam-cli.exe"

if (-not (Test-Path -Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir | Out-Null
}

$plugins = @(
    "api-audit", "oauth-audit", "browser-audit", "cloud-audit", "cors-audit",
    "csp-audit", "threat-audit", "dom-redirect-audit", "schema-drift", "recon-audit",
    "graphql-audit", "grpc-audit", "header-scorecard", "specialized-audit",
    "iac-audit", "iot-audit", "mobile-audit", "pii-leak-audit", "reputation-audit",
    "code-audit", "dependency-audit", "sbom-audit", "waf-bypass-verify"
)

foreach ($plugin in $plugins) {
    Write-Host "Packaging and signing $plugin..."
    $wasmName = $plugin -replace '-', '_'
    $wasmFile = "$root\target\wasm32-wasip1\release\${wasmName}.wasm"
    
    if (-not (Test-Path -Path $wasmFile)) {
        $fallback = "c:\Users\venthan\Desktop\Project\Rust\valayam\plugins\${wasmName}.wasm"
        if (Test-Path -Path $fallback) {
            $wasmFile = $fallback
        } else {
            Write-Warning "WASM file not found for $plugin. Skipping."
            continue
        }
    }
    
    $tempDir = New-Item -ItemType Directory -Path "$workspaceRoot\temp_$plugin" -Force
    
    Copy-Item -Path $wasmFile -Destination "$tempDir\${wasmName}.wasm"
    
    # Copy plugin README.md if found
    $readmeMatches = Get-ChildItem -Path "$workspaceRoot" -Recurse -File -Filter "README.md" | Where-Object { $_.Directory.Name -eq $plugin }
    if ($readmeMatches) {
        Copy-Item -Path $readmeMatches[0].FullName -Destination "$tempDir\README.md"
    }
    
    $pluginYamlContent = @"
name: "$plugin"
version: "0.1.0"
runtime: "wasm"
language: "rust"
entrypoint: "${wasmName}.wasm"
"@
    Set-Content -Path "$tempDir\plugin.yaml" -Value $pluginYamlContent -Encoding utf8
    

    
    $vpaPath = "$distDir\${plugin}-0.1.0.vpa"
    if (Test-Path -Path $vpaPath) {
        Remove-Item -Path $vpaPath -Force
    }
    
    & $cliPath plugin package $tempDir.FullName --sign $keyPath -o $vpaPath
    
    Remove-Item -Path $tempDir -Recurse -Force
    Write-Host "[+] Successfully created signed $vpaPath"
}

Write-Host "`nAll plugins signed and packaged into $distDir!"
