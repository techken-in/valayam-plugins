$ErrorActionPreference = "Stop"

$workspaceRoot = "c:\Users\venthan\Desktop\Project\Rust\valayam-plugins\plugins-wasm"
$distDir = "c:\Users\venthan\Desktop\Project\Rust\valayam-plugins\dist"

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

$packages = $plugins -join " -p "
Write-Host "Building WASM for plugins..."
Invoke-Expression "cargo build -p $packages --target wasm32-wasip1 --release"

# Schemas are pre-generated in the schemas/ directory

foreach ($plugin in $plugins) {
    Write-Host "Packaging $plugin..."
    $wasmName = $plugin -replace '-', '_'
    $wasmFile = "c:\Users\venthan\Desktop\Project\Rust\valayam-plugins\target\wasm32-wasip1\release\${wasmName}.wasm"
    
    # Find the YAML file in the plugin directory (could be nested)
    $yamlFile = Get-ChildItem -Path $workspaceRoot -Filter "${plugin}.yaml" -Recurse | Select-Object -First 1
    
    # Find the schema JSON
    $schemaFile = Get-ChildItem -Path $workspaceRoot -Filter "${plugin}.json" -Recurse | Select-Object -First 1
    
    if (-not (Test-Path -Path $wasmFile)) {
        Write-Warning "WASM file not found for $plugin. Skipping."
        continue
    }
    
    $tempDir = New-Item -ItemType Directory -Path "$workspaceRoot\temp_$plugin" -Force
    
    Copy-Item -Path $wasmFile -Destination $tempDir
    if ($yamlFile) {
        Copy-Item -Path $yamlFile.FullName -Destination $tempDir
        $resourcesDir = Join-Path $yamlFile.Directory.FullName "resources"
        if (Test-Path -Path $resourcesDir) {
            Copy-Item -Path $resourcesDir -Destination $tempDir -Recurse
        }
    }
    if ($schemaFile) {
        Copy-Item -Path $schemaFile.FullName -Destination $tempDir
    }
    
    $vpaPath = "$distDir\${plugin}-0.1.0.vpa"
    if (Test-Path -Path $vpaPath) {
        Remove-Item -Path $vpaPath
    }
    
    Compress-Archive -Path "$tempDir\*" -DestinationPath $vpaPath
    Remove-Item -Path $tempDir -Recurse -Force
    Write-Host "Successfully packaged $vpaPath"
}

Write-Host "All plugins packaged successfully in $distDir!"
