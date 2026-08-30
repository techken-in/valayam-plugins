# Valayam Plugin Architecture

Valayam utilizes an extensible, WebAssembly-based plugin architecture powered by Extism. This allows the core platform to remain decoupled from individual scanning logic and compliance mappings.

## The `.vpa` Format (Valayam Plugin Archive)

Plugins are distributed as `.vpa` files, which are standard ZIP archives containing:
1. **WASM Module (`*.wasm`)**: The sandboxed execution logic for the audit (e.g., API scan, SAST, CSP check).
2. **Manifest (`*.yaml`)**: Metadata about the plugin, execution targets, and crucial **enterprise compliance mappings** (PCI-DSS, SOC2, etc.).
3. **JSON Schema (`*.json`)**: Input validation schema for the plugin's configuration, dynamically loaded by the Valayam dashboard.
4. **Resources (`resources/`)**: Optional embedded assets such as wordlists or execution scripts.

## Loading and Execution (`valayam-engine`)

The `valayam-engine` crate is responsible for dynamically loading `.vpa` plugins at runtime:
- **Sandboxed Execution**: Plugins execute inside an Extism WASI sandbox with restricted memory and capability access.
- **Interoperability**: Plugins are written in Rust but can technically be developed in any language that compiles to WASM.
- **Enterprise Standards**: The engine securely enforces Role-Based Access Control (RBAC) and privacy-by-design, automatically scrubbing PII before it leaves the sandbox.

## Deploying Plugins

To deploy a new plugin or update an existing one:
1. Copy the built `.vpa` archive from the `valayam-plugins/dist/` directory.
2. Place it into the designated plugin directory configured for the `valayam-engine`.
3. The engine automatically unzips, validates the schema, maps compliance tags, and registers the WASM module for execution.
