# Valayam Plugins Documentation

This repository contains all the core audit and analysis plugins for the Valayam platform, compiled as WebAssembly (WASM) modules using the Extism PDK.

## Plugin Structure

Each plugin consists of the following components:
1. **WASM Module** (`src/lib.rs`): The Rust source code that implements the plugin logic.
2. **Manifest File** (`[plugin-name].yaml`): Contains metadata, configuration bindings, and enterprise compliance mapping (e.g., PCI-DSS).
3. **JSON Schema** (`[plugin-name].json`): An auto-generated JSON schema used by the Valayam dashboard to validate configurations.
4. **Resources (Optional)**: A `resources/` directory containing additional assets like wordlists or custom scripts needed by the plugin.

## Building and Packaging

Plugins are packaged into **Valayam Plugin Archives (.vpa)** for distribution.

### Requirements
- Rust (stable toolchain)
- `wasm32-wasip1` target: `rustup target add wasm32-wasip1`
- LLVM/Clang (for building C-dependencies like `zstd-sys`)

### Creating `.vpa` Packages
To automatically compile the WASM modules, run the schema extractor, and package everything into `.vpa` files, simply run the PowerShell script:

```powershell
.\package_vpa.ps1
```

The output will be placed in the `dist/` directory as `[plugin-name]-0.1.0.vpa`.

## Adding a New Plugin

1. Create a new Rust library crate inside `plugins-wasm/` with the appropriate category (e.g. `http/`, `sast/`).
2. Add `crate-type = ["cdylib", "rlib"]` to `Cargo.toml`.
3. Add `extism-pdk` and `valayam-plugin-sdk` as dependencies.
4. Implement your logic using the Extism PDK macros (`#[plugin_fn]`).
5. Ensure your errors are converted to `extism_pdk::Error` with a message.
6. Run `.\package_vpa.ps1` to test the build.
