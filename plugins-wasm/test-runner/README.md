# WASM Plugin Test Runner & Harness (`test-runner`)

**Version:** 0.1.0  
**Language:** Rust  
**Category:** Testing & CI Harness  

## Description
The `test-runner` crate provides unified test infrastructure, host function mocks (`dns_resolve`, `http_request`), and automated compilation fixtures for testing Valayam WASM plugins in host environments.

## Features & Interfaces
- **Mock Host Functions**: Simulates Extism PDK host functions including DNS resolution and HTTP interactions.
- **WASM Builder (`build_wasm`)**: Automates `cargo build --target wasm32-wasip1` for any target plugin and loads the binary into an in-memory Extism runner.
- **WasmInput / WasmOutput Assertions**: Standardized assertion helpers to validate finding schema compliance and matcher behavior.

## Usage in Integration Tests

```rust
use valayam_test_runner::{build_wasm, create_test_plugin, WasmInput};
use serde_json::json;

#[test]
fn test_cors_audit_wasm() {
    let wasm_path = build_wasm("cors-audit");
    let mut plugin = create_test_plugin(&wasm_path);

    let input = WasmInput {
        template: json!({"id": "cors-test", "name": "CORS Test"}),
        context: [("BaseURL".into(), "https://httpbin.org".into())].into(),
    };

    let input_bytes = serde_json::to_vec(&input).unwrap();
    let res = plugin.call::<&[u8], &[u8]>("scan", &input_bytes).unwrap();
    // Assert on output...
}
```
