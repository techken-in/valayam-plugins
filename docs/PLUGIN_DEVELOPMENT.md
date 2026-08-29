# Plugin Development Guide

This guide walks you through creating, testing, and publishing a new security
audit plugin for the Valayam platform.

---

## Prerequisites

- Rust ≥ 1.75 (`rustup.rs`)
- `wasm32-wasip1` target: `rustup target add wasm32-wasip1`
- Extism CLI (optional, for manual testing): [extism.org/docs/install](https://extism.org/docs/install)

---

## Plugin Anatomy

Every plugin is a Rust `cdylib` crate under `plugins-wasm/`. The minimal
structure is:

```
plugins-wasm/
└── my-audit/
    ├── Cargo.toml
    └── src/
        └── lib.rs
```

### Cargo.toml

```toml
[package]
name = "my-audit"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"
description = "Short description of what this plugin audits"

# Required: compile as a C dynamic library (produces .wasm)
[lib]
crate-type = ["cdylib"]

[dependencies]
extism-pdk     = { workspace = true }
valayam-plugin-sdk = { workspace = true }
serde          = { workspace = true }
serde_json     = { workspace = true }
```

### src/lib.rs — Minimal Example

```rust
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

#[derive(Default)]
pub struct MyAuditScanner;

impl WasmScanner for MyAuditScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        let target_url = input
            .context
            .get("BaseURL")
            .map(|s| s.as_str())
            .unwrap_or("");

        // Make an HTTP request (host must allowlist the target)
        let req = extism_pdk::HttpRequest::new(target_url);
        let resp = extism_pdk::http::request::<()>(&req, None)?;

        if resp.status_code() == 200 {
            // Vulnerability found — return a Finding
            let finding = Finding {
                template_id: "my-audit-01".to_string(),
                template_name: "My Audit Check".to_string(),
                severity: "Medium".to_string(),
                target: target_url.to_string(),
                matched_at: target_url.to_string(),
                description: Some("Issue detected.".to_string()),
                solution: Some("Apply the recommended fix.".to_string()),
                extracted_data: None,
                metadata: Default::default(),
            };
            return Ok(WasmOutput {
                matched: true,
                count: 1,
                findings: vec![finding],
            });
        }

        Ok(WasmOutput {
            matched: false,
            count: 0,
            findings: vec![],
        })
    }
}

// Required: registers the plugin entry point with Extism
export_plugin!(MyAuditScanner);
```

---

## SDK API Reference

### `WasmInput`

| Field | Type | Description |
|-------|------|-------------|
| `url` | `String` | Primary scan target URL |
| `template` | `HashMap<String, Value>` | Template metadata (`id`, `name`, `severity`, …) |
| `context` | `HashMap<String, String>` | Engine context (`BaseURL`, request headers, …) |
| `headers` | `HashMap<String, String>` | HTTP headers to use for requests |

### `WasmOutput`

| Field | Type | Description |
|-------|------|-------------|
| `matched` | `bool` | `true` if any findings were detected |
| `count` | `usize` | Number of findings |
| `findings` | `Vec<Finding>` | Detailed findings list |

### `Finding`

| Field | Type | Description |
|-------|------|-------------|
| `template_id` | `String` | Unique check identifier |
| `template_name` | `String` | Human-readable check name |
| `severity` | `String` | `"Critical"`, `"High"`, `"Medium"`, `"Low"`, `"Info"` |
| `target` | `String` | URL or resource that was tested |
| `matched_at` | `String` | Specific endpoint/value where issue was found |
| `description` | `Option<String>` | Detailed description |
| `solution` | `Option<String>` | Remediation guidance |
| `extracted_data` | `Option<String>` | Any extracted sensitive data |
| `metadata` | `HashMap<String, String>` | Arbitrary extra metadata |

---

## HTTP Requests Inside a Plugin

The Extism PDK provides a guest-side HTTP client. The host engine controls
which hosts the plugin can reach via an allow-list.

```rust
use extism_pdk::{HttpRequest, http};

let mut req = HttpRequest::new("https://target.example.com/api/endpoint");
req.method = Some("POST".to_string());
req.headers.insert("Content-Type".to_string(), "application/json".to_string());

let body = serde_json::json!({"key": "value"});
let resp = http::request::<serde_json::Value>(&req, Some(body))?;

let status = resp.status_code();
let body: serde_json::Value = resp.json()?;
```

> ⚠️ The Extism PDK HTTP client does **not** currently expose response headers
> to the guest. If your plugin needs to inspect response headers, document this
> limitation clearly.

---

## Testing

### Unit Tests (inside WASM — limited)

You can write standard Rust unit tests in `src/lib.rs` that test pure logic
(no I/O):

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_severity_classification() {
        // test helper functions that don't require HTTP
    }
}
```

Run with: `cargo test -p my-audit` (compiled for host, not WASM)

### Integration Tests with Extism CLI

After building:

```bash
extism call dist/my_audit.wasm run \
  --input '{
    "url": "https://example.com",
    "template": {"id": "my-audit-01", "name": "My Audit"},
    "context": {"BaseURL": "https://example.com"},
    "headers": {}
  }' \
  --allow-host "example.com"
```

### Integration Tests with `test-runner`

The `plugins-wasm/test-runner` crate is a Rust binary that loads `.wasm` files
via the Extism host SDK and runs structured test cases:

```bash
cargo run -p test-runner -- dist/my_audit.wasm
```

### Integration Tests with `valayam-plugin-test`

The `crates/valayam-plugin-test` crate provides helpers for writing full
integration tests in Rust:

```rust
use valayam_plugin_test::PluginTestRunner;

#[test]
fn test_my_audit_plugin() {
    let runner = PluginTestRunner::new("dist/my_audit.wasm");
    let output = runner.run(WasmInput { /* ... */ }).unwrap();
    assert!(output.matched);
    assert_eq!(output.findings[0].severity, "Medium");
}
```

---

## Common Pitfalls

| Pitfall | Solution |
|---------|----------|
| Using `std::net`, `std::fs`, or `std::thread` | These are unavailable in WASM. Use Extism PDK HTTP for network access. |
| `unwrap()` / `expect()` on `None` | This panics and crashes the plugin. Use `?` and `unwrap_or`/`unwrap_or_default`. |
| Large crate dependencies | WASM binary size bloats quickly. Prefer lightweight alternatives. `regex`, `serde`, and `serde_json` are fine. Avoid `tokio`, `reqwest` in plugins. |
| Non-deterministic output | Plugins should be deterministic given the same input. Avoid `HashMap` iteration order issues by sorting findings before returning. |
| Response header inspection | The Extism PDK does not currently expose response headers to guest code. File an issue upstream if needed. |
| `Cargo.lock` in `plugins-wasm/` | The `plugins-wasm/` directory has its own `Cargo.lock` because it is a separate workspace. Commit this lock file within `plugins-wasm/` for reproducible builds. |

---

## Naming Conventions

| Item | Convention | Example |
|------|-----------|---------|
| Crate directory | `kebab-case` | `cors-audit/` |
| Crate name (`Cargo.toml`) | `kebab-case` | `cors-audit` |
| Compiled `.wasm` filename | `snake_case` | `cors_audit.wasm` |
| Struct name | `PascalCase` + `Scanner` suffix | `CorsAuditScanner` |
| Template ID | `kebab-case` with numeric suffix | `cors-01` |

---

## Checklist for a New Plugin

- [ ] Created `plugins-wasm/<name>/` with `Cargo.toml` and `src/lib.rs`
- [ ] `crate-type = ["cdylib"]` set in `Cargo.toml`
- [ ] `license = "Apache-2.0"` set
- [ ] `export_plugin!(MyScanner)` called at the bottom of `lib.rs`
- [ ] Plugin builds: `cargo build -p <name> --target wasm32-wasip1 --release`
- [ ] Manual test with Extism CLI passes
- [ ] No `unwrap()` in non-test code
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] PR opened with signed-off commits
