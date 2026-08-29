# Architecture

This document describes the high-level architecture of the `valayam-plugins`
system and how it integrates with the Valayam ecosystem.

---

## System Overview

```
┌────────────────────────────────────────────────────────────────┐
│                   valayam-platform (proprietary)                │
│          API Gateway · Scheduling · Multi-tenant Orchestration  │
└───────────────────────────────┬────────────────────────────────┘
                                │ gRPC / REST
┌───────────────────────────────▼────────────────────────────────┐
│                     valayam (OSS engine)                        │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────────┐   │
│  │  Scan API   │  │ Plugin Loader│  │  Findings Pipeline  │   │
│  │  (gRPC/REST)│→ │  (Extism)    │→ │  (dedup, severity)  │   │
│  └─────────────┘  └──────┬───────┘  └─────────────────────┘   │
└─────────────────────────┼──────────────────────────────────────┘
                          │ WASM host calls (Extism runtime)
          ┌───────────────┼───────────────────────────────┐
          │               │                               │
┌─────────▼──────┐ ┌──────▼───────┐ ┌────────────────────▼──────┐
│  cors_audit    │ │  csp_audit   │ │  ... (21 more plugins)    │
│  .wasm         │ │  .wasm       │ │  .wasm                    │
└────────────────┘ └──────────────┘ └───────────────────────────┘
```

---

## Plugin Lifecycle

```
Source Code          Build            Distribute          Execute
(Rust crate)    →   (cargo)      →   (GitHub Release) →  (Extism host)
                    ↓                ↓                    ↓
            wasm32-wasip1       dist/*.wasm          WasmInput → WasmOutput
```

### 1. Compile

Each plugin is a Rust `cdylib` crate compiled to `wasm32-wasip1`:

```bash
cargo build -p cors-audit --target wasm32-wasip1 --release
# Output: target/wasm32-wasip1/release/cors_audit.wasm
```

The `wasm32-wasip1` target (formerly `wasm32-wasi`) provides:
- **WASI** system-call interface for limited OS access.
- **No threading** — plugins are single-threaded by design.
- **Capability-based security** — the host grants explicit permissions (e.g., network access to specific hosts).

### 2. Distribute

Built `.wasm` files are collected into `dist/` with SHA-256 checksums. They
are attached to GitHub Releases as assets.

### 3. Load

The Valayam engine loads plugins at startup using the Extism runtime. Each
plugin is loaded once and invoked per scan target:

```
Engine                     Plugin
  │                          │
  ├─ load(cors_audit.wasm) ──►  (initialise WASM module)
  │                          │
  ├─ call("run", WasmInput) ►│
  │                          ├─ scan(&self, input)
  │                          ├─ (HTTP request via WASI)
  │                          ├─ (analyse response)
  │◄── WasmOutput ───────────┤
  │                          │
  ├─ process findings        │
```

### 4. Execute

Within the sandbox, a plugin can:
- Make HTTP/HTTPS requests to hosts allowlisted by the engine.
- Read input data passed by the host.
- Return structured findings as JSON.

A plugin **cannot**:
- Access the filesystem.
- Spawn threads or processes.
- Make network requests to non-allowlisted hosts.
- Allocate unbounded memory (host enforces limits).

---

## Data Contract

### WasmInput

```json
{
  "url": "https://example.com",
  "template": {
    "id": "cors-01",
    "name": "CORS Audit",
    "severity": "medium"
  },
  "context": {
    "BaseURL": "https://example.com"
  },
  "headers": {
    "User-Agent": "Valayam/1.0"
  }
}
```

### WasmOutput

```json
{
  "matched": true,
  "count": 1,
  "findings": [
    {
      "template_id": "cors-01",
      "template_name": "CORS Audit (Insecure CORS)",
      "severity": "Medium",
      "target": "https://example.com",
      "matched_at": "https://example.com",
      "description": "Insecure CORS Policy detected.",
      "solution": "Restrict Access-Control-Allow-Origin to trusted domains.",
      "extracted_data": null,
      "metadata": {}
    }
  ]
}
```

---

## Dependency Graph

```
valayam-plugins/plugins-wasm/*
    └── valayam-plugin-sdk      (from techken-in/valayam)
            └── extism-pdk      (from extism/extism)

valayam-plugins/crates/valayam-plugin-test
    └── extism                  (host-side Extism Rust SDK)
    └── valayam-engine          (from techken-in/valayam)
```

> **Note**: `extism-pdk` is a WASM-only crate — it compiles only when targeting
> `wasm32-*`. The root workspace excludes `plugins-wasm/*` from host builds to
> prevent linker errors.

---

## Security Model

| Threat | Mitigation |
|--------|------------|
| Malicious plugin code | Extism WASM sandbox isolates all memory and execution |
| Unbounded network access | Host allow-list gates every HTTP request the plugin makes |
| Memory exhaustion | Host enforces per-invocation memory limits |
| Supply chain attacks | SHA-256 checksums on all release artifacts; `cargo audit` in CI |
| Sensitive data leakage | Plugins return only structured `Finding` objects; no raw response body stored |

---

## Cross-Repo References

| Repository | Role |
|-----------|------|
| [techken-in/valayam](https://github.com/techken-in/valayam) | Engine that loads and runs these plugins |
| `techken-in/valayam-platform` | Proprietary orchestration platform |
| [extism/extism](https://github.com/extism/extism) | WASM host runtime |
| [extism/extism-rust-pdk](https://github.com/extism/extism/tree/main/rust) | Guest-side PDK used in plugins |
