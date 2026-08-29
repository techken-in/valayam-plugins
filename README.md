# Valayam Plugins

> **WebAssembly security audit plugins for the [Valayam](https://github.com/techken-in/valayam) platform.**

[![CI](https://github.com/techken-in/valayam-plugins/actions/workflows/ci.yml/badge.svg)](https://github.com/techken-in/valayam-plugins/actions/workflows/ci.yml)
[![Release](https://github.com/techken-in/valayam-plugins/actions/workflows/release.yml/badge.svg)](https://github.com/techken-in/valayam-plugins/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

---

## Overview

`valayam-plugins` is the official plugin registry for the Valayam security scanning
platform. Each plugin is a self-contained **WebAssembly** module (`wasm32-wasip1`)
that runs inside the [Extism](https://extism.org/) sandbox — giving you:

- **Portability** — the same `.wasm` binary runs on Linux, macOS, and Windows.
- **Safety** — strict capability-based sandboxing; plugins cannot escape the host.
- **Composability** — the Valayam engine orchestrates multiple plugins per scan.

### Ecosystem Relationship

```
┌──────────────────────────────────────────────────────┐
│              valayam-platform (proprietary)           │
│        Orchestration, scheduling, API gateway         │
└───────────────────────┬──────────────────────────────┘
                        │  gRPC / REST
┌───────────────────────▼──────────────────────────────┐
│          valayam (OSS engine)                         │
│   github.com/techken-in/valayam                       │
│   Scans, findings pipeline, plugin loader             │
└───────────────────────┬──────────────────────────────┘
                        │  Extism WASM host calls
┌───────────────────────▼──────────────────────────────┐
│        valayam-plugins (this repo — OSS)              │
│   github.com/techken-in/valayam-plugins               │
│   23 security audit .wasm modules                     │
└──────────────────────────────────────────────────────┘
```

---

## Repository Structure

```
valayam-plugins/
├── plugins-wasm/               # WASM plugin crates
│   ├── api-audit/              #   REST API security audit
│   ├── browser-audit/          #   Browser security headers
│   ├── cloud-audit/            #   Cloud misconfiguration
│   ├── code-audit/             #   Static code analysis
│   ├── cors-audit/             #   CORS misconfiguration
│   ├── csp-audit/              #   Content Security Policy
│   ├── dependency-audit/       #   Vulnerable dependencies
│   ├── dom-redirect-audit/     #   Open redirect / DOM XSS
│   ├── graphql-audit/          #   GraphQL security
│   ├── grpc-audit/             #   gRPC service security
│   ├── header-scorecard/       #   HTTP header scoring
│   ├── iac-audit/              #   Infrastructure-as-Code
│   ├── iot-audit/              #   IoT device security
│   ├── mobile-audit/           #   Mobile API security
│   ├── oauth-audit/            #   OAuth 2.0 / OIDC
│   ├── pii-leak-audit/         #   PII exposure detection
│   ├── recon-audit/            #   Reconnaissance / info disclosure
│   ├── reputation-audit/       #   Domain & IP reputation
│   ├── sbom-audit/             #   Software Bill of Materials
│   ├── schema-drift/           #   API schema drift detection
│   ├── specialized-audit/      #   Domain-specific checks
│   ├── threat-audit/           #   Threat intelligence
│   ├── waf-bypass-verify/      #   WAF bypass verification
│   └── test-runner/            #   Integration test harness (host-compiled)
├── crates/
│   └── valayam-plugin-test/    # Test utilities for plugin validation
├── examples/
│   ├── grpc-example/           # gRPC plugin usage example
│   └── wasm-example/           # Minimal WASM plugin demo
├── scripts/
│   ├── build-all.sh            # Build script (Linux/macOS)
│   └── build-all.ps1           # Build script (Windows PowerShell)
├── docs/
│   ├── ARCHITECTURE.md         # System architecture
│   └── PLUGIN_DEVELOPMENT.md   # Plugin authoring guide
├── dist/                       # (generated) Compiled .wasm artifacts
└── .github/
    ├── workflows/
    │   ├── ci.yml              # Continuous integration
    │   └── release.yml         # Release pipeline
    ├── ISSUE_TEMPLATE/
    ├── PULL_REQUEST_TEMPLATE.md
    ├── CODEOWNERS
    └── dependabot.yml
```

---

## Available Plugins

| Plugin | Category | Description |
|--------|----------|-------------|
| `api-audit` | API Security | REST API misconfiguration, broken auth, mass assignment |
| `browser-audit` | Web Security | Browser security header analysis |
| `cloud-audit` | Infrastructure | Cloud provider misconfiguration (AWS, GCP, Azure) |
| `code-audit` | SAST | Static source code vulnerability analysis |
| `cors-audit` | Web Security | CORS policy misconfiguration and origin reflection |
| `csp-audit` | Web Security | Content Security Policy analysis and grading |
| `dependency-audit` | Supply Chain | Known-vulnerable dependency detection |
| `dom-redirect-audit` | Web Security | Open redirects and DOM-based XSS |
| `graphql-audit` | API Security | GraphQL introspection abuse and injection |
| `grpc-audit` | API Security | gRPC service security and transport analysis |
| `header-scorecard` | Web Security | HTTP security header scoring (A–F grade) |
| `iac-audit` | Infrastructure | Terraform, Helm, Docker misconfiguration |
| `iot-audit` | IoT | IoT device exposure and default credentials |
| `mobile-audit` | Mobile | Mobile API endpoint security |
| `oauth-audit` | Authentication | OAuth 2.0 / OIDC flow misconfiguration |
| `pii-leak-audit` | Privacy | PII exposure in HTTP responses |
| `recon-audit` | Recon | Information disclosure and fingerprinting |
| `reputation-audit` | Threat Intel | Domain and IP reputation lookup |
| `sbom-audit` | Supply Chain | Software Bill of Materials analysis |
| `schema-drift` | API Security | API schema drift and breaking change detection |
| `specialized-audit` | Custom | Domain-specific rule evaluation |
| `threat-audit` | Threat Intel | Threat intelligence feed integration |
| `waf-bypass-verify` | WAF | WAF rule bypass verification |

---

## Quick Start

### Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Rust | ≥ 1.75 | [rustup.rs](https://rustup.rs) |
| `wasm32-wasip1` target | — | `rustup target add wasm32-wasip1` |
| Extism CLI (optional) | latest | [extism.org](https://extism.org/docs/install) |

### Build All Plugins

**Linux / macOS:**
```bash
git clone https://github.com/techken-in/valayam-plugins.git
cd valayam-plugins
bash scripts/build-all.sh
```

**Windows:**
```powershell
git clone https://github.com/techken-in/valayam-plugins.git
cd valayam-plugins
pwsh scripts/build-all.ps1
```

Built `.wasm` files and a `checksums.sha256` file will appear in `dist/`.

### Build a Single Plugin

```bash
cargo build -p cors-audit --target wasm32-wasip1 --release
# Output: target/wasm32-wasip1/release/cors_audit.wasm
```

### Test a Plugin with Extism CLI

```bash
extism call dist/cors_audit.wasm run \
  --input '{"url":"https://example.com","template":{"id":"cors-01","name":"CORS Audit"}}' \
  --allow-host "*"
```

---

## WASM Artifact Locations

| Location | Description |
|----------|-------------|
| `target/wasm32-wasip1/release/<name>.wasm` | Cargo's raw build output |
| `dist/<name>.wasm` | Collected by build scripts — use these |
| `dist/checksums.sha256` | SHA-256 hashes for integrity verification |

> **GitHub Releases** attach all `.wasm` files and the checksum file as release
> assets. Download them from the
> [Releases page](https://github.com/techken-in/valayam-plugins/releases).

---

## Integration with the Valayam Ecosystem

### Loading Plugins in `valayam`

The Valayam engine discovers and loads plugins from a configured `plugins_dir`.
Point it at your `dist/` directory or a path where you've deployed the `.wasm`
files:

```toml
# valayam engine config
[plugins]
dir = "/opt/valayam/plugins"
```

See [valayam](https://github.com/techken-in/valayam) for host-side
configuration.

### Plugin Input / Output Contract

Every plugin implements the `WasmScanner` trait from `valayam-plugin-sdk`:

```
WasmInput  →  Plugin  →  WasmOutput
{                         {
  url,                      matched: bool,
  template,                 count: usize,
  context,                  findings: [Finding]
  headers                 }
}
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full data flow.

---

## Creating a New Plugin

See [`docs/PLUGIN_DEVELOPMENT.md`](docs/PLUGIN_DEVELOPMENT.md) for a complete
step-by-step guide. In brief:

```bash
# 1. Scaffold
cargo new --lib plugins-wasm/my-audit

# 2. Add to Cargo.toml with crate-type = ["cdylib"]
# 3. Implement WasmScanner
# 4. Build
cargo build -p my-audit --target wasm32-wasip1 --release
```

---

## Contributing

Contributions are welcome! Please read [`CONTRIBUTING.md`](CONTRIBUTING.md)
before opening a PR. Key points:

- All commits must be **signed off** (`git commit -s`) — DCO required.
- Run `cargo fmt --all && cargo clippy -- -D warnings` before pushing.
- Update `CHANGELOG.md` for every user-visible change.

---

## Security

To report a security vulnerability, please use **GitHub Security Advisories**
(do not open a public issue). See [`SECURITY.md`](SECURITY.md) for details.

---

## License

`valayam-plugins` is licensed under the **Apache License 2.0**.
See [`LICENSE`](LICENSE) for the full text.

---

## Acknowledgements

Built with:
- [Extism](https://extism.org/) — Universal WebAssembly plugin system
- [extism-pdk](https://github.com/extism/extism/tree/main/rust) — Rust Plugin Development Kit
- [Rust](https://www.rust-lang.org/) — Systems programming language
