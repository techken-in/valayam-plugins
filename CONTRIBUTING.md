# Contributing to Valayam Plugins

Thank you for your interest in contributing to `valayam-plugins`! This guide
will help you get started.

## Code of Conduct

By participating in this project, you agree to abide by our
[Code of Conduct](CODE_OF_CONDUCT.md). Please read it before contributing.

## Developer Certificate of Origin (DCO)

This project uses the **Developer Certificate of Origin (DCO)** — the same
mechanism used by the Linux kernel and thousands of open-source projects. By
making a contribution, you certify that you have the right to submit it under
the Apache-2.0 license.

**All commits must be signed off:**

```bash
git commit -s -m "feat(cors-audit): detect wildcard origin with credentials"
```

This adds a `Signed-off-by` trailer to your commit message. See
[developercertificate.org](https://developercertificate.org/) for the full
text.

---

## Getting Started

### Prerequisites

| Tool | Minimum Version | Install |
|------|----------------|---------|
| Rust | 1.75+ | [rustup.rs](https://rustup.rs) |
| `wasm32-wasip1` target | — | `rustup target add wasm32-wasip1` |
| Extism CLI (optional) | latest | [extism.org/docs/install](https://extism.org/docs/install) |
| `cargo-audit` (optional) | latest | `cargo install cargo-audit` |

### Clone & Build

```bash
git clone https://github.com/techken-in/valayam-plugins.git
cd valayam-plugins

# Build a single plugin
cargo build -p cors-audit --target wasm32-wasip1 --release

# Build all plugins
bash scripts/build-all.sh        # Linux / macOS
pwsh scripts/build-all.ps1       # Windows
```

Built `.wasm` artifacts are placed in `dist/`.

### Run Tests

```bash
# Unit tests on host workspace
cargo test

# Integration test (requires a built .wasm in dist/)
cargo run -p test-runner -- dist/cors_audit.wasm
```

---

## How to Create a New Plugin

1. **Scaffold the crate:**

   ```bash
   cargo new --lib plugins-wasm/my-audit
   ```

2. **Set `Cargo.toml`:**

   ```toml
   [package]
   name = "my-audit"
   version = "0.1.0"
   edition = "2021"
   license = "Apache-2.0"
   description = "Short description of what this plugin audits"

   [lib]
   crate-type = ["cdylib"]

   [dependencies]
   extism-pdk = { workspace = true }
   valayam-plugin-sdk = { workspace = true }
   serde = { workspace = true }
   serde_json = { workspace = true }
   ```

3. **Implement `WasmScanner` in `src/lib.rs`:**

   ```rust
   use valayam_plugin_sdk::{export_plugin, WasmInput, WasmOutput, WasmScanner, PluginResult};

   #[derive(Default)]
   pub struct MyAuditScanner;

   impl WasmScanner for MyAuditScanner {
       fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
           // your audit logic here
           Ok(WasmOutput { matched: false, count: 0, findings: vec![] })
       }
   }

   export_plugin!(MyAuditScanner);
   ```

4. **Build and test:**

   ```bash
   cargo build -p my-audit --target wasm32-wasip1 --release
   extism call dist/my_audit.wasm run --input '{"url":"https://example.com"}' --allow-host "*"
   ```

5. **Add to `CHANGELOG.md`** under `[Unreleased]` → Added.

---

## Pull Request Process

1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feat/my-new-plugin
   ```

2. Make your changes, following the code style (enforced by `rustfmt` and `clippy`).

3. Ensure all checks pass locally:
   ```bash
   cargo fmt --all -- --check
   cargo clippy -- -D warnings
   cargo test
   cargo build -p my-audit --target wasm32-wasip1 --release
   ```

4. Sign off your commits (`git commit -s`).

5. Open a PR against the `main` branch. Fill in the PR template.

6. A maintainer will review your PR. Be responsive to feedback.

### Commit Message Convention

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short summary>

[optional body]

[optional footer]
Signed-off-by: Your Name <you@example.com>
```

**Types:** `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `ci`

**Scopes:** plugin name (e.g., `cors-audit`), `sdk`, `ci`, `docs`, `build`

**Examples:**

```
feat(cors-audit): detect wildcard origin with credentials
fix(csp-audit): handle missing Content-Security-Policy header gracefully
docs: update PLUGIN_DEVELOPMENT.md with testing section
ci: add wasm32-wasip1 build job to CI workflow
```

---

## Code Style

- **Formatting**: enforced by `rustfmt` (`cargo fmt`).
- **Lints**: enforced by `clippy` with `-D warnings` (no warnings allowed).
- **Error handling**: use `?` and propagate errors via `PluginResult`. Avoid
  `unwrap()` in production code paths.
- **Dependencies**: only add new dependencies if strictly necessary. Prefer
  workspace dependencies for consistency.

---

## Reporting Bugs

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md) when
filing issues. For security vulnerabilities, see [SECURITY.md](SECURITY.md).

## Questions?

Open a [GitHub Discussion](https://github.com/techken-in/valayam-plugins/discussions)
or reach out at **hello@techken.in**.
