# Changelog

All notable changes to `valayam-plugins` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- 23 security audit plugins compiled to WebAssembly (`wasm32-wasip1`):
  - `api-audit` — REST API security and misconfiguration detection
  - `browser-audit` — Browser-side security header analysis
  - `cloud-audit` — Cloud infrastructure misconfiguration scanning
  - `code-audit` — Static source code vulnerability analysis
  - `cors-audit` — CORS policy misconfiguration detection
  - `csp-audit` — Content Security Policy analysis
  - `dependency-audit` — Vulnerable dependency detection
  - `dom-redirect-audit` — Open redirect and DOM manipulation analysis
  - `graphql-audit` — GraphQL introspection and injection scanning
  - `grpc-audit` — gRPC service security scanning
  - `header-scorecard` — HTTP security header scoring
  - `iac-audit` — Infrastructure-as-Code misconfiguration detection
  - `iot-audit` — IoT device security analysis
  - `mobile-audit` — Mobile API security scanning
  - `oauth-audit` — OAuth 2.0 and OIDC misconfiguration detection
  - `pii-leak-audit` — PII exposure detection in responses
  - `recon-audit` — Reconnaissance and information disclosure scanning
  - `reputation-audit` — Domain and IP reputation checking
  - `sbom-audit` — Software Bill of Materials analysis
  - `schema-drift` — API schema drift and breaking change detection
  - `specialized-audit` — Domain-specific security checks
  - `threat-audit` — Threat intelligence integration
  - `waf-bypass-verify` — WAF bypass verification
- `valayam-plugin-test` crate for integration testing plugins against the Extism host
- CI pipeline (lint, fmt, clippy, WASM build)
- GitHub Release workflow publishing `.wasm` artifacts with SHA-256 checksums
- Cross-platform build scripts (`scripts/build-all.sh`, `scripts/build-all.ps1`)
- Full project documentation (`README.md`, `docs/ARCHITECTURE.md`, `docs/PLUGIN_DEVELOPMENT.md`)
- Apache-2.0 `LICENSE`
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`
- GitHub issue and PR templates
- `dependabot.yml` for automated dependency updates

[Unreleased]: https://github.com/techken-in/valayam-plugins/compare/HEAD
