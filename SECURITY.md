# Security Policy

## Supported Versions

The following versions of `valayam-plugins` receive security updates:

| Version | Supported          |
| ------- | ------------------ |
| `main`  | ✅ Yes             |
| < 0.1   | ❌ No              |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in this project, please disclose it
responsibly by emailing:

**security@techken.in**

Include the following in your report:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept (if applicable).
- Any affected plugin names (e.g., `cors-audit`, `csp-audit`).
- Your suggested fix or mitigation, if you have one.

### What to Expect

- **Acknowledgement**: We will acknowledge receipt of your report within
  **48 hours**.
- **Assessment**: We aim to provide an initial assessment within **5 business
  days**.
- **Resolution**: We aim to resolve critical vulnerabilities within **30 days**
  of the initial report.
- **Disclosure**: We follow coordinated disclosure. We will notify you before
  any public disclosure and credit you in the advisory (unless you prefer
  anonymity).

## Scope

This security policy covers:

- All plugins under `plugins-wasm/` that compile to WebAssembly.
- The shared library crates under `crates/`.
- Build scripts and CI/CD pipeline configurations.

### Out of Scope

- Vulnerabilities in upstream dependencies (report those to the relevant
  maintainers: [extism-pdk](https://github.com/extism/extism),
  [valayam-plugin-sdk](https://github.com/techken-in/valayam)).
- Security issues in the Valayam engine or platform (report to
  [valayam](https://github.com/techken-in/valayam) directly).

## WASM Sandbox Considerations

All plugins run inside the [Extism](https://extism.org/) WebAssembly sandbox.
The sandbox enforces:

- Memory isolation per plugin invocation.
- No filesystem access unless explicitly granted by the host.
- Network access gated by host allow-list.

Security reports related to sandbox escape or capability misuse are treated
as **Critical** priority.
