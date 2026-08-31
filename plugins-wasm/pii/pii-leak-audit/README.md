# Personally Identifiable Information Leak Audit Plugin (`pii-leak-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Data Privacy & Sensitive Information Exposure  

## Description
The `pii-leak-audit` plugin detects sensitive data exposure and Personally Identifiable Information (PII) leaks in web responses, API payloads, and error messages. It uses optimized regular expressions to inspect HTML and JSON responses for exposed Social Security Numbers (SSN), Credit Card Numbers (CCN), private email addresses, and leaked API keys/tokens.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `BaseURL` | `string` | **Yes** | Web application or API URL to inspect for data exposure. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | No | Template identifier (e.g. `pii-credit-card-leak`). |
| `info.name` | `string` | No | Display name of the privacy audit check. |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Toggle execution of the PII leak detector. |
| `timeout_ms` | `u32` | `10000` | HTTP request timeout in milliseconds. |
| `severity_threshold` | `string` | `"high"` | Reporting severity filter. |

## Monitored PII Patterns
- **Social Security Numbers (SSN)**: `\b\d{3}-\d{2}-\d{4}\b`
- **Credit Card Numbers (CCN)**: `\b(?:\d[ -]*?){13,16}\b` (Visa, MasterCard, Amex)
- **Email Addresses**: RFC 5322 compliant regex patterns.
- **API Keys / Secrets**: High-entropy tokens prefixed with `api_key`, `token`, `secret`.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if unmasked PII is discovered in responses.
- `findings`: Array detailing leaked data types, masked sample fragments, and compliance alerts (GDPR, PCI-DSS, HIPAA).

## Sample Template (`pii-leak-audit.yaml`)

```yaml
id: pii-data-exposure-audit
info:
  name: Personally Identifiable Information (PII) Leak Audit
  author: SecurityTeam
  severity: High
  description: Scans web responses for exposed SSNs, credit card numbers, and secret tokens.
  solution: Mask or tokenize sensitive data before serializing it to client responses.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template pii-leak-audit.yaml
```
