# Threat Intel & Deep Analysis Plugin (`threat-audit`)

**Version:** 0.1.0  
**Language:** Rust (WASM / Extism PDK)  
**Runtime:** `wasm32-wasi`  
**Category:** Threat Intelligence & Attack Graph  

## Description
The `threat-audit` plugin provides deep heuristic security analysis and threat graph mapping. Sub-modules dynamically execute based on template ID prefixes: `attack_graph*`, `auto_exploit*`, `auto_redteam*`, `implant_deploy*`, `mitre_mapping*`, and `remediation_gen*`. It correlates vulnerability findings with MITRE ATT&CK techniques and generates automated attack chains.

## Parameters & Requirements

### 1. Context Variables (`input.context`)
| Parameter | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `TARGET_URL` | `string` | **Yes** | Web application target URL for deep analysis. |

### 2. Template Schema (`input.template`)
| Field | Type | Required | Description |
| :--- | :--- | :--- | :--- |
| `id` | `string` | **Yes** | ID prefixed with: `attack_graph`, `auto_exploit`, `mitre_mapping`, `remediation_gen`. |
| `info.name` | `string` | No | Name of the deep threat check. |
| `info.severity` | `string` | No | Severity level (`Critical`, `High`, `Medium`). |

### 3. Plugin Configuration (`PluginConfig`)
| Config Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `enabled` | `bool` | `true` | Enable/disable the threat analysis module. |
| `timeout_ms` | `u32` | `10000` | Execution timeout in milliseconds. |
| `severity_threshold` | `string` | `"medium"` | Minimum severity threshold to report. |

## Sub-Modules
- **`attack_graph`**: Maps multi-step lateral movement paths from perimeter services to internal databases.
- **`mitre_mapping`**: Enriches findings with MITRE ATT&CK tactics (Initial Access, Privilege Escalation, Exfiltration).
- **`remediation_gen`**: Synthesizes custom patch scripts (WAF rules, code fixes) for discovered vulnerabilities.

## Outputs
Returns a `WasmOutput` object containing:
- `matched`: `true` if exploitable attack paths or critical IOC correlations are mapped.
- `findings`: Array with detailed attack graph nodes, MITRE technique IDs, and patch blueprints.

## Sample Template (`threat-mitre-mapping.yaml`)

```yaml
id: mitre_mapping-perimeter-exposure
info:
  name: MITRE ATT&CK Threat Mapping
  author: SecurityTeam
  severity: Medium
  description: Correlates target web assets against MITRE ATT&CK T1190 (Exploit Public-Facing Application).
  solution: Implement continuous attack surface reduction and patch vulnerable services.
```

## CLI Usage

```bash
valayam scan --target https://example.com --template threat-mitre-mapping.yaml
```
