use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

use extism_pdk::*;
use std::collections::HashMap;

#[derive(Default)]
pub struct WasmScannerImpl;

impl WasmScanner for WasmScannerImpl {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        // --- 1. Validation Phase ---
        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("grpc-audit: Template missing required field 'id'"))?
            .to_string();

        let target_url = input
            .context
            .get("BaseURL")
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg(format!("{}: missing required context key BaseURL", template_id)))?;

        let base_url = target_url.trim_end_matches('/');

        let has_requests = input.template.get("requests").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
        let has_grpc_audit = input.template.get("grpc_audit").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);

        if !has_requests && !has_grpc_audit {
            return Err(extism_pdk::Error::msg(format!("{}: Template must contain at least one valid 'requests' or 'grpc_audit' block.", template_id)).into());
        }

        let mut all_findings = Vec::new();

        // --- 2. Execution & Matcher Phase ---
        
        // 2a. Process "requests" block
        if let Some(requests) = input.template.get("requests").and_then(|v| v.as_array()) {
            for req_val in requests {
                let method = req_val.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
                let mut path = req_val.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                
                path = path.replace("{{BaseURL}}", base_url);
                let w_url = if path.starts_with("http") {
                    path.clone()
                } else {
                    format!("{}{}", base_url, path)
                };

                let mut req = HttpRequest::new(&w_url);
                req.method = Some(method.to_string());
                
                if let Some(headers) = req_val.get("headers").and_then(|v| v.as_object()) {
                    for (k, v) in headers {
                        if let Some(v_str) = v.as_str() {
                            req.headers.insert(k.clone(), v_str.to_string());
                        }
                    }
                }

                // Execution with error handling for unreachable/timeout
                match extism_pdk::http::request::<Vec<u8>>(&req, None) {
                    Ok(res) => {
                        let status = res.status_code();
                        let body = res.body();
                        let mut matched = false;
                        let mut matchers_present = false;

                        if let Some(matchers) = req_val.get("matchers").and_then(|v| v.as_array()) {
                            matchers_present = true;
                            let mut matcher_results = Vec::new();

                            for matcher in matchers {
                                let m_type = matcher.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                let mut current_matched = false;
                                
                                if m_type == "status" {
                                    if let Some(statuses) = matcher.get("status").and_then(|v| v.as_array()) {
                                        if statuses.iter().any(|s| s.as_u64() == Some(status as u64)) {
                                            current_matched = true;
                                        }
                                    }
                                } else if m_type == "regex" || m_type == "word" {
                                    if let Some(words) = matcher.get("regex").or_else(|| matcher.get("words")).and_then(|v| v.as_array()) {
                                        if let Ok(body_str) = String::from_utf8(body.clone()) {
                                            if words.iter().any(|w| w.as_str().map(|s| body_str.contains(s)).unwrap_or(false)) {
                                                current_matched = true;
                                            }
                                        }
                                    }
                                }
                                matcher_results.push(current_matched);
                            }
                            matched = matcher_results.iter().any(|&m| m);
                        } else {
                            matched = true;
                        }
                        
                        if matched && matchers_present {
                            let mut metadata = HashMap::new();
                            metadata.insert("template_id".to_string(), template_id.clone());
                            all_findings.push(Finding {
                                template_id: template_id.clone(),
                                template_name: input.template.get("info").and_then(|i| i.get("name")).and_then(|v| v.as_str()).unwrap_or("Dynamic HTTP Audit").to_string(),
                                severity: input.template.get("info").and_then(|i| i.get("severity")).and_then(|v| v.as_str()).unwrap_or("Medium").to_string(),
                                target: target_url.to_string(),
                                matched_at: w_url.clone(),
                                description: input.template.get("info").and_then(|i| i.get("description")).and_then(|v| v.as_str()).map(|s| s.to_string()),
                                solution: input.template.get("info").and_then(|i| i.get("remediation")).and_then(|v| v.as_str()).map(|s| s.to_string()),
                                extracted_data: None,
                                metadata,
                            });
                        }
                    },
                    Err(e) => {
                        return Err(extism_pdk::Error::msg(format!("{}: Request to {} failed or timed out: {}", template_id, w_url, e)).into());
                    }
                }
            }
        }

        // 2b. Process "grpc_audit" block dynamically (no hardcoded endpoints)
        if let Some(grpc_audits) = input.template.get("grpc_audit").and_then(|v| v.as_array()) {
            for ga in grpc_audits {
                let target = ga.get("target").and_then(|v| v.as_str()).ok_or_else(|| extism_pdk::Error::msg(format!("{}: grpc_audit block missing 'target'", template_id)))?;
                let target_str = target.replace("{{Hostname}}", base_url.trim_start_matches("http://").trim_start_matches("https://"));
                let is_reflection = ga.get("reflection").and_then(|v| v.as_bool()).unwrap_or(false);
                let service = ga.get("service").and_then(|v| v.as_str());
                let method = ga.get("method").and_then(|v| v.as_str());
                
                let w_url = if is_reflection {
                    format!("http://{}/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", target_str)
                } else if let (Some(s), Some(m)) = (service, method) {
                    format!("http://{}/{}/{}", target_str, s, m)
                } else {
                    return Err(extism_pdk::Error::msg(format!("{}: grpc_audit block must specify 'reflection: true' or both 'service' and 'method'", template_id)).into());
                };

                let mut req = HttpRequest::new(&w_url);
                req.method = Some("POST".to_string());
                req.headers.insert("Content-Type".to_string(), "application/grpc".to_string());
                
                let payload = vec![0, 0, 0, 0, 0];

                match extism_pdk::http::request::<Vec<u8>>(&req, Some(payload)) {
                    Ok(res) => {
                        let status = res.status_code();
                        let mut matched = false;
                        if status == 200 || status == 501 || status == 415 {
                            let headers = res.headers();
                            if headers.iter().any(|(k, _)| {
                                k.to_lowercase() == "grpc-status" || k.to_lowercase() == "grpc-message"
                            }) {
                                matched = true;
                            }
                        }

                        if matched {
                            let mut metadata = HashMap::new();
                            metadata.insert("template_id".to_string(), template_id.clone());

                            all_findings.push(Finding {
                                template_id: template_id.clone(),
                                template_name: input.template.get("info").and_then(|i| i.get("name")).and_then(|v| v.as_str()).unwrap_or("gRPC Audit").to_string(),
                                severity: input.template.get("info").and_then(|i| i.get("severity")).and_then(|v| v.as_str()).unwrap_or("Medium").to_string(),
                                target: target_url.to_string(),
                                matched_at: w_url.clone(),
                                description: input.template.get("info").and_then(|i| i.get("description")).and_then(|v| v.as_str()).map(|s| s.to_string()),
                                solution: input.template.get("info").and_then(|i| i.get("remediation")).and_then(|v| v.as_str()).map(|s| s.to_string()),
                                extracted_data: None,
                                metadata,
                            });
                        }
                    },
                    Err(e) => {
                        return Err(extism_pdk::Error::msg(format!("{}: gRPC request to {} failed or timed out: {}", template_id, w_url, e)).into());
                    }
                }
            }
        }

        if all_findings.is_empty() {
            Ok(WasmOutput {
                matched: false,
                count: 0,
                findings: vec![],
            })
        } else {
            let count = all_findings.len();
            Ok(WasmOutput {
                matched: true,
                count,
                findings: all_findings,
            })
        }
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema, ValayamConfig, Default, Clone)]
#[serde(crate = "valayam_plugin_sdk::serde")]
#[schemars(crate = "valayam_plugin_sdk::schemars")]
pub struct PluginConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u32,
    #[serde(default = "default_severity")]
    pub severity_threshold: String,
}
fn default_true() -> bool {
    true
}
fn default_timeout() -> u32 {
    10000
}
fn default_severity() -> String {
    "medium".to_string()
}

export_plugin!(WasmScannerImpl, PluginConfig);
