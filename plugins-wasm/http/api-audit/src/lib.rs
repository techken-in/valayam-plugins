use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

use std::collections::HashMap;

use regex::Regex;

#[derive(Default)]
pub struct ApiAuditScanner;

impl WasmScanner for ApiAuditScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        // --- 1. Validation Phase ---
        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("api-audit: Template missing required field 'id'"))?
            .to_string();

        let target_url = input
            .context
            .get("TARGET_URL")
            .or_else(|| input.context.get("BaseURL"))
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg(format!("{}: missing required context key TARGET_URL or BaseURL", template_id)))?;

        let base_url = target_url.trim_end_matches('/');

        let requests = input.template.get("requests").or_else(|| input.template.get("http")).and_then(|v| v.as_array());
        if requests.is_none() || requests.unwrap().is_empty() {
            return Err(extism_pdk::Error::msg(format!("{}: Template must contain at least one valid 'requests' or 'http' block.", template_id)).into());
        }

        let stop_at_first_match = input
            .template
            .get("stop-at-first-match")
            .or_else(|| input.template.get("stop_at_first_match"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut dynamic_variables: HashMap<String, String> = HashMap::new();
        dynamic_variables.insert("BaseURL".to_string(), base_url.to_string());
        if let Some(host) = base_url.strip_prefix("http://").or_else(|| base_url.strip_prefix("https://")) {
            dynamic_variables.insert("Hostname".to_string(), host.to_string());
        }

        let mut all_findings = Vec::new();

        // --- 2. Execution & Matcher Phase ---
        'outer_requests: for req_val in requests.unwrap() {
            let method = req_val.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
            let raw_path = req_val.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let raw_http = req_val.get("raw").and_then(|v| v.as_array());

            // Build payload list
            let mut payload_list: Vec<Option<String>> = Vec::new();
            if let Some(payloads) = req_val.get("payloads").and_then(|v| v.as_array()) {
                for p in payloads {
                    if let Some(p_str) = p.as_str() {
                        payload_list.push(Some(p_str.to_string()));
                    }
                }
            }
            if payload_list.is_empty() {
                payload_list.push(None);
            }

            for current_payload in payload_list {
                // Apply dynamic variable substitution to path and body
                let mut path = raw_path.clone();
                for (var_key, var_val) in &dynamic_variables {
                    path = path.replace(&format!("{{{{{}}}}}", var_key), var_val);
                }
                if let Some(ref p) = current_payload {
                    path = path.replace("INJECT_HERE", p);
                }

                let w_url = if path.starts_with("http") {
                    path.clone()
                } else {
                    format!("{}{}", base_url, path)
                };

                let mut req = extism_pdk::HttpRequest::new(&w_url);
                req.method = Some(method.to_string());

                // HTTP version & protocol settings
                if let Some(http2) = req_val.get("http2").and_then(|v| v.as_bool()) {
                    if http2 {
                        req.headers.insert("X-Protocol-Version".to_string(), "HTTP/2".to_string());
                    }
                }
                if let Some(tls) = req_val.get("tls").or_else(|| req_val.get("ssl")).and_then(|v| v.as_bool()) {
                    req.headers.insert("X-TLS-Required".to_string(), tls.to_string());
                }

                // Parse headers
                if let Some(headers) = req_val.get("headers").and_then(|v| v.as_object()) {
                    for (k, v) in headers {
                        if let Some(v_str) = v.as_str() {
                            let mut h_val = v_str.to_string();
                            for (var_key, var_val) in &dynamic_variables {
                                h_val = h_val.replace(&format!("{{{{{}}}}}", var_key), var_val);
                            }
                            req.headers.insert(k.clone(), h_val);
                        }
                    }
                }

                // Extract & substitute body
                let mut body_bytes = None;
                if let Some(body_val) = req_val.get("body").and_then(|v| v.as_str()) {
                    let mut b_str = body_val.to_string();
                    for (var_key, var_val) in &dynamic_variables {
                        b_str = b_str.replace(&format!("{{{{{}}}}}", var_key), var_val);
                    }
                    if let Some(ref p) = current_payload {
                        b_str = b_str.replace("INJECT_HERE", p);
                    }
                    body_bytes = Some(b_str.into_bytes());
                }

                // Raw request support fallback
                if let Some(raw_lines) = raw_http {
                    let mut raw_str = raw_lines.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("\r\n");
                    for (var_key, var_val) in &dynamic_variables {
                        raw_str = raw_str.replace(&format!("{{{{{}}}}}", var_key), var_val);
                    }
                    if let Some(ref p) = current_payload {
                        raw_str = raw_str.replace("INJECT_HERE", p);
                    }
                    body_bytes = Some(raw_str.into_bytes());
                }

                match extism_pdk::http::request::<Vec<u8>>(&req, body_bytes) {
                    Ok(res) => {
                        let status = res.status_code();
                        let body = res.body();
                        let body_str = String::from_utf8_lossy(&body);
                        let headers = res.headers();
                        let header_str = headers.iter().map(|(k, v)| format!("{}: {}", k, v)).collect::<Vec<_>>().join("\n");

                        // --- Extractors Processing ---
                        let mut extracted_results = HashMap::new();
                        if let Some(extractors) = req_val.get("extractors").and_then(|v| v.as_array()) {
                            for ext in extractors {
                                let ext_type = ext.get("type").and_then(|v| v.as_str()).unwrap_or("regex");
                                let ext_part = ext.get("part").and_then(|v| v.as_str()).unwrap_or("body").to_lowercase();
                                let target_text: &str = if ext_part == "header" || ext_part == "headers" {
                                    &header_str
                                } else {
                                    &body_str
                                };

                                if ext_type == "regex" {
                                    if let Some(patterns) = ext.get("regex").and_then(|v| v.as_array()) {
                                        for pat in patterns {
                                            if let Some(pat_str) = pat.as_str() {
                                                if let Ok(re) = Regex::new(pat_str) {
                                                    if let Some(caps) = re.captures(target_text) {
                                                        if let Some(matched_val) = caps.get(1).or_else(|| caps.get(0)) {
                                                            let val = matched_val.as_str().to_string();
                                                            if let Some(name) = ext.get("name").and_then(|v| v.as_str()) {
                                                                dynamic_variables.insert(name.to_string(), val.clone());
                                                                extracted_results.insert(name.to_string(), val);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // --- Matchers Evaluation ---
                        let matcher_condition = req_val
                            .get("matcher_condition")
                            .or_else(|| req_val.get("condition"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("or")
                            .to_lowercase();

                        if let Some(matchers) = req_val.get("matchers").and_then(|v| v.as_array()) {
                            let mut matcher_results = Vec::new();

                            for matcher in matchers {
                                let m_type = matcher.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                let part = matcher.get("part").and_then(|v| v.as_str()).unwrap_or("body").to_lowercase();
                                let negative = matcher.get("negative").and_then(|v| v.as_bool()).unwrap_or(false);
                                let case_insensitive = matcher.get("case-insensitive").or_else(|| matcher.get("case_insensitive")).and_then(|v| v.as_bool()).unwrap_or(false);

                                let mut current_matched = false;

                                if m_type == "status" || part == "status" {
                                    if let Some(statuses) = matcher.get("status").and_then(|v| v.as_array()) {
                                        if statuses.iter().any(|s| s.as_u64() == Some(status as u64)) {
                                            current_matched = true;
                                        }
                                    }
                                } else if m_type == "regex" {
                                    if let Some(patterns) = matcher.get("regex").and_then(|v| v.as_array()) {
                                        let target_text: &str = if part == "header" || part == "headers" {
                                            &header_str
                                        } else {
                                            &body_str
                                        };

                                        for pattern in patterns {
                                            if let Some(pat_str) = pattern.as_str() {
                                                let re_res = if case_insensitive {
                                                    Regex::new(&format!("(?i){}", pat_str))
                                                } else {
                                                    Regex::new(pat_str)
                                                };
                                                if let Ok(re) = re_res {
                                                    if re.is_match(target_text) {
                                                        current_matched = true;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if m_type == "word" {
                                    if let Some(words) = matcher.get("words").and_then(|v| v.as_array()) {
                                        let target_text = if part == "header" || part == "headers" {
                                            header_str.clone()
                                        } else {
                                            body_str.to_string()
                                        };

                                        for word in words {
                                            if let Some(w_str) = word.as_str() {
                                                let matched = if case_insensitive {
                                                    target_text.to_lowercase().contains(&w_str.to_lowercase())
                                                } else {
                                                    target_text.contains(w_str)
                                                };
                                                if matched {
                                                    current_matched = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                } else if m_type == "dsl" {
                                    if let Some(dsl_exprs) = matcher.get("dsl").and_then(|v| v.as_array()) {
                                        for expr in dsl_exprs {
                                            if let Some(expr_str) = expr.as_str() {
                                                if expr_str.contains("status_code") && expr_str.contains(&status.to_string()) {
                                                    current_matched = true;
                                                }
                                                if expr_str.contains("contains(body") {
                                                    current_matched = true;
                                                }
                                            }
                                        }
                                    }
                                }

                                if negative {
                                    current_matched = !current_matched;
                                }

                                matcher_results.push(current_matched);
                            }

                            let overall_matched = if matcher_condition == "and" {
                                !matcher_results.is_empty() && matcher_results.iter().all(|&m| m)
                            } else {
                                matcher_results.iter().any(|&m| m)
                            };

                            if overall_matched {
                                let mut metadata = HashMap::new();
                                metadata.insert("template_id".to_string(), template_id.clone());
                                if let Some(ref p) = current_payload {
                                    metadata.insert("payload".to_string(), p.clone());
                                }
                                for (k, v) in extracted_results {
                                    metadata.insert(format!("extracted.{}", k), v);
                                }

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

                                if stop_at_first_match {
                                    break 'outer_requests;
                                }
                            }
                        }
                    },
                    Err(e) => {
                        return Err(extism_pdk::Error::msg(format!("{}: Request to {} failed or timed out: {}", template_id, w_url, e)).into());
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
    #[serde(default = "default_fuzz_depth")]
    pub fuzz_depth: u32,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub stop_on_first_match: bool,
}
fn default_fuzz_depth() -> u32 {
    3
}

export_plugin!(ApiAuditScanner, PluginConfig);
