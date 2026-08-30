use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

use std::collections::HashMap;

#[derive(Default)]
pub struct ApiAuditScanner;

impl WasmScanner for ApiAuditScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("api-audit: missing required field template.id"))?
            .to_string();
        let target_url = input
            .context
            .get("TARGET_URL")
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("api-audit: missing required context key TARGET_URL"))?;

        let mut all_findings = Vec::new();

        if template_id.starts_with("api_audit") {
            all_findings.extend(scan_bola(&input, target_url));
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

// ---------------------------------------------------------------------------
// BOLA / IDOR Fuzzing
// ---------------------------------------------------------------------------
fn scan_bola(input: &WasmInput, target_url: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Use regex to find potential numeric IDs or UUIDs in the path
    // For a real implementation, we would extract this from the template requests
    let path = input
        .template
        .get("requests")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or(target_url);

    // Naive BOLA test: append or replace trailing numbers with different IDs
    let test_ids = ["1", "2", "9999", "admin"];

    for id in test_ids {
        // Construct the fuzz URL
        let fuzz_url = if path.ends_with('/') {
            format!("{}{}", path, id)
        } else {
            format!("{}/{}", path, id)
        };

        // Resolve URL (naively replacing {{BaseURL}})
        let final_url = fuzz_url.replace("{{BaseURL}}", target_url);

        let req = extism_pdk::HttpRequest::new(&final_url).with_method("GET");

        if let Ok(res) = extism_pdk::http::request::<()>(&req, None) {
            if res.status_code() == 200 || res.status_code() == 201 {
                let mut metadata = HashMap::new();
                let template_id = input
                    .template
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("api-audit")
                    .to_string();
                let template_name = input
                    .template
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("API Audit")
                    .to_string();
                metadata.insert("template_id".to_string(), template_id.clone());

                findings.push(Finding {
                    template_id,
                    template_name,
                    severity: "High".to_string(),
                    target: target_url.to_string(),
                    matched_at: final_url.clone(),
                    description: Some(format!("Potential BOLA/IDOR vulnerability. Accessing {} returned {} without explicit authorization context.", final_url, res.status_code())),
                    solution: Some("Ensure access controls check if the authenticated user owns the requested resource ID.".to_string()),
                    extracted_data: None,
                    metadata,
                });
            }
        }
    }

    findings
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
