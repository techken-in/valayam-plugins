use std::collections::HashMap;
use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;

use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

#[derive(Default)]
pub struct CorsAuditScanner;

impl WasmScanner for CorsAuditScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let target_url = input
            .context
            .get("BaseURL")
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("cors-audit: missing required context key BaseURL"))?;

        let mut all_findings = Vec::new();

        let mut req = extism_pdk::HttpRequest::new(target_url);
        req.method = Some("OPTIONS".to_string());
        req.headers
            .insert("Origin".to_string(), "https://evil.com".to_string());

        if let Ok(res) = extism_pdk::http::request::<()>(&req, None) {
            let mut acao = "";
            let mut acac = "";

            for (k, v) in res.headers().iter() {
                if k.to_lowercase() == "access-control-allow-origin" {
                    acao = v.as_str();
                }
                if k.to_lowercase() == "access-control-allow-credentials" {
                    acac = v.as_str();
                }
            }

            if acao == "https://evil.com" || acao == "*" {
                let is_critical = acac == "true";
                let severity = if is_critical { "High" } else { "Medium" };

                let mut metadata = HashMap::new();
                metadata.insert("template_id".to_string(), template_id.clone());

                all_findings.push(Finding {
                    template_id: template_id.clone(),
                    template_name: format!("{} (CORS Misconfiguration)", input.template.get("name").and_then(|v| v.as_str()).unwrap_or("CORS Audit")),
                    severity: severity.to_string(),
                    target: target_url.to_string(),
                    matched_at: target_url.to_string(),
                    description: Some(format!("Insecure CORS Policy detected. Access-Control-Allow-Origin reflects '{}'. Credentials allowed: {}", acao, is_critical)),
                    solution: Some("Restrict the Access-Control-Allow-Origin header to trusted domains only.".to_string()),
                    extracted_data: None,
                    metadata,
                });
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

export_plugin!(CorsAuditScanner, PluginConfig);
