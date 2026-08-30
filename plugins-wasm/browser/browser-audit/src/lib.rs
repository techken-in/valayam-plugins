use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

use extism_pdk::HttpRequest;

#[derive(Default)]
pub struct BrowserAuditScanner;

impl WasmScanner for BrowserAuditScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        let mut findings = Vec::new();

        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let template_name = input
            .template
            .get("info")
            .and_then(|i| i.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("Browser Audit")
            .to_string();

        let target = input
            .context
            .get("BaseURL")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("browser-audit: missing required context key BaseURL"))?;

        let req = HttpRequest::new(&target).with_method("GET");
        let res = extism_pdk::http::request::<()>(&req, None)
            .map_err(|e| extism_pdk::Error::msg(format!("browser-audit: HTTP request to {} failed: {e}", target)))?;
        let mut missing_protections = Vec::new();

        let mut has_csp = false;
        let mut has_x_frame = false;

        for (k, _) in res.headers().iter() {
            if k.to_lowercase() == "content-security-policy" {
                has_csp = true;
            }
            if k.to_lowercase() == "x-frame-options" {
                has_x_frame = true;
            }
        }

        if !has_csp {
            missing_protections.push("Content-Security-Policy");
        }
        if !has_x_frame {
            missing_protections.push("X-Frame-Options");
        }

        if !missing_protections.is_empty() {
            findings.push(Finding {
                template_id,
                template_name,
                severity: "Medium".to_string(),
                target: target.clone(),
                matched_at: target.clone(),
                description: Some(format!(
                    "Browser Audit: Missing standard security headers: {}",
                    missing_protections.join(", ")
                )),
                solution: Some(
                    "Implement missing security headers to protect against XSS and Clickjacking."
                        .to_string(),
                ),
                extracted_data: None,
                metadata: std::collections::HashMap::new(),
            });
        }

        Ok(WasmOutput {
            matched: !findings.is_empty(),
            count: findings.len(),
            findings,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema, ValayamConfig, Default, Clone)]
#[serde(crate = "valayam_plugin_sdk::serde")]
#[schemars(crate = "valayam_plugin_sdk::schemars")]
pub struct PluginConfig {
    #[serde(default = "default_true")]
    pub headless: bool,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub stealth_mode: bool,
}
fn default_true() -> bool {
    true
}
fn default_timeout() -> u32 {
    10000
}

export_plugin!(BrowserAuditScanner, PluginConfig);
