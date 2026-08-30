use valayam_plugin_sdk::schemars::JsonSchema;
use valayam_plugin_sdk::serde::{Deserialize, Serialize};
use valayam_plugin_sdk::ValayamConfig;
use valayam_plugin_sdk::{
    export_plugin, Finding, PluginResult, WasmInput, WasmOutput, WasmScanner,
};

use extism_pdk::HttpRequest;

#[derive(Default)]
pub struct HeaderScorecardScanner;

impl WasmScanner for HeaderScorecardScanner {
    fn scan(&self, input: WasmInput) -> PluginResult<WasmOutput> {
        let mut findings = Vec::new();

        let template_id = input
            .template
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("header-scorecard");
        let template_name = input
            .template
            .get("info")
            .and_then(|info| info.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("Security Headers Scorecard");

        let target = input
            .context
            .get("BaseURL")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| extism_pdk::Error::msg("header-scorecard: missing required context key BaseURL"))?;

        let req = HttpRequest::new(&target).with_method("GET");
        let res = extism_pdk::http::request::<()>(&req, None)?;
        let headers = res.headers();

        let required_headers = vec![
            (
                "strict-transport-security",
                "Missing HSTS Header (Strict-Transport-Security)",
            ),
            (
                "x-frame-options",
                "Missing X-Frame-Options Header (Clickjacking)",
            ),
            (
                "x-content-type-options",
                "Missing X-Content-Type-Options Header (MIME Sniffing)",
            ),
            (
                "content-security-policy",
                "Missing Content-Security-Policy Header",
            ),
        ];

        let lower_headers: std::collections::HashSet<String> =
            headers.keys().map(|k| k.to_lowercase()).collect();

        for (header, msg) in required_headers {
            if !lower_headers.contains(header) {
                findings.push(Finding {
                    template_id: template_id.to_string(),
                    template_name: template_name.to_string(),
                    severity: "Low".to_string(),
                    target: target.clone(),
                    matched_at: header.to_string(),
                    description: Some(msg.to_string()),
                    solution: Some(format!("Add the {} header to the HTTP response.", header)),
                    extracted_data: None,
                    metadata: std::collections::HashMap::new(),
                });
            }
        }

        let count = findings.len();
        Ok(WasmOutput {
            matched: count > 0,
            findings,
            count,
        })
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

export_plugin!(HeaderScorecardScanner, PluginConfig);
