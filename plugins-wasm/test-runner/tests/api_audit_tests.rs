use serde_json::json;
use std::collections::HashMap;
use test_runner::*;

fn ctx() -> HashMap<String, String> {
    HashMap::from([("TARGET_URL".into(), "http://example.com".into())])
}

#[test]
fn api_validation_traps_on_missing_id() {
    let wasm = build_wasm("api-audit");
    let input = WasmInput {
        template: json!({ "name": "Missing ID Test", "requests": [] }),
        context: ctx(),
    };
    
    // Extism should trap because the `id` field is missing, calling `Error::msg`.
    let result = std::panic::catch_unwind(|| {
        run_plugin(&wasm, &input)
    });
    assert!(result.is_err(), "Expected plugin to panic/trap on missing template ID");
}

#[test]
fn api_validation_traps_on_missing_requests_block() {
    let wasm = build_wasm("api-audit");
    let input = WasmInput {
        template: json!({ "id": "test_id", "name": "Missing Requests Test" }),
        context: ctx(),
    };
    
    // Extism should trap because the `requests` array is missing.
    let result = std::panic::catch_unwind(|| {
        run_plugin(&wasm, &input)
    });
    assert!(result.is_err(), "Expected plugin to panic/trap on missing requests block");
}

#[test]
fn api_dynamic_execution_status_matcher() {
    let wasm = build_wasm("api-audit");
    let input = WasmInput {
        template: json!({
            "id": "status_check",
            "info": {
                "name": "Status Check",
                "severity": "Info"
            },
            "requests": [
                {
                    "method": "GET",
                    "path": "{{BaseURL}}",
                    "matchers": [
                        {
                            "type": "status",
                            "status": [200]
                        }
                    ]
                }
            ]
        }),
        context: ctx(), // example.com returns 200 OK
    };
    
    let out = run_plugin(&wasm, &input);
    assert!(out.matched, "Expected match on 200 OK from example.com");
    assert_eq!(out.count, 1);
    assert_eq!(out.findings[0].template_id, "status_check");
}

#[test]
fn api_dynamic_execution_word_matcher() {
    let wasm = build_wasm("api-audit");
    let input = WasmInput {
        template: json!({
            "id": "word_check",
            "info": {
                "name": "Word Check",
            },
            "requests": [
                {
                    "method": "GET",
                    "path": "{{BaseURL}}",
                    "matchers": [
                        {
                            "type": "word",
                            "words": ["Example Domain"]
                        }
                    ]
                }
            ]
        }),
        context: ctx(),
    };
    
    let out = run_plugin(&wasm, &input);
    assert!(out.matched, "Expected body to contain 'Example Domain'");
}