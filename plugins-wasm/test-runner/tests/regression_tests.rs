use valayam_engine::{resolver::PluginResolver, wam::WasmPluginManager};
use valayam_engine::vpa::PluginInput;
use valayam_plugin_sdk::{WasmInput, WasmOutput};
use std::fs;
use std::path::PathBuf;
use std::collections::HashMap;

/// A simple regression framework for testing golden outputs of WASM plugins
#[tokio::test]
async fn run_regression_tests() {
    let dist_dir = PathBuf::from("../../dist");
    
    // Skip if dist doesn't exist (e.g. built without bash script)
    if !dist_dir.exists() {
        println!("Skipping regression tests because dist/ does not exist.");
        return;
    }

    let manager = WasmPluginManager::new(
        dist_dir.clone(),
        Some("../../examples/grpc-example".into()),
    )
    .await
    .expect("Failed to init manager");

    let mut mock_template = HashMap::new();
    mock_template.insert("id".to_string(), serde_json::Value::String("regression-test".to_string()));
    
    let mut mock_context = HashMap::new();
    mock_context.insert("TARGET_URL".to_string(), "http://localhost".to_string());
    mock_context.insert("BaseURL".to_string(), "http://localhost".to_string());

    let input = WasmInput {
        template: mock_template,
        context: mock_context,
    };
    
    let input_bytes = serde_json::to_vec(&input).unwrap();

    let mut passed = 0;
    let mut failed = 0;

    for entry in fs::read_dir(dist_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("wasm") {
            let plugin_name = path.file_stem().unwrap().to_str().unwrap();
            
            // Try to resolve the plugin
            if let Some(plugin) = manager.resolve_plugin(plugin_name).await {
                // For a true regression test, we'd load a golden file here for each plugin
                // e.g. let golden_file = format!("tests/golden/{}.json", plugin_name);
                // For now, we just ensure it executes without panic as a baseline
                
                let result = plugin.execute(
                    "scan",
                    &[PluginInput {
                        name: "input".to_string(),
                        ty: "json".to_string(),
                        required: true,
                    }],
                    &input_bytes
                ).await;
                
                match result {
                    Ok(_) => {
                        passed += 1;
                    }
                    Err(e) => {
                        println!("Regression failure for {}: {:?}", plugin_name, e);
                        failed += 1;
                    }
                }
            }
        }
    }
    
    assert_eq!(failed, 0, "{} plugins failed regression tests", failed);
    println!("{} plugins passed regression execution.", passed);
}
