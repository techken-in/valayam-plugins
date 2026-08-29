#![no_main]

use libfuzzer_sys::fuzz_target;
use valayam_plugin_sdk::WasmInput;

fuzz_target!(|data: &[u8]| {
    // Fuzz the JSON deserialization of the WasmInput struct to ensure
    // the plugin boundary is secure against malformed inputs from the engine.
    if let Ok(input) = serde_json::from_slice::<WasmInput>(data) {
        let _ = input.template.get("id");
        let _ = input.context.get("TARGET_URL");
    }
});
