#!/bin/bash
set -e

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo "Starting Smoke Tests for all compiled WASM plugins..."

DIST_DIR="dist"

if [ ! -d "$DIST_DIR" ]; then
    echo -e "${RED}Error: dist/ directory not found. Please run scripts/build-all.sh first.${NC}"
    exit 1
fi

FAILURES=0

for plugin in "$DIST_DIR"/*.wasm; do
    if [ ! -f "$plugin" ]; then
        continue
    fi
    
    plugin_name=$(basename "$plugin")
    echo "Testing $plugin_name..."
    
    # We provide a generic minimal WasmInput payload
    INPUT='{"template":{"id":"smoke-test","info":{"name":"Smoke Test"}}, "context":{"TARGET_URL":"http://localhost","BaseURL":"http://localhost"}}'
    
    # We use extism CLI to call the `scan` function.
    # We expect it to complete (either matching or not matching).
    # If the plugin panics or fails to export `scan`, extism will exit with a non-zero code.
    if extism call "$plugin" scan --input "$INPUT" --allow-host '*' > /dev/null 2>&1; then
        echo -e "${GREEN}  [OK] $plugin_name loaded and executed successfully.${NC}"
    else
        echo -e "${RED}  [FAIL] $plugin_name failed to load or panicked during execution.${NC}"
        # Run again without redirecting output to show the error
        extism call "$plugin" scan --input "$INPUT" --allow-host '*' || true
        FAILURES=$((FAILURES + 1))
    fi
done

if [ "$FAILURES" -gt 0 ]; then
    echo -e "${RED}Smoke tests failed for $FAILURES plugins.${NC}"
    exit 1
else
    echo -e "${GREEN}All smoke tests passed!${NC}"
    exit 0
fi
