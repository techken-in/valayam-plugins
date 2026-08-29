#!/usr/bin/env bash
# =============================================================================
# scripts/build-all.sh
# Build all Valayam WASM plugins and collect artifacts into dist/
# Usage: bash scripts/build-all.sh [--release|--debug]
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PLUGINS_DIR="$ROOT_DIR/plugins-wasm"
DIST_DIR="$ROOT_DIR/dist"
TARGET="wasm32-wasip1"
PROFILE="${1:---release}"

# Normalise flag
if [[ "$PROFILE" == "--debug" ]]; then
    CARGO_PROFILE="debug"
elif [[ "$PROFILE" == "--release" ]]; then
    CARGO_PROFILE="release"
else
    echo "Usage: $0 [--release|--debug]" >&2
    exit 1
fi

# Colour codes
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo -e "${YELLOW}==> Valayam Plugin Builder${NC}"
echo "    Target  : $TARGET"
echo "    Profile : $CARGO_PROFILE"
echo "    Dist    : $DIST_DIR"
echo ""

# Ensure target is installed
if ! rustup target list --installed | grep -q "$TARGET"; then
    echo -e "${YELLOW}==> Installing target $TARGET ...${NC}"
    rustup target add "$TARGET"
fi

mkdir -p "$DIST_DIR"

# Discover all plugin crates (exclude test-runner, bin, target)
EXCLUDE=("test-runner" "bin" "target")
PLUGINS=()
for dir in "$PLUGINS_DIR"/*/; do
    name="$(basename "$dir")"
    skip=false
    for ex in "${EXCLUDE[@]}"; do
        [[ "$name" == "$ex" ]] && skip=true && break
    done
    [[ -f "$dir/Cargo.toml" ]] || skip=true
    $skip || PLUGINS+=("$name")
done

echo -e "${YELLOW}==> Found ${#PLUGINS[@]} plugin(s) to build${NC}"
echo ""

PASS=()
FAIL=()

for plugin in "${PLUGINS[@]}"; do
    manifest="$PLUGINS_DIR/$plugin/Cargo.toml"
    echo -e "${YELLOW}-- Building: $plugin${NC}"

    if cargo build \
        --manifest-path "$manifest" \
        --target "$TARGET" \
        "--$CARGO_PROFILE" \
        2>&1; then
        # Locate the .wasm file in the unified target dir
        # The crate name may differ from the directory name (hyphens → underscores)
        crate_name="$(grep '^name' "$manifest" | head -1 | sed 's/.*= *"\(.*\)"/\1/' | tr '-' '_')"
        wasm_src="$ROOT_DIR/target/$TARGET/$CARGO_PROFILE/${crate_name}.wasm"

        if [[ -f "$wasm_src" ]]; then
            dest="$DIST_DIR/${crate_name}.wasm"
            cp "$wasm_src" "$dest"
            size=$(du -sh "$dest" | cut -f1)
            PASS+=("$plugin ($size)")
            echo -e "   ${GREEN}✓ $plugin → dist/${crate_name}.wasm ($size)${NC}"
        else
            echo -e "   ${RED}✗ $plugin — .wasm not found at $wasm_src${NC}"
            FAIL+=("$plugin")
        fi
    else
        echo -e "   ${RED}✗ $plugin — cargo build failed${NC}"
        FAIL+=("$plugin")
    fi
    echo ""
done

# Generate SHA-256 checksums
if [[ ${#PASS[@]} -gt 0 ]]; then
    echo -e "${YELLOW}==> Generating checksums ...${NC}"
    cd "$DIST_DIR"
    sha256sum ./*.wasm > checksums.sha256
    echo -e "${GREEN}    checksums.sha256 written${NC}"
    cd "$ROOT_DIR"
fi

echo ""
echo "==============================="
echo -e "${GREEN}✓ Built: ${#PASS[@]}${NC}"
if [[ ${#FAIL[@]} -gt 0 ]]; then
    echo -e "${RED}✗ Failed: ${#FAIL[@]}${NC}"
    for f in "${FAIL[@]}"; do echo "   - $f"; done
    exit 1
fi
echo "==============================="
