# Valayam Plugins Documentation & Signing Workflow

## 1. Overview
All plugins in this repository are compiled to WebAssembly (`wasm32-wasip1`) and packaged into signed `.vpa` (Valayam Plugin Archive) packages.

---

## 2. Key Management & Security

- **Private Signing Key (`keys/official_signer.pem`)**: Used during the build step to digitally sign plugins. **Ignored in `.gitignore` — Keep Secret!**
- **Public Verification Key (`keys/official_signer.pub`)**: Distributed alongside releases so Valayam scanners can verify authenticity.

---

## 3. Building and Packaging Signed VPAs

Run the automated packaging script:

```powershell
./package_vpa.ps1
```

This script:
1. Compiles all plugins under `plugins-wasm/` into WASM binaries.
2. Creates the `plugin.yaml` manifest for each plugin.
3. Signs each archive with `keys/official_signer.pem`.
4. Outputs signed `.vpa` files containing `signature.sig` into `dist/`.

---

## 4. Installing and Verifying in Valayam

```bash
# Install signed plugin with public key verification
valayam plugin install csp-audit \
  --url https://github.com/techken-in/valayam-plugins/releases/download/v0.1.0/csp-audit-0.1.0.vpa \
  --pubkey keys/official_signer.pub

# Run scan with strict signature verification enforced
valayam -u https://example.com --require-signed-plugins
```
