# fuzz

**Version:** 0.1.0
**Language:** Rust
**Author:** SecurityTeam

## Description
A plugin for Valayam scanner: fuzz.

## Parameters (Inputs)
- `target` (string): The base URL to scan.

## Outputs
- A JSON array of `Finding` objects.

## Usage
```bash
valayam scan --target https://example.com --plugin fuzz.vpa
```
