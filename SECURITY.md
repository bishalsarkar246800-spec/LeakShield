# Security Policy

## Local-Only & Zero-Telemetry Guarantee

LeakShield is designed from the ground up to inspect sensitive repositories safely on your own machine:

- **100% Local Execution:** Neither the `leakshield` CLI nor the `LeakShield.app` macOS Desktop App makes any outbound network requests, analytics pings, crash uploads, or telemetry calls.
- **Strict Content Security Policy:** The Tauri v2 Desktop WebView enforces `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'` with zero external CDN or font fetches.
- **Never Exposes Plaintext Secrets:**
  - All CLI text and `--format json` outputs strictly mask detected values via `mask_secret()` (`first4****last4`, or `********` for secrets of 8 characters or fewer).
  - The Desktop Inspector's `get_masked_context` Rust command strips and redacts matched secret spans *before* sending surrounding code context to the WebView.
- **Staged Blob Accuracy:** `--staged` scans Git index blobs directly (`git show :<path>`), ensuring secret checks reflect the exact content being committed.

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

If you discover a security issue (such as a secret-masking bypass, command injection, or path traversal in CLI or Desktop IPC commands):

1. **Do not open a public GitHub issue** with exploit details or real credentials.
2. Report it privately to the maintainer (Bishal Sarkar) via GitHub Security Advisories or direct contact with:
   - Affected component (`core`, `cli`, or `desktop`)
   - Minimal reproduction steps using synthetic/fake test tokens
   - Expected vs. actual behavior
3. You can expect an initial acknowledgement within 48 hours and a coordinated fix before public disclosure.
