<p align="center">
  <img src="icon-source.png" alt="LeakShield CD Logo" width="144" height="144" />
</p>

<h1 align="center">LeakShield</h1>

<p align="center">
  <strong>Ultra-fast, 100% local pre-commit secret &amp; API key scanner — single-binary Rust CLI + native macOS Desktop App.</strong>
</p>

<p align="center">
  <a href="https://github.com/bishalsarkar246800-spec/LeakShield/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/Release-v1.0.0-E14B32?style=flat-square&logo=github&logoColor=F4EFE6" alt="Release v1.0.0" /></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-123529?style=flat-square&logo=rust&logoColor=F4EFE6" alt="Rust" />
  <img src="https://img.shields.io/badge/Tauri-v2-E14B32?style=flat-square&logo=tauri&logoColor=F4EFE6" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-123529?style=flat-square&logo=apple&logoColor=F4EFE6" alt="Cross-Platform" />
  <img src="https://img.shields.io/badge/License-MIT-6A8B7A?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/Privacy-100%25%20Local%20%C2%B7%20Zero%20Telemetry-E6AE3C?style=flat-square&labelColor=123529" alt="100% Local Zero Telemetry" />
</p>

---

## Overview

**LeakShield** is a lightweight, local-first alternative to heavy secret scanners like TruffleHog — engineered to catch exposed credentials *before* they ever leave your machine.

Both surfaces are powered by a **single shared Rust core crate (`leakshield`)**:

- **Single-Binary CLI (`leakshield`):** Sub-10ms parallel scanning across repositories, accurate `--staged` Git index blob inspection (`git show :<path>`), CI-ready `--format json` output, and one-command `.git/hooks/pre-commit` installation.
- **Native macOS Desktop App (`LeakShield.app`):** A tactile, matte 3-pane Swiss Print interface built with Tauri v2 featuring drag-and-drop repository scanning, redaction-tape secret previews, an interactive masked code inspector, one-click VS Code / Finder / `.gitignore` actions, and a visual Git pre-commit hook manager.

---

## Visual Preview

### 3-Pane Swiss Print Desktop UI
<p align="center">
  <img src="docs/screenshots/desktop-ui.png" alt="LeakShield 3-Pane Swiss Print Desktop UI" width="900" />
</p>

> Matte forest-pine sidebar, warm cream findings workspace with hairline stats & filter tabs, and a parchment code inspector drawer featuring vermilion redaction tape — plaintext secrets are never exposed.

---

## Key Features

| Capability | Details |
|---|---|
| **Parallel Rust Engine** | Traverses files with `ignore` (respects `.gitignore`, skips `.git/`, `target/`, binaries, and files >5 MB) and scans in parallel via `rayon`. |
| **Built-In Secret Rules** | Detects **Private Key Headers** (`CRIT`), **AWS Access Key IDs** (`HIGH`), **GitHub PATs** (`ghp_`, `github_pat_`, `HIGH`), **OpenAI API Keys** (`sk-`, `HIGH`), and **Hardcoded Passwords / API Keys** (`MED`). |
| **Never Exposes Plaintext** | Every finding is masked (`first4****last4` or `********`) in CLI text, JSON output, and the Desktop redaction-tape inspector. |
| **True `--staged` Blob Scanning** | Reads staged Git index blobs directly (`git show :<path>`) rather than working-tree files, preventing false positives from unstaged edits. |
| **CI-Ready JSON Output** | `--format json` outputs structured reports (`findings`, `files_scanned`, `duration_ms`, `rule_id`, `severity`, `masked_preview`) with exit code `1` on findings and `0` when clean. |
| **Git Pre-Commit Hook Manager** | Install and verify `.git/hooks/pre-commit` via `leakshield init` or one click inside the Desktop app. |
| **Tactile 3-Pane macOS UI** | Matte forest-pine (`#123529`), warm cream (`#F4EFE6`), parchment (`#EBE5D9`), and vermilion (`#E14B32`) redaction-tape design with keyboard shortcuts (`⌘O`, `⌘R`, `⌘K`). |
| **Auto-Update Notifications** | Checks GitHub Releases (`releases/latest`) on launch (toggleable in Settings) and shows an in-app Swiss Print update banner with direct `.dmg` / `.exe` / `.AppImage` downloads. |
| **100% Local & Offline** | Strict Content Security Policy (`default-src 'self'`), zero telemetry, and zero code/secret data ever leaves your machine. |

---

## Architecture

```text
leakshield/
├── Cargo.toml                         # Cargo workspace root (core + CLI + Tauri desktop)
├── icon-source.png                    # Tightly cropped 1024×1024 transparent circular CD icon
├── src/
│   ├── lib.rs                         # Shared `leakshield` core library crate
│   ├── rules.rs                       # Compiled regex rules, severities, and secret masking
│   ├── scanner.rs                     # Parallel Rayon scanner & Git index blob (`git show :<path>`)
│   ├── git.rs                         # Pre-commit hook inspection & installer
│   └── main.rs                        # CLI entrypoint (`--staged`, `--format json`, `init`)
└── desktop/
    ├── ui/                            # Zero-dependency 3-pane Swiss Print UI (HTML / CSS / JS)
    ├── scripts/
    │   └── build-dmg.sh               # Custom macOS DMG packager (140px CD & flat Applications icons)
    └── src-tauri/                     # Tauri v2 backend calling the shared `leakshield` crate
        ├── src/main.rs                # IPC commands (scan, masked context, .gitignore, hooks, VS Code/Finder)
        ├── tauri.conf.json            # macOS window & bundle configuration
        ├── dmg-background.png         # 660×400 @ 72 DPI CD jewel-case DMG canvas
        ├── apps-folder-icon.png       # Custom flat cream-and-pine Applications folder icon
        └── icons/                     # Generated macOS `.icns` and multi-resolution PNG icons
```

---

## Download & Install (`v1.0.0`)

Grab the pre-built **Desktop App installer** or **standalone CLI binary** for your OS from the [v1.0.0 GitHub Release](https://github.com/bishalsarkar246800-spec/LeakShield/releases/tag/v1.0.0):

### Desktop App Installers

| Platform | Installer File | Format | Size | Download |
|---|---|---|---|---|
| **macOS (Apple Silicon)** | `LeakShield_1.0.0_aarch64.dmg` | `.dmg` Disk Image | **6.44 MB** | [Download `.dmg`](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/LeakShield_1.0.0_aarch64.dmg) |
| **Windows (64-bit)** | `LeakShield_1.0.0_x64-setup.exe` | NSIS Setup `.exe` | **2.43 MB** | [Download `.exe`](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/LeakShield_1.0.0_x64-setup.exe) |
| **Windows (64-bit)** | `LeakShield_1.0.0_x64_en-US.msi` | Windows `.msi` | **3.59 MB** | [Download `.msi`](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/LeakShield_1.0.0_x64_en-US.msi) |
| **Linux (Ubuntu / Debian)** | `LeakShield_1.0.0_amd64.deb` | Debian `.deb` | **3.57 MB** | [Download `.deb`](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/LeakShield_1.0.0_amd64.deb) |
| **Linux (Universal)** | `LeakShield_1.0.0_amd64.AppImage` | Portable `.AppImage` | **78.2 MB** | [Download `.AppImage`](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/LeakShield_1.0.0_amd64.AppImage) |

### Standalone CLI Binaries

| Platform | Binary File | Size | Download |
|---|---|---|---|
| **macOS (Apple Silicon)** | `leakshield-macos-aarch64` | **2.00 MB** | [Download CLI](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/leakshield-macos-aarch64) |
| **Windows (64-bit)** | `leakshield-windows-x86_64.exe` | **2.47 MB** | [Download CLI](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/leakshield-windows-x86_64.exe) |
| **Linux (64-bit)** | `leakshield-linux-x86_64` | **2.45 MB** | [Download CLI](https://github.com/bishalsarkar246800-spec/LeakShield/releases/download/v1.0.0/leakshield-linux-x86_64) |

> **macOS note:** Because the release is unsigned, if macOS Gatekeeper shows a warning on first launch, open the `.dmg`, drag **LeakShield.app** into **Applications**, and run:
> ```bash
> xattr -cr /Applications/LeakShield.app
> ```

---

## Build from Source & CLI Usage

### 1. CLI Installation

```bash
# Install globally into ~/.cargo/bin/leakshield
cargo install --path .

# Or build a standalone release binary (target/release/leakshield)
cargo build --release -p leakshield
```

### 2. CLI Commands

```bash
# Scan the current directory
leakshield

# Scan a specific project path
leakshield /path/to/repo

# Scan only Git staged index blobs (ignores unstaged working-tree edits)
leakshield --staged

# Output structured JSON for CI pipelines (exits 1 if secrets found, 0 if clean)
leakshield --format json

# Install (or overwrite) the Git pre-commit hook (.git/hooks/pre-commit)
leakshield init
leakshield init --force
```

### 3. Desktop App (macOS, Windows & Linux)

```bash
# Run the Tauri v2 Desktop App in development mode
cargo run -p leakshield-desktop

# macOS: build .app bundle + custom CD jewel-case .dmg installer
cd desktop && npx --yes @tauri-apps/cli@2 build --bundles app && ./scripts/build-dmg.sh

# Windows: build .msi & NSIS .exe installers
cd desktop && npx --yes @tauri-apps/cli@2 build --bundles msi,nsis

# Linux: build .AppImage & .deb packages
cd desktop && npx --yes @tauri-apps/cli@2 build --bundles appimage,deb
```

Pushing a version tag (`git tag v1.0.1 && git push --tags`) triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) to build and publish **macOS**, **Windows**, and **Linux** binaries & installers automatically, notifying existing Desktop users via the top update bar.

### 4. Run Tests

```bash
cargo test --workspace
```

---

## Security & Privacy

LeakShield runs **100% locally** with zero telemetry and never prints or transmits plaintext secrets. See [SECURITY.md](SECURITY.md) for our security guarantees and vulnerability reporting policy.

## License

MIT License — Copyright (c) 2026 Bishal Sarkar. See [LICENSE](LICENSE) for details.
