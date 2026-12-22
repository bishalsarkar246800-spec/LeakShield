#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use leakshield::{
    HookStatus, RuleInfo, ScanResult, check_pre_commit_hook, default_rules,
    install_pre_commit_hook, rule_catalog, scan_path, scan_staged,
};
use serde::{Deserialize, Serialize};
use tauri_plugin_dialog::DialogExt;

const GITHUB_REPO: &str = "bishalsarkar246800-spec/LeakShield";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize)]
struct UpdateInfo {
    current_version: String,
    latest_version: String,
    update_available: bool,
    release_title: String,
    download_url: String,
    release_url: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

#[tauri::command]
fn get_app_version() -> String {
    APP_VERSION.to_string()
}

#[tauri::command]
async fn check_for_update() -> Result<UpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
        let fallback_url = format!("https://github.com/{GITHUB_REPO}/releases");

        let output = Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                "6",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "User-Agent: LeakShield-Desktop",
                &api_url,
            ])
            .output()
            .map_err(|e| format!("failed to run update check: {e}"))?;

        if !output.status.success() {
            // No published release yet or offline — return up-to-date gracefully
            return Ok(UpdateInfo {
                current_version: APP_VERSION.to_string(),
                latest_version: APP_VERSION.to_string(),
                update_available: false,
                release_title: String::new(),
                download_url: fallback_url.clone(),
                release_url: fallback_url,
            });
        }

        let release: GitHubRelease = serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("invalid release metadata: {e}"))?;

        let latest_clean = release
            .tag_name
            .trim()
            .trim_start_matches(['v', 'V'])
            .to_string();
        let update_available = is_newer_version(APP_VERSION, &latest_clean);

        let preferred_exts: &[&str] = if cfg!(target_os = "macos") {
            &[".dmg"]
        } else if cfg!(target_os = "windows") {
            &[".exe", ".msi"]
        } else {
            &[".AppImage", ".deb"]
        };

        let download_url = release
            .assets
            .iter()
            .find(|a| preferred_exts.iter().any(|ext| a.name.ends_with(ext)))
            .map(|a| a.browser_download_url.clone())
            .unwrap_or_else(|| release.html_url.clone());

        let release_title = if release.name.trim().is_empty() {
            format!("LeakShield v{latest_clean}")
        } else {
            release.name.trim().to_string()
        };

        Ok(UpdateInfo {
            current_version: APP_VERSION.to_string(),
            latest_version: latest_clean,
            update_available,
            release_title,
            download_url,
            release_url: release.html_url,
        })
    })
    .await
    .map_err(|e| format!("update task failed: {e}"))?
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let allowed_prefix = format!("https://github.com/{GITHUB_REPO}");
    if !url.starts_with(&allowed_prefix) {
        return Err("Blocked external URL outside LeakShield GitHub repository".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .arg(&url)
            .status()
            .map_err(|e| format!("failed to open URL: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("macOS open exited with an error".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        let status = Command::new("cmd")
            .args(["/C", "start", "", &url])
            .status()
            .map_err(|e| format!("failed to open URL on Windows: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("Windows start exited with an error".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let status = Command::new("xdg-open")
            .arg(&url)
            .status()
            .map_err(|e| format!("failed to open URL on Linux: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("xdg-open exited with an error".to_string());
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
        Err("Opening external URLs is not supported on this OS".to_string())
    }
}

#[derive(Debug, Clone, Serialize)]
struct ContextLine {
    line_number: usize,
    is_target: bool,
    before: String,
    has_redaction: bool,
    after: String,
}

#[tauri::command]
fn get_rules() -> Vec<RuleInfo> {
    rule_catalog()
}

#[tauri::command]
async fn pick_folder(app: tauri::AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let picked = app.dialog().file().blocking_pick_folder();
        Ok(picked.map(|p| p.to_string()))
    })
    .await
    .map_err(|e| format!("folder picker failed: {e}"))?
}

#[tauri::command]
async fn scan_directory(path: String, staged_only: bool) -> Result<ScanResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let target = PathBuf::from(&path);
        if !target.exists() {
            return Err(format!("Path does not exist: {path}"));
        }
        let rules = default_rules();
        if staged_only {
            scan_staged(&target, &rules)
        } else {
            scan_path(&target, &rules)
        }
    })
    .await
    .map_err(|e| format!("scan task failed: {e}"))?
}

#[tauri::command]
fn check_git_hook(repo_path: String) -> HookStatus {
    check_pre_commit_hook(Path::new(&repo_path))
}

#[tauri::command]
fn install_git_hook(repo_path: String, force: bool) -> Result<String, String> {
    install_pre_commit_hook(Path::new(&repo_path), force).map(|p| p.display().to_string())
}

fn resolve_target_file(root: Option<&str>, file_path: &str) -> Result<PathBuf, String> {
    let raw = PathBuf::from(file_path);
    let resolved = if raw.is_absolute() {
        raw
    } else if let Some(base) = root {
        PathBuf::from(base).join(raw)
    } else {
        raw
    };

    if !resolved.exists() {
        return Err(format!("File not found: {}", resolved.display()));
    }
    Ok(resolved)
}

fn redact_line(line: &str, rules: &[leakshield::Rule]) -> (String, bool, String) {
    let mut earliest: Option<(usize, usize)> = None;
    for rule in rules {
        if let Some(caps) = rule.regex.captures(line) {
            let m = if rule.use_capture_group {
                caps.get(1).or_else(|| caps.get(0))
            } else {
                caps.get(0)
            };
            if let Some(matched) = m {
                let span = (matched.start(), matched.end());
                if earliest.is_none_or(|e| span.0 < e.0) {
                    earliest = Some(span);
                }
            }
        }
    }

    if let Some((start, end)) = earliest {
        let before = line[..start].to_string();
        let after = line[end..].to_string();
        (before, true, after)
    } else {
        (line.to_string(), false, String::new())
    }
}

#[tauri::command]
fn get_masked_context(
    root: Option<String>,
    path: String,
    line: usize,
    staged_only: bool,
) -> Result<Vec<ContextLine>, String> {
    let content = if staged_only {
        let repo_root = root
            .as_deref()
            .ok_or_else(|| "Missing repository root for staged context".to_string())?;
        let rel = Path::new(&path)
            .strip_prefix(repo_root)
            .unwrap_or_else(|_| Path::new(&path))
            .to_string_lossy()
            .into_owned();
        let spec = format!(":{rel}");
        let output = Command::new("git")
            .args(["show", &spec])
            .current_dir(repo_root)
            .output()
            .map_err(|e| format!("failed to read staged blob: {e}"))?;
        if !output.status.success() {
            return Err("Could not read staged Git blob".to_string());
        }
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        let resolved = resolve_target_file(root.as_deref(), &path)?;
        let bytes = fs::read(&resolved).map_err(|e| format!("failed to read file: {e}"))?;
        String::from_utf8_lossy(&bytes).into_owned()
    };

    let rules = default_rules();
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return Ok(Vec::new());
    }

    let target_idx = line.saturating_sub(1).min(lines.len().saturating_sub(1));
    let start_idx = target_idx.saturating_sub(2);
    let end_idx = (target_idx + 2).min(lines.len().saturating_sub(1));

    let mut out = Vec::new();
    for (idx, text) in lines.iter().enumerate().take(end_idx + 1).skip(start_idx) {
        let (before, has_redaction, after) = redact_line(text, &rules);
        out.push(ContextLine {
            line_number: idx + 1,
            is_target: idx == target_idx,
            before,
            has_redaction,
            after,
        });
    }

    Ok(out)
}

#[tauri::command]
fn add_to_gitignore(root: String, path: String) -> Result<String, String> {
    let root_path = PathBuf::from(&root);
    if !root_path.is_dir() {
        return Err(format!("Repository directory does not exist: {root}"));
    }

    let target = PathBuf::from(&path);
    let rel_entry = target
        .strip_prefix(&root_path)
        .unwrap_or(&target)
        .to_string_lossy()
        .replace('\\', "/");

    if rel_entry.is_empty() {
        return Err("Cannot add empty path to .gitignore".to_string());
    }

    let gitignore_path = root_path.join(".gitignore");
    let existing = fs::read_to_string(&gitignore_path).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == rel_entry) {
        return Ok(format!("{rel_entry} is already in .gitignore"));
    }

    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&rel_entry);
    updated.push('\n');

    fs::write(&gitignore_path, updated)
        .map_err(|e| format!("failed to update .gitignore: {e}"))?;

    Ok(format!("Added {rel_entry} to .gitignore"))
}

#[tauri::command]
fn open_in_vscode(root: Option<String>, path: String, line: usize) -> Result<(), String> {
    let resolved = resolve_target_file(root.as_deref(), &path)?;
    let goto_arg = format!("{}:{}", resolved.display(), line.max(1));

    if let Ok(status) = Command::new("code").args(["-g", &goto_arg]).status()
        && status.success()
    {
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(status) = Command::new("code.cmd").args(["-g", &goto_arg]).status()
            && status.success()
        {
            return Ok(());
        }
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .args(["-a", "Visual Studio Code"])
            .arg(&resolved)
            .status()
            .map_err(|e| format!("failed to launch Visual Studio Code: {e}"))?;
        if status.success() {
            return Ok(());
        }
    }

    Err("Could not open VS Code. Ensure Visual Studio Code or `code` CLI is installed.".to_string())
}

#[tauri::command]
fn reveal_in_finder(root: Option<String>, path: String) -> Result<(), String> {
    let resolved = resolve_target_file(root.as_deref(), &path)?;

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open")
            .arg("-R")
            .arg(&resolved)
            .status()
            .map_err(|e| format!("failed to open Finder: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("Finder exited with an error".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        let select_arg = format!("/select,{}", resolved.display());
        let status = Command::new("explorer")
            .arg(&select_arg)
            .status()
            .map_err(|e| format!("failed to open Windows Explorer: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("Explorer exited with an error".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let parent = resolved.parent().unwrap_or(&resolved);
        let status = Command::new("xdg-open")
            .arg(parent)
            .status()
            .map_err(|e| format!("failed to open file manager: {e}"))?;
        if status.success() {
            return Ok(());
        }
        return Err("xdg-open exited with an error".to_string());
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = resolved;
        Err("Reveal in file manager is not supported on this OS".to_string())
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            get_rules,
            get_app_version,
            check_for_update,
            open_external_url,
            pick_folder,
            scan_directory,
            check_git_hook,
            install_git_hook,
            get_masked_context,
            add_to_gitignore,
            open_in_vscode,
            reveal_in_finder
        ])
        .run(tauri::generate_context!())
        .expect("error while running LeakShield desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn desktop_commands_return_rules_masked_findings_context_and_gitignore() {
        let rules = get_rules();
        assert_eq!(rules.len(), 5);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leakshield_desktop_cmd_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let sample_file = dir.join("aws.rs");
        fs::write(
            &sample_file,
            format!("// config\nlet region = \"us-east-1\";\nlet aws_key = \"{aws}\";\nlet ok = true;\n"),
        )
        .unwrap();

        let dir_str = dir.display().to_string();
        let scan_res = tauri::async_runtime::block_on(scan_directory(dir_str.clone(), false))
            .expect("scan_directory should succeed");
        assert_eq!(scan_res.findings.len(), 1);
        assert!(scan_res.findings[0].masked_preview.contains("****"));

        let ctx = get_masked_context(
            Some(dir_str.clone()),
            sample_file.display().to_string(),
            3,
            false,
        )
        .expect("context should load");
        let target_line = ctx.iter().find(|l| l.is_target).unwrap();
        assert!(target_line.has_redaction);
        assert!(!target_line.before.contains(&aws));
        assert!(!target_line.after.contains(&aws));

        let msg = add_to_gitignore(dir_str.clone(), sample_file.display().to_string()).unwrap();
        assert!(msg.contains("aws.rs"));
        assert!(fs::read_to_string(dir.join(".gitignore")).unwrap().contains("aws.rs"));

        let hook_status = check_git_hook(dir_str);
        assert!(!hook_status.is_git_repo);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn semver_update_comparison_works() {
        assert!(is_newer_version("1.0.0", "1.0.1"));
        assert!(is_newer_version("1.0.0", "v1.1.0"));
        assert!(is_newer_version("0.1.0", "1.0.0"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("1.2.0", "1.1.9"));
    }
}
