use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::Serialize;

use crate::rules::{Rule, mask_secret};

const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
const BINARY_CHECK_BYTES: usize = 8192;

/// A single secret finding in a scanned file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub masked_preview: String,
    pub line_prefix: String,
}

/// Summary of a completed scan run.
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub duration_ms: u128,
}

/// Collects non-ignored files under `root`, skipping `.git/` and `target/`.
pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    if root.is_file() {
        return vec![root.to_path_buf()];
    }

    let mut files = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != "target"
        })
        .build();

    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|ft| ft.is_file()) {
            files.push(entry.into_path());
        }
    }

    files
}

fn is_excluded_path(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s == ".git" || s == "target"
    })
}

fn is_probably_binary(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(BINARY_CHECK_BYTES);
    bytes[..sample_len].contains(&0)
}

/// Scans an in-memory byte buffer against all rules.
pub fn scan_bytes(path: &Path, bytes: &[u8], rules: &[Rule]) -> Vec<Finding> {
    if bytes.len() as u64 > MAX_FILE_BYTES || is_probably_binary(bytes) {
        return Vec::new();
    }

    let content = String::from_utf8_lossy(bytes);
    let mut findings = Vec::new();

    for (idx, line) in content.lines().enumerate() {
        for rule in rules {
            for caps in rule.regex.captures_iter(line) {
                let raw_secret = if rule.use_capture_group {
                    caps.get(1).or_else(|| caps.get(0))
                } else {
                    caps.get(0)
                };

                if let Some(m) = raw_secret {
                    let prefix_raw = line[..m.start()].trim_start();
                    let prefix_chars: Vec<char> = prefix_raw.chars().collect();
                    let line_prefix = if prefix_chars.len() > 26 {
                        prefix_chars[prefix_chars.len() - 26..].iter().collect()
                    } else {
                        prefix_raw.to_string()
                    };

                    findings.push(Finding {
                        path: path.to_path_buf(),
                        line: idx + 1,
                        rule_id: rule.id.to_string(),
                        rule_name: rule.name.to_string(),
                        severity: rule.severity.to_string(),
                        masked_preview: mask_secret(m.as_str()),
                        line_prefix,
                    });
                }
            }
        }
    }

    findings
}

/// Scans a single file on disk against all rules.
pub fn scan_file(path: &Path, rules: &[Rule]) -> Vec<Finding> {
    match fs::metadata(path) {
        Ok(m) if m.len() <= MAX_FILE_BYTES => {}
        _ => return Vec::new(),
    }

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };

    scan_bytes(path, &bytes, rules)
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

/// Scans a slice of files in parallel using Rayon.
pub fn scan_files(files: &[PathBuf], rules: &[Rule]) -> ScanResult {
    let start = Instant::now();

    let mut findings: Vec<Finding> = files
        .par_iter()
        .flat_map(|path| scan_file(path, rules))
        .collect();

    sort_findings(&mut findings);

    ScanResult {
        findings,
        files_scanned: files.len(),
        duration_ms: start.elapsed().as_millis(),
    }
}

/// Convenience helper to collect and scan all files under `root`.
pub fn scan_path(root: &Path, rules: &[Rule]) -> Result<ScanResult, String> {
    if !root.exists() {
        return Err(format!("path does not exist: {}", root.display()));
    }
    let files = collect_files(root);
    Ok(scan_files(&files, rules))
}

/// Scans staged Git index blobs (`git show :<path>`) in parallel, ignoring unstaged working-tree edits.
pub fn scan_staged(repo_root: &Path, rules: &[Rule]) -> Result<ScanResult, String> {
    let start = Instant::now();

    let top_level_output = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(repo_root)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;

    if !top_level_output.status.success() {
        let stderr = String::from_utf8_lossy(&top_level_output.stderr);
        return Err(format!("not a git repository: {}", stderr.trim()));
    }

    let git_root = PathBuf::from(
        String::from_utf8_lossy(&top_level_output.stdout)
            .trim()
            .to_string(),
    );

    let diff_output = Command::new("git")
        .args(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"])
        .current_dir(&git_root)
        .output()
        .map_err(|e| format!("failed to run git diff --cached: {e}"))?;

    if !diff_output.status.success() {
        let stderr = String::from_utf8_lossy(&diff_output.stderr);
        return Err(format!("git diff --cached failed: {}", stderr.trim()));
    }

    let staged_rel_paths: Vec<String> = diff_output
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .filter(|rel| !is_excluded_path(Path::new(rel)))
        .collect();

    let mut findings: Vec<Finding> = staged_rel_paths
        .par_iter()
        .flat_map(|rel| {
            let spec = format!(":{rel}");
            let output = Command::new("git")
                .args(["show", &spec])
                .current_dir(&git_root)
                .output();

            match output {
                Ok(out) if out.status.success() => scan_bytes(Path::new(rel), &out.stdout, rules),
                _ => Vec::new(),
            }
        })
        .collect();

    sort_findings(&mut findings);

    Ok(ScanResult {
        findings,
        files_scanned: staged_rel_paths.len(),
        duration_ms: start.elapsed().as_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::default_rules;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leakshield_{name}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scans_files_and_skips_target_and_binaries() {
        let dir = temp_dir("scan");
        let secret_file = dir.join("config.txt");
        let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        fs::write(&secret_file, format!("aws_key = {aws_key}\n")).unwrap();

        let target_dir = dir.join("target");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("ignored.txt"), format!("{aws_key}\n")).unwrap();

        let bin_file = dir.join("binary.dat");
        let mut bin_data = vec![0u8, 1u8];
        bin_data.extend_from_slice(aws_key.as_bytes());
        fs::write(&bin_file, bin_data).unwrap();

        let files = collect_files(&dir);
        let result = scan_files(&files, &default_rules());

        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].line, 1);
        assert_eq!(result.findings[0].rule_id, "aws-access-key-id");
        assert_eq!(result.findings[0].rule_name, "AWS Access Key ID");
        assert_eq!(result.findings[0].masked_preview, "AKIA****MPLE");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn staged_scan_reads_git_index_blob_not_working_tree() {
        let dir = temp_dir("staged_blob");
        assert!(Command::new("git").arg("init").current_dir(&dir).status().unwrap().success());

        // Stage a clean file
        let app_file = dir.join("app.txt");
        fs::write(&app_file, "safe_value = 123\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "app.txt"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success()
        );

        // Add an UNSTAGED secret to the working tree only
        let aws_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        fs::write(&app_file, format!("aws = {aws_key}\n")).unwrap();

        let rules = default_rules();
        let clean_staged = scan_staged(&dir, &rules).unwrap();
        assert_eq!(clean_staged.files_scanned, 1);
        assert!(
            clean_staged.findings.is_empty(),
            "unstaged working-tree edits must not trigger --staged"
        );

        // Now stage the secret and verify it IS detected
        assert!(
            Command::new("git")
                .args(["add", "app.txt"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success()
        );
        let dirty_staged = scan_staged(&dir, &rules).unwrap();
        assert_eq!(dirty_staged.findings.len(), 1);
        assert_eq!(dirty_staged.findings[0].rule_id, "aws-access-key-id");

        let _ = fs::remove_dir_all(&dir);
    }
}
