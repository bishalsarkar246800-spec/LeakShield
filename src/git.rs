use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

const HOOK_MARKER: &str = "# Installed by LeakShield";

/// Status of the Git pre-commit hook for a repository path.
#[derive(Debug, Clone, Serialize)]
pub struct HookStatus {
    pub is_git_repo: bool,
    pub hook_installed: bool,
    pub hook_is_leakshield: bool,
    pub hook_path: Option<PathBuf>,
}

fn resolve_git_dir(repo_path: &Path) -> Result<PathBuf, String> {
    let git_dir_output = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .current_dir(repo_path)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;

    if !git_dir_output.status.success() {
        return Err("directory is not a Git repository".to_string());
    }

    let git_dir_raw = String::from_utf8_lossy(&git_dir_output.stdout)
        .trim()
        .to_string();
    let git_dir = if Path::new(&git_dir_raw).is_absolute() {
        PathBuf::from(git_dir_raw)
    } else {
        repo_path.join(git_dir_raw)
    };

    Ok(git_dir)
}

/// Checks whether a directory is a Git repo and if a LeakShield pre-commit hook is installed.
pub fn check_pre_commit_hook(repo_path: &Path) -> HookStatus {
    let git_dir = match resolve_git_dir(repo_path) {
        Ok(dir) => dir,
        Err(_) => {
            return HookStatus {
                is_git_repo: false,
                hook_installed: false,
                hook_is_leakshield: false,
                hook_path: None,
            };
        }
    };

    let hook_path = git_dir.join("hooks").join("pre-commit");
    if !hook_path.exists() {
        return HookStatus {
            is_git_repo: true,
            hook_installed: false,
            hook_is_leakshield: false,
            hook_path: Some(hook_path),
        };
    }

    let content = fs::read_to_string(&hook_path).unwrap_or_default();
    let is_leakshield = content.contains(HOOK_MARKER) || content.contains("leakshield --staged");

    HookStatus {
        is_git_repo: true,
        hook_installed: true,
        hook_is_leakshield: is_leakshield,
        hook_path: Some(hook_path),
    }
}

/// Installs an executable `.git/hooks/pre-commit` hook that runs `leakshield --staged`.
pub fn install_pre_commit_hook(repo_path: &Path, force: bool) -> Result<PathBuf, String> {
    let git_dir = resolve_git_dir(repo_path)?;
    let hooks_dir = git_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("failed to create hooks directory: {e}"))?;

    let hook_path = hooks_dir.join("pre-commit");
    if hook_path.exists() && !force {
        return Err(format!(
            "pre-commit hook already exists at {} (use --force to overwrite)",
            hook_path.display()
        ));
    }

    let current_exe = env::current_exe()
        .ok()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "leakshield")
        })
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "leakshield".to_string());

    let hook_script = format!(
        "#!/bin/sh\n\
         {HOOK_MARKER}\n\
         if command -v leakshield >/dev/null 2>&1; then\n\
         \tleakshield --staged\n\
         elif [ -x \"{current_exe}\" ]; then\n\
         \t\"{current_exe}\" --staged\n\
         else\n\
         \techo \"LeakShield binary not found in PATH. Install leakshield to run pre-commit scans.\" >&2\n\
         \texit 1\n\
         fi\n"
    );

    fs::write(&hook_path, hook_script)
        .map_err(|e| format!("failed to write pre-commit hook: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&hook_path, perms)
            .map_err(|e| format!("failed to make hook executable: {e}"))?;
    }

    Ok(hook_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn installs_and_reports_pre_commit_hook_status() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("leakshield_hook_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let not_repo = check_pre_commit_hook(&dir);
        assert!(!not_repo.is_git_repo);

        assert!(Command::new("git").arg("init").current_dir(&dir).status().unwrap().success());
        let before = check_pre_commit_hook(&dir);
        assert!(before.is_git_repo);
        assert!(!before.hook_installed);

        let installed_path = install_pre_commit_hook(&dir, false).unwrap();
        assert!(installed_path.exists());

        let after = check_pre_commit_hook(&dir);
        assert!(after.is_git_repo);
        assert!(after.hook_installed);
        assert!(after.hook_is_leakshield);

        // Without force, second install fails
        assert!(install_pre_commit_hook(&dir, false).is_err());
        // With force, second install succeeds
        assert!(install_pre_commit_hook(&dir, true).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
