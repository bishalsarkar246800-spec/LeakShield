use regex::Regex;
use serde::Serialize;

/// A compiled secret detection rule.
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub regex: Regex,
    /// If true, capture group 1 holds the secret value to mask.
    pub use_capture_group: bool,
}

/// Serializable metadata for a detection rule.
#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
}

const RULE_SPECS: &[(&str, &str, &str, &str, &str, bool)] = &[
    (
        "private-key-header",
        "Private Key Header",
        "critical",
        "Detects PEM-encoded RSA, EC, DSA, OpenSSH, and PGP private key headers.",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
        false,
    ),
    (
        "aws-access-key-id",
        "AWS Access Key ID",
        "high",
        "Detects IAM and STS AWS Access Key IDs starting with AKIA or ASIA.",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        false,
    ),
    (
        "github-pat",
        "GitHub Personal Access Token",
        "high",
        "Detects classic (ghp_) and fine-grained (github_pat_) GitHub tokens.",
        r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b",
        false,
    ),
    (
        "openai-api-key",
        "OpenAI API Key",
        "high",
        "Detects OpenAI user, project (sk-proj-), and service account API keys.",
        r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b",
        false,
    ),
    (
        "generic-secret-assignment",
        "Hardcoded Password / API Key",
        "medium",
        "Detects quoted password, api_key, secret_key, and access_token assignments.",
        r#"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[:=]\s*["']([^"'\s]{8,})["']"#,
        true,
    ),
];

/// Returns metadata for all built-in detection rules.
pub fn rule_catalog() -> Vec<RuleInfo> {
    RULE_SPECS
        .iter()
        .map(|&(id, name, severity, description, _, _)| RuleInfo {
            id,
            name,
            severity,
            description,
        })
        .collect()
}

/// Returns the built-in set of compiled secret detection rules.
pub fn default_rules() -> Vec<Rule> {
    RULE_SPECS
        .iter()
        .map(|&(id, name, severity, _, pattern, use_capture_group)| Rule {
            id,
            name,
            severity,
            regex: Regex::new(pattern).expect("built-in regex pattern must be valid"),
            use_capture_group,
        })
        .collect()
}

/// Masks a secret so plaintext is never exposed in CLI or UI output.
pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let len = chars.len();
    if len <= 8 {
        return "********".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[len - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aws_access_key() {
        let rules = default_rules();
        let aws = rules.iter().find(|r| r.id == "aws-access-key-id").unwrap();
        let sample = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        assert!(aws.regex.is_match(&sample));
        assert!(!aws.regex.is_match("AKIA1234"));
    }

    #[test]
    fn detects_github_pat() {
        let rules = default_rules();
        let gh = rules.iter().find(|r| r.id == "github-pat").unwrap();
        let sample = format!("ghp_{}", "a".repeat(36));
        assert!(gh.regex.is_match(&sample));
        assert!(!gh.regex.is_match("ghp_short"));
    }

    #[test]
    fn detects_openai_api_key() {
        let rules = default_rules();
        let openai = rules.iter().find(|r| r.id == "openai-api-key").unwrap();
        let sample = format!("sk-proj-{}", "AbCd1234EfGh5678IjKl90");
        assert!(openai.regex.is_match(&sample));
        assert!(!openai.regex.is_match("sk-short"));
    }

    #[test]
    fn detects_private_key_header() {
        let rules = default_rules();
        let pk = rules.iter().find(|r| r.id == "private-key-header").unwrap();
        let sample = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        assert!(pk.regex.is_match(&sample));
    }

    #[test]
    fn detects_generic_password_and_api_key() {
        let rules = default_rules();
        let generic_rule = rules
            .iter()
            .find(|r| r.id == "generic-secret-assignment")
            .unwrap();
        let line = ["const api_", "key = \"super_secret_value_123\";"].concat();
        let caps = generic_rule.regex.captures(&line).unwrap();
        assert_eq!(&caps[1], "super_secret_value_123");
    }

    #[test]
    fn masks_secrets_safely() {
        assert_eq!(mask_secret("short"), "********");
        assert_eq!(mask_secret("12345678"), "********");
        let sample = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        assert_eq!(mask_secret(&sample), "AKIA****MPLE");
    }
}
