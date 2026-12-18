use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use leakshield::{default_rules, install_pre_commit_hook, scan_path, scan_staged};

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Parser)]
#[command(
    name = "leakshield",
    version,
    about = "Ultra-fast, local-first pre-commit secret and API key scanner"
)]
struct Cli {
    /// Path to scan (defaults to current directory)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Scan only files staged for commit in Git (reads staged index blobs)
    #[arg(long)]
    staged: bool,

    /// Output format (text or json)
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Install the Git pre-commit hook to run `leakshield --staged` automatically
    Init {
        /// Overwrite an existing pre-commit hook
        #[arg(long)]
        force: bool,
    },
}

fn display_path(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Some(Commands::Init { force }) = cli.command {
        return match install_pre_commit_hook(&cli.path, force) {
            Ok(hook_path) => {
                println!(
                    "{} Installed pre-commit hook at {}",
                    "✓".green().bold(),
                    hook_path.display().to_string().cyan()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{} {}", "Error:".red().bold(), err);
                ExitCode::from(1)
            }
        };
    }

    let rules = default_rules();
    let result = if cli.staged {
        scan_staged(&cli.path, &rules)
    } else {
        scan_path(&cli.path, &rules)
    };

    let result = match result {
        Ok(res) => res,
        Err(err) => {
            eprintln!("{} {}", "Error:".red().bold(), err);
            return ExitCode::from(1);
        }
    };

    if cli.format == OutputFormat::Json {
        match serde_json::to_string_pretty(&result) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("{} failed to serialize JSON: {}", "Error:".red().bold(), err);
                return ExitCode::from(1);
            }
        }
        return if result.findings.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let cwd = env::current_dir().unwrap_or_else(|_| cli.path.clone());

    if result.findings.is_empty() {
        println!(
            "{} No secrets found ({} files scanned in {} ms)",
            "✓".green().bold(),
            result.files_scanned.to_string().bold(),
            result.duration_ms
        );
        return ExitCode::SUCCESS;
    }

    println!(
        "{} Found {} potential secret(s):\n",
        "✗".red().bold(),
        result.findings.len().to_string().red().bold()
    );

    for finding in &result.findings {
        let rel = display_path(&finding.path, &cwd);
        println!(
            "  {}  {}  {}",
            format!("{}:{}", rel, finding.line).cyan().bold(),
            format!("[{}]", finding.rule_name).yellow().bold(),
            finding.masked_preview.red()
        );
    }

    println!(
        "\n{} Scanned {} files in {} ms",
        "Summary:".bold(),
        result.files_scanned,
        result.duration_ms
    );

    ExitCode::from(1)
}
