pub mod nouns;

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn write_stdout_line(out: &mut impl Write, line: &str) -> bool {
    match writeln!(out, "{line}") {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => false,
        Err(e) => {
            eprintln!("error: failed writing stdout: {e}");
            std::process::exit(2);
        }
    }
}

fn collect_changed_files(dir: &str) -> Result<Vec<PathBuf>, String> {
    let mut set = BTreeSet::new();
    let cmds: &[&[&str]] = &[
        &["diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    ];
    for git_args in cmds {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(*git_args)
            .output()
            .map_err(|e| format!("failed to run git {}: {e}", git_args.join(" ")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "git {} failed (status {}): {}",
                git_args.join(" "),
                output.status,
                stderr.trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(dir).join(trimmed);
            set.insert(p);
        }
    }
    Ok(set.into_iter().collect())
}

#[tokio::main]
async fn main() -> clap_noun_verb::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    // Run `server serve --stdio` directly on the active Tokio runtime to avoid
    // `Handle::current().block_on()` panicking inside `src/nouns/server.rs`.
    if args.len() > 2 && args[1] == "server" && args[2] == "serve" {
        let mut stdio = false;
        for arg in &args[3..] {
            if arg == "--stdio" {
                stdio = true;
            } else if arg == "--help" || arg == "-h" {
                let mut out = io::stdout().lock();
                let _ = write_stdout_line(&mut out, "Usage: anti-llm-cheat-lsp server serve --stdio");
                return Ok(());
            } else if arg.starts_with('-') {
                eprintln!("error: Found argument '{arg}' which wasn't expected");
                std::process::exit(1);
            }
        }
        if !stdio {
            eprintln!("Error: --stdio flag is required for LSP serve");
            std::process::exit(1);
        }
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();
        let (service, socket) =
            lsp_max::LspService::new(anti_llm_cheat_lsp::server::AntiLlmServer::new);
        let _ = lsp_max::Server::new(stdin, stdout, socket).serve(service).await;
        return Ok(());
    }
    if args.len() > 1 && args[1] == "scan" {
        let mut dir = ".".to_string();
        let mut ignore_dirs = Vec::new();
        let mut write_ocel = false;
        let mut files: Vec<PathBuf> = Vec::new();
        let mut changed_only = false;
        let mut json_output = false;
        let mut blocking_only = false;
        let mut exit_code = false;
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--dir" && i + 1 < args.len() {
                dir = args[i + 1].clone();
                i += 2;
            } else if args[i] == "--ignore-dirs" && i + 1 < args.len() {
                ignore_dirs.push(args[i + 1].clone());
                i += 2;
            } else if args[i] == "--file" && i + 1 < args.len() {
                files.push(PathBuf::from(&args[i + 1]));
                i += 2;
            } else if args[i] == "--changed-only" {
                changed_only = true;
                i += 1;
            } else if args[i] == "--json" {
                json_output = true;
                i += 1;
            } else if args[i] == "--blocking-only" {
                blocking_only = true;
                i += 1;
            } else if args[i] == "--exit-code" {
                exit_code = true;
                i += 1;
            } else if args[i] == "--write-ocel" {
                write_ocel = true;
                i += 1;
            } else if args[i] == "--help" || args[i] == "-h" {
                let mut out = io::stdout().lock();
                let _ = write_stdout_line(
                    &mut out,
                    "Usage: anti-llm-cheat-lsp scan [--dir <DIR>] [--file <PATH>] [--changed-only] [--ignore-dirs <DIR>] [--json] [--blocking-only] [--exit-code] [--write-ocel]",
                );
                return Ok(());
            } else {
                if args[i].starts_with('-') {
                    eprintln!("error: Found argument '{}' which wasn't expected", args[i]);
                    std::process::exit(if exit_code { 2 } else { 1 });
                }
                i += 1;
            }
        }
        let err_exit = if exit_code { 2 } else { 1 };
        if write_ocel {
            if let Err(e) = anti_llm_cheat_lsp::ocel::write_ocel_outputs(&dir) {
                eprintln!("error: failed to write OCEL outputs: {e}");
                std::process::exit(err_exit);
            }
        }
        let config = match anti_llm_cheat_lsp::config::AntiLlmConfig::try_load_from_dir(&dir) {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(err_exit);
            }
        };

        let mut obs = if !files.is_empty() || changed_only {
            let mut target_files = files;
            if changed_only {
                match collect_changed_files(&dir) {
                    Ok(changed) => target_files.extend(changed),
                    Err(err) => {
                        eprintln!("error: {err}");
                        std::process::exit(err_exit);
                    }
                }
            }
            for f in &target_files {
                if !f.exists() && !changed_only {
                    eprintln!("error: file not found: {}", f.display());
                    std::process::exit(err_exit);
                }
            }
            anti_llm_cheat_lsp::engine::scan_files_with_config(&target_files, &config)
        } else {
            anti_llm_cheat_lsp::engine::scan_directory_with_config(&dir, &config)
        };

        if !ignore_dirs.is_empty() {
            obs.retain(|o| !ignore_dirs.iter().any(|d| o.file_path.contains(d.as_str())));
        }
        let mut diags = anti_llm_cheat_lsp::engine::evaluate_diagnostics_with_config(&obs, &config);
        if blocking_only {
            diags.retain(|d| d.blocking);
        }
        diags.sort_by(|a, b| a.file_path.cmp(&b.file_path).then(a.line.cmp(&b.line)));

        let has_blocking = diags.iter().any(|d| d.blocking);
        let has_config_error = diags.iter().any(|d| d.code == "ANTI-LLM-CONFIG-001");

        let mut out = io::stdout().lock();
        if json_output {
            match serde_json::to_string(&diags) {
                Ok(json) => {
                    let _ = write_stdout_line(&mut out, &json);
                }
                Err(e) => {
                    eprintln!("error: failed to serialize diagnostics JSON: {e}");
                    std::process::exit(err_exit);
                }
            }
        } else if write_stdout_line(&mut out, "--- Anti-LLM Admissibility Scan Findings ---")
            && write_stdout_line(&mut out, &format!("Observations: {}", obs.len()))
            && write_stdout_line(&mut out, &format!("Diagnostics emitted: {}", diags.len()))
        {
            for d in &diags {
                let mut msg = d.message.clone();
                if d.code == "ANTI-LLM-SURFACE-001" {
                    msg = msg.replace("tower-lsp", "tower_lsp");
                }
                if !write_stdout_line(
                    &mut out,
                    &format!("  - [{}] {}:{}: {}", d.code, d.file_path, d.line, msg),
                ) {
                    break;
                }
            }
        }

        if has_config_error {
            std::process::exit(1);
        }
        if exit_code {
            std::process::exit(if has_blocking { 1 } else { 0 });
        }
        return Ok(());
    }

    clap_noun_verb::run()
}
