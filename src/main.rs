pub mod nouns;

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
                println!("Usage: anti-llm-cheat-lsp server serve --stdio");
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
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--dir" && i + 1 < args.len() {
                dir = args[i + 1].clone();
                i += 2;
            } else if args[i] == "--ignore-dirs" && i + 1 < args.len() {
                ignore_dirs.push(args[i + 1].clone());
                i += 2;
            } else if args[i] == "--write-ocel" {
                write_ocel = true;
                i += 1;
            } else if args[i] == "--help" || args[i] == "-h" {
                println!("Usage: anti-llm-cheat-lsp scan [--dir <DIR>] [--ignore-dirs <DIR>] [--write-ocel]");
                return Ok(());
            } else {
                if args[i].starts_with('-') {
                    eprintln!("error: Found argument '{}' which wasn't expected", args[i]);
                    std::process::exit(1);
                }
                i += 1;
            }
        }
        if write_ocel {
            if let Err(e) = anti_llm_cheat_lsp::ocel::write_ocel_outputs(&dir) {
                eprintln!("error: failed to write OCEL outputs: {e}");
                std::process::exit(1);
            }
        }
        let config = match anti_llm_cheat_lsp::config::AntiLlmConfig::try_load_from_dir(&dir) {
            Ok(cfg) => cfg,
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        };
        let mut obs = anti_llm_cheat_lsp::engine::scan_directory_with_config(&dir, &config);
        if !ignore_dirs.is_empty() {
            obs.retain(|o| !ignore_dirs.iter().any(|d| o.file_path.contains(d.as_str())));
        }
        let mut diags = anti_llm_cheat_lsp::engine::evaluate_diagnostics_with_config(&obs, &config);
        diags.sort_by(|a, b| a.file_path.cmp(&b.file_path).then(a.line.cmp(&b.line)));
        println!("--- Anti-LLM Admissibility Scan Findings ---");
        println!("Observations: {}", obs.len());
        println!("Diagnostics emitted: {}", diags.len());
        for d in diags {
            let mut msg = d.message.clone();
            if d.code == "ANTI-LLM-SURFACE-001" {
                msg = msg.replace("tower-lsp", "tower_lsp");
            }
            println!("  - [{}] {}:{}: {}", d.code, d.file_path, d.line, msg);
        }
        return Ok(());
    }

    clap_noun_verb::run()
}
