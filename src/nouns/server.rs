use clap_noun_verb::Result;
use clap_noun_verb_macros::verb;

fn run_stdio_lsp_blocking() {
    let run_server = || async {
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();
        let (service, socket) =
            lsp_max::LspService::new(anti_llm_cheat_lsp::server::AntiLlmServer::new);
        let _ = lsp_max::Server::new(stdin, stdout, socket).serve(service).await;
    };
    let build_and_run = move || match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(run_server()),
        Err(e) => {
            eprintln!("Error: failed to build tokio runtime for LSP serve: {e}");
            std::process::exit(1);
        }
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        // Avoid panicking with "Cannot start a runtime from within a runtime"
        // if invoked directly inside #[tokio::main].
        let handle = std::thread::spawn(build_and_run);
        if handle.join().is_err() {
            eprintln!("Error: LSP serve thread panicked");
            std::process::exit(1);
        }
    } else {
        build_and_run();
    }
}

/// Start the LSP server over stdio
#[verb]
pub fn serve(stdio: bool) -> Result<()> {
    if stdio {
        run_stdio_lsp_blocking();
    } else {
        eprintln!("Error: --stdio flag is required for LSP serve");
        std::process::exit(1);
    }
    Ok(())
}

/// Run a raw scan on the workspace directory (read-only unless `--write-ocel` is set).
#[verb]
pub fn scan(dir: String, write_ocel: bool) -> Result<()> {
    // Determine the target directory (defaulting to current directory if not provided)
    let target_dir = if dir.is_empty() { ".".to_string() } else { dir };

    if write_ocel {
        if let Err(e) = anti_llm_cheat_lsp::ocel::write_ocel_outputs(&target_dir) {
            eprintln!("error: failed to write OCEL outputs: {e}");
            std::process::exit(1);
        }
    }
    let obs = anti_llm_cheat_lsp::engine::scan_directory(&target_dir);
    let config = anti_llm_cheat_lsp::config::AntiLlmConfig::load_from_dir(&target_dir);
    let mut diags = anti_llm_cheat_lsp::engine::evaluate_diagnostics_with_config(&obs, &config);
    diags.sort_by(|a, b| a.file_path.cmp(&b.file_path).then(a.line.cmp(&b.line)));

    println!("--- Anti-LLM Admissibility Scan Findings ---");
    println!("Observations: {}", obs.len());
    println!("Diagnostics emitted: {}", diags.len());
    for d in diags {
        println!("  - [{}] {}:{}: {}", d.code, d.file_path, d.line, d.message);
    }
    Ok(())
}
