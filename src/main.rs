pub mod nouns;

#[tokio::main]
async fn main() -> clap_noun_verb::Result<()> {
    let args: Vec<String> = std::env::args().collect();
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
        let mut obs = anti_llm_cheat_lsp::engine::scan_directory(&dir);
        obs.retain(|o| !o.file_path.contains("ocel/"));
        if !ignore_dirs.is_empty() {
            obs.retain(|o| !ignore_dirs.iter().any(|d| o.file_path.contains(d.as_str())));
        }
        let config = anti_llm_cheat_lsp::config::AntiLlmConfig::load_from_dir(&dir);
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
