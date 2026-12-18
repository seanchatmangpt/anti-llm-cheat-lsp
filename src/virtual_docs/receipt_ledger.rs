use std::fs;

use serde_json::Value;

pub fn generate_ledger_markdown(receipts_dir: &str) -> String {
    let mut out = String::new();
    out.push_str("# Receipt Ledger\n\n");
    out.push_str("| Receipt Path | Digest Algorithm | Digest | Boundary | Checkpoint | Raw Command | Status |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- |\n");

    if let Ok(entries) = fs::read_dir(receipts_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string_lossy().into_owned());
                match fs::read_to_string(&path) {
                    Ok(content) => match serde_json::from_str::<Value>(&content) {
                        Ok(val) => {
                            let digest =
                                val.get("digest").and_then(|d| d.as_str()).unwrap_or("unknown");
                            let alg = val
                                .get("digest_algorithm")
                                .and_then(|d| d.as_str())
                                .unwrap_or("unknown");
                            let boundary =
                                val.get("boundary").and_then(|d| d.as_str()).unwrap_or("unknown");
                            let checkpoint =
                                val.get("checkpoint").and_then(|d| d.as_str()).unwrap_or("unknown");
                            let cmd =
                                val.get("raw_command").and_then(|d| d.as_str()).unwrap_or("unknown");
                            let status =
                                val.get("status").and_then(|d| d.as_str()).unwrap_or("UNKNOWN");

                            out.push_str(&format!(
                                "| {} | {} | {} | {} | {} | {} | {} |\n",
                                name, alg, digest, boundary, checkpoint, cmd, status
                            ));
                        }
                        Err(_) => {
                            out.push_str(&format!(
                                "| {} | unknown | unknown | unknown | unknown | unknown | INVALID_JSON |\n",
                                name
                            ));
                        }
                    },
                    Err(_) => {
                        out.push_str(&format!(
                            "| {} | unknown | unknown | unknown | unknown | unknown | UNREADABLE |\n",
                            name
                        ));
                    }
                }
            }
        }
    }
    out
}
