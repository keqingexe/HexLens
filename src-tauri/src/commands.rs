use crate::analyzer::*;
use crate::types::*;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize)]
pub struct AnalyzeRequest {
    pub path: String,
}

#[tauri::command]
pub async fn analyze_file(path: String) -> Result<AnalysisReport, String> {
    tauri::async_runtime::spawn_blocking(move || analyze_file_sync(path))
        .await
        .map_err(|e| format!("Analysis worker panicked: {}", e))?
}

fn analyze_file_sync(path: String) -> Result<AnalysisReport, String> {
    let start = std::time::Instant::now();

    // Read file as read-only byte buffer
    let data = std::fs::read(&path).map_err(|e| format!("Cannot read file: {}", e))?;

    let file_path = std::path::Path::new(&path);
    let name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let extension = file_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_string();
    let size = data.len() as u64;

    let file_info = FileInfo {
        path: path.clone(),
        name,
        size,
        extension: extension.clone(),
    };

    let magic = detect_file_kind(&data, &extension);

    // Run CPU-intensive stages in parallel across cores
    let ((hashes, entropy), ((iocs, strings), (polyglot, macros, elf_info, pe_info))) =
        rayon::join(
            || rayon::join(|| compute_hashes(&data), || compute_entropy(&data)),
            || {
                rayon::join(
                    || rayon::join(|| extract_iocs(&data, &magic.detected_kind), || extract_strings(&data, 6)),
                    || {
                        let polyglot = check_polyglot(&data, &magic.detected_kind);
                        let macros = check_macros(&data, &magic.detected_kind);
                        let elf_info = match magic.detected_kind {
                            FileKind::Elf | FileKind::SharedLib => parse_elf(&data),
                            _ => None,
                        };
                        let pe_info = match magic.detected_kind {
                            FileKind::Pe => parse_pe(&data),
                            _ => None,
                        };
                        (polyglot, macros, elf_info, pe_info)
                    },
                )
            },
        );

    let risk = compute_risk(&magic, &entropy, &iocs, &polyglot, &macros, pe_info.as_ref());
    let header_bytes = data[..data.len().min(256)].to_vec();
    let byte_histogram = compute_byte_histogram(&data);
    let format_notes = collect_format_notes(
        &magic,
        pe_info.as_ref(),
        elf_info.as_ref(),
        &polyglot,
        &macros,
    );
    let duration_ms = start.elapsed().as_millis() as u64;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_default();

    Ok(AnalysisReport {
        file_info,
        magic,
        hashes,
        entropy,
        iocs,
        polyglot,
        macros,
        elf_info,
        pe_info,
        strings,
        risk,
        header_bytes,
        byte_histogram,
        format_notes,
        analysis_duration_ms: duration_ms,
        timestamp,
    })
}

#[tauri::command]
pub fn get_system_locale() -> String {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                let code = trimmed
                    .split(['_', '-', '.', ':'])
                    .next()
                    .unwrap_or("en")
                    .to_lowercase();
                if matches!(
                    code.as_str(),
                    "tr" | "en" | "de" | "ru" | "pt" | "es" | "fr" | "ja" | "ko" | "zh"
                ) {
                    return code;
                }
            }
        }
    }
    "en".to_string()
}

#[tauri::command]
pub async fn get_file_strings(path: String, min_len: usize) -> Result<Vec<StringEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let data = std::fs::read(&path).map_err(|e| format!("Cannot read file: {}", e))?;
        Ok(extract_strings(&data, min_len.max(4)))
    })
    .await
    .map_err(|e| format!("Worker error: {}", e))?
}

#[tauri::command]
pub async fn export_json_report(report: AnalysisReport) -> Result<String, String> {
    serde_json::to_string_pretty(&report)
        .map_err(|e| format!("Serialization error: {}", e))
}
