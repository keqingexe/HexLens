use crate::analyzer::*;
use crate::types::*;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize)]
pub struct AnalyzeRequest {
    pub path: String,
}

#[tauri::command]
pub async fn analyze_file(path: String) -> Result<AnalysisReport, String> {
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
        name: name.clone(),
        size,
        extension: extension.clone(),
    };

    // Run all analyses
    let magic = detect_file_kind(&data, &extension);
    let hashes = compute_hashes(&data);
    let entropy = compute_entropy(&data);
    let iocs = extract_iocs(&data);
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

    // Extract strings (min 6 chars for less noise)
    let strings = extract_strings(&data, 6);

    let risk = compute_risk(&magic, &entropy, &iocs, &polyglot, &macros);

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
        analysis_duration_ms: duration_ms,
        timestamp,
    })
}

#[tauri::command]
pub async fn get_file_strings(path: String, min_len: usize) -> Result<Vec<StringEntry>, String> {
    let data = std::fs::read(&path).map_err(|e| format!("Cannot read file: {}", e))?;
    Ok(extract_strings(&data, min_len.max(4)))
}

#[tauri::command]
pub async fn export_json_report(report: AnalysisReport) -> Result<String, String> {
    serde_json::to_string_pretty(&report)
        .map_err(|e| format!("Serialization error: {}", e))
}
