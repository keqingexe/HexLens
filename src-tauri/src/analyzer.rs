use crate::types::*;
use anyhow::{anyhow, Result};
use md5::Md5;
use once_cell::sync::Lazy;
use regex::Regex;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;

// ─── Regex patterns compiled once ────────────────────────────────────────────

static RE_IPV4: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
        .unwrap()
});

static RE_URL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"https?://[^\s<>\"'\x00-\x1f]{4,200}").unwrap()
});

static RE_DOMAIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|de|uk|fr|jp|kr|br|info|biz|xyz|top|site|online|club|shop|app|dev|gov|edu|mil|co)\b").unwrap()
});

static RE_BASE64: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:[A-Za-z0-9+/]{4}){16,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?").unwrap()
});

static DANGEROUS_PATTERNS: Lazy<Vec<(&'static str, Severity)>> = Lazy::new(|| {
    vec![
        // Shell/Script
        ("curl | sh", Severity::Critical),
        ("curl|sh", Severity::Critical),
        ("wget | sh", Severity::Critical),
        ("wget|sh", Severity::Critical),
        ("bash -i", Severity::Critical),
        ("bash -c", Severity::High),
        ("/dev/tcp/", Severity::Critical),
        ("/dev/udp/", Severity::Critical),
        ("base64 -d", Severity::High),
        ("base64 --decode", Severity::High),
        ("eval $(", Severity::Critical),
        ("eval `", Severity::Critical),
        ("$(curl", Severity::Critical),
        ("$(wget", Severity::Critical),
        ("chmod +x", Severity::Medium),
        ("chmod 777", Severity::High),
        ("rm -rf /", Severity::Critical),
        ("dd if=", Severity::Medium),
        // Python
        ("eval(", Severity::High),
        ("exec(", Severity::High),
        ("__import__", Severity::High),
        ("os.system(", Severity::High),
        ("subprocess.Popen(", Severity::Medium),
        ("subprocess.call(", Severity::Medium),
        // PowerShell
        ("Invoke-Expression", Severity::Critical),
        ("IEX(", Severity::Critical),
        ("IEX (", Severity::Critical),
        ("DownloadString(", Severity::High),
        ("DownloadFile(", Severity::High),
        ("Net.WebClient", Severity::Medium),
        ("Hidden", Severity::Medium),
        ("bypass", Severity::Medium),
        // JS
        ("document.write(", Severity::Medium),
        ("unescape(", Severity::High),
        ("fromCharCode(", Severity::High),
        // Windows API (PE)
        ("VirtualAlloc", Severity::High),
        ("VirtualProtect", Severity::High),
        ("WriteProcessMemory", Severity::Critical),
        ("CreateRemoteThread", Severity::Critical),
        ("ptrace", Severity::High),
        ("mmap", Severity::Low),
        ("LoadLibrary", Severity::Medium),
        ("GetProcAddress", Severity::Medium),
        ("ShellExecute", Severity::High),
        ("WinExec", Severity::High),
        ("CreateProcess", Severity::High),
        // Network
        ("connect(", Severity::Low),
        ("socket(", Severity::Low),
        ("bind(", Severity::Low),
        ("WSAStartup", Severity::Medium),
        // PHP
        ("system(", Severity::High),
        ("passthru(", Severity::High),
        ("shell_exec(", Severity::High),
        ("popen(", Severity::High),
        ("proc_open(", Severity::High),
    ]
});

// ─── Magic bytes detection ────────────────────────────────────────────────────

pub fn detect_file_kind(data: &[u8], extension: &str) -> MagicResult {
    let magic_bytes_hex = data
        .iter()
        .take(16)
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ");

    let detected_kind = detect_kind_from_bytes(data);
    let declared_kind = extension_to_kind(extension);

    let mismatch = !kinds_compatible(&detected_kind, &declared_kind)
        && declared_kind != FileKind::Unknown
        && detected_kind != FileKind::Unknown;

    let mismatch_detail = if mismatch {
        Some(format!(
            "Extension declares {:?} but magic bytes indicate {:?}",
            declared_kind, detected_kind
        ))
    } else {
        None
    };

    MagicResult {
        detected_kind,
        declared_extension: extension.to_string(),
        mismatch,
        mismatch_detail,
        magic_bytes_hex,
    }
}

fn detect_kind_from_bytes(data: &[u8]) -> FileKind {
    if data.len() < 4 {
        return FileKind::Unknown;
    }

    // ELF
    if data.starts_with(b"\x7fELF") {
        // Check if shared library
        if data.len() > 17 && data[16] == 3 {
            return FileKind::SharedLib;
        }
        return FileKind::Elf;
    }

    // PE (Windows)
    if data.starts_with(b"MZ") {
        return FileKind::Pe;
    }

    // PDF
    if data.starts_with(b"%PDF") {
        return FileKind::Pdf;
    }

    // ZIP family (docx/xlsx/pptx/AppImage/deb/jar all use ZIP)
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return detect_zip_subtype(data);
    }

    // RAR
    if data.starts_with(b"Rar!") {
        return FileKind::Rar;
    }

    // 7z
    if data.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return FileKind::SevenZip;
    }

    // GZip / tar.gz
    if data.starts_with(b"\x1f\x8b") {
        return FileKind::TarGz;
    }

    // JPEG
    if data.starts_with(b"\xff\xd8\xff") {
        return FileKind::Jpeg;
    }

    // PNG
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return FileKind::Png;
    }

    // GIF
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return FileKind::Gif;
    }

    // WebP
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return FileKind::Webp;
    }

    // OLE2 (old Office: .doc, .xls, .ppt)
    if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return FileKind::MsOfficeOld;
    }

    // RTF
    if data.starts_with(b"{\\rtf") {
        return FileKind::Rtf;
    }

    // RPM
    if data.starts_with(b"\xed\xab\xee\xdb") {
        return FileKind::Rpm;
    }

    // Detect script types from text content
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(512)]) {
        let first_line = text.lines().next().unwrap_or("").trim();
        if first_line.contains("#!/bin/bash")
            || first_line.contains("#!/bin/sh")
            || first_line.contains("#!/usr/bin/env bash")
        {
            return FileKind::ShellScript;
        }
        if first_line.contains("#!/usr/bin/env python")
            || first_line.contains("#!/usr/bin/python")
        {
            return FileKind::Python;
        }
        if first_line.contains("#!/usr/bin/env perl")
            || first_line.contains("#!/usr/bin/perl")
        {
            return FileKind::Perl;
        }
        if first_line.starts_with("<?php") || text.contains("<?php") {
            return FileKind::Php;
        }
    }

    FileKind::Unknown
}

fn detect_zip_subtype(data: &[u8]) -> FileKind {
    // Try to read central directory for file names
    if let Ok(text) = std::str::from_utf8(data) {
        if text.contains("word/") || text.contains("[Content_Types].xml") && text.contains("word")
        {
            return FileKind::MsOfficeNew;
        }
        if text.contains("xl/") {
            return FileKind::MsOfficeNew;
        }
        if text.contains("ppt/") {
            return FileKind::MsOfficeNew;
        }
        if text.contains("content.opf") || text.contains("mimetype") {
            return FileKind::Odt;
        }
    }

    // Check for AppImage magic (ISO 9660 at offset)
    if data.len() > 8 && data[8] == 0x41 && data[9] == 0x49 {
        return FileKind::AppImage;
    }

    // Deb check: look for debian-binary in zip
    if data.windows(13).any(|w| w == b"debian-binary") {
        return FileKind::Deb;
    }

    FileKind::Zip
}

fn extension_to_kind(ext: &str) -> FileKind {
    match ext.to_lowercase().trim_start_matches('.') {
        "elf" => FileKind::Elf,
        "exe" | "dll" | "sys" | "ocx" | "scr" => FileKind::Pe,
        "appimage" => FileKind::AppImage,
        "deb" => FileKind::Deb,
        "rpm" => FileKind::Rpm,
        "so" => FileKind::SharedLib,
        "pdf" => FileKind::Pdf,
        "doc" | "xls" | "ppt" => FileKind::MsOfficeOld,
        "docx" | "xlsx" | "pptx" => FileKind::MsOfficeNew,
        "rtf" => FileKind::Rtf,
        "odt" | "ods" | "odp" => FileKind::Odt,
        "sh" | "bash" => FileKind::ShellScript,
        "py" => FileKind::Python,
        "ps1" => FileKind::PowerShell,
        "js" | "mjs" => FileKind::JavaScript,
        "bat" | "cmd" => FileKind::BatchFile,
        "vbs" => FileKind::Vbs,
        "php" => FileKind::Php,
        "pl" => FileKind::Perl,
        "zip" | "jar" => FileKind::Zip,
        "rar" => FileKind::Rar,
        "7z" => FileKind::SevenZip,
        "gz" | "tgz" | "tar" => FileKind::TarGz,
        "jpg" | "jpeg" => FileKind::Jpeg,
        "png" => FileKind::Png,
        "gif" => FileKind::Gif,
        "webp" => FileKind::Webp,
        _ => FileKind::Unknown,
    }
}

fn kinds_compatible(a: &FileKind, b: &FileKind) -> bool {
    if a == b {
        return true;
    }
    // Compatible pairs
    matches!(
        (a, b),
        (FileKind::Elf, FileKind::SharedLib)
            | (FileKind::SharedLib, FileKind::Elf)
            | (FileKind::Zip, FileKind::Deb)
            | (FileKind::Zip, FileKind::AppImage)
            | (FileKind::Zip, FileKind::MsOfficeNew)
            | (FileKind::Zip, FileKind::Odt)
            | (FileKind::MsOfficeNew, FileKind::Zip)
            | (FileKind::Deb, FileKind::Zip)
            | (FileKind::AppImage, FileKind::Zip)
            | (FileKind::Odt, FileKind::Zip)
            | (FileKind::Jpeg, FileKind::Jpeg)
            | (FileKind::Pe, FileKind::Pe)
    )
}

// ─── Hash computation ─────────────────────────────────────────────────────────

pub fn compute_hashes(data: &[u8]) -> HashResult {
    let md5 = hex::encode(Md5::digest(data));
    let sha1 = hex::encode(Sha1::digest(data));
    let sha256 = hex::encode(Sha256::digest(data));
    HashResult { md5, sha1, sha256 }
}

// ─── Shannon entropy ──────────────────────────────────────────────────────────

pub fn compute_entropy(data: &[u8]) -> EntropyResult {
    let overall = shannon_entropy(data);
    let block_size = 4096usize;
    let mut blocks = Vec::new();
    let mut offset = 0u64;

    for chunk in data.chunks(block_size) {
        blocks.push(EntropyBlock {
            offset,
            entropy: shannon_entropy(chunk),
        });
        offset += chunk.len() as u64;
    }

    EntropyResult {
        overall,
        blocks,
        is_packed: overall > 7.0,
        is_encrypted: overall > 7.5,
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

// ─── IOC extraction ───────────────────────────────────────────────────────────

pub fn extract_iocs(data: &[u8]) -> Vec<IocEntry> {
    let mut results: Vec<IocEntry> = Vec::new();
    let text = String::from_utf8_lossy(data);

    // IPv4
    for m in RE_IPV4.find_iter(&text) {
        let val = m.as_str().to_string();
        // Skip loopback and private
        let severity = if val.starts_with("127.") || val.starts_with("0.") {
            Severity::Info
        } else if val.starts_with("192.168.")
            || val.starts_with("10.")
            || val.starts_with("172.")
        {
            Severity::Low
        } else {
            Severity::Medium
        };
        results.push(IocEntry {
            kind: IocKind::Ipv4,
            value: val,
            context: None,
            offset: Some(m.start() as u64),
            severity,
        });
    }

    // URLs (high priority)
    for m in RE_URL.find_iter(&text) {
        results.push(IocEntry {
            kind: IocKind::Url,
            value: m.as_str().to_string(),
            context: None,
            offset: Some(m.start() as u64),
            severity: Severity::Medium,
        });
    }

    // Domains
    for m in RE_DOMAIN.find_iter(&text) {
        let val = m.as_str();
        // Skip common safe domains
        if val.ends_with("microsoft.com")
            || val.ends_with("apple.com")
            || val.ends_with("google.com")
            || val.ends_with("gnu.org")
        {
            continue;
        }
        results.push(IocEntry {
            kind: IocKind::Domain,
            value: val.to_string(),
            context: None,
            offset: Some(m.start() as u64),
            severity: Severity::Low,
        });
    }

    // Base64 blobs
    for m in RE_BASE64.find_iter(&text) {
        let val = m.as_str();
        if val.len() >= 64 {
            results.push(IocEntry {
                kind: IocKind::Base64Blob,
                value: format!("{}…[{}b]", &val[..32], val.len()),
                context: Some(val[..val.len().min(128)].to_string()),
                offset: Some(m.start() as u64),
                severity: Severity::High,
            });
        }
    }

    // Dangerous API/command patterns
    for (pattern, severity) in DANGEROUS_PATTERNS.iter() {
        if let Some(pos) = text.find(pattern) {
            let start = pos.saturating_sub(20);
            let end = (pos + pattern.len() + 40).min(text.len());
            let context = text[start..end].replace('\n', " ").replace('\r', "");
            results.push(IocEntry {
                kind: IocKind::DangerousCall,
                value: pattern.to_string(),
                context: Some(context),
                offset: Some(pos as u64),
                severity: severity.clone(),
            });
        }
    }

    // Deduplicate by value
    results.sort_by(|a, b| a.value.cmp(&b.value));
    results.dedup_by(|a, b| a.value == b.value && a.kind == b.kind);
    results
}

// ─── Polyglot / trailing data ─────────────────────────────────────────────────

pub fn check_polyglot(data: &[u8], kind: &FileKind) -> PolyglotResult {
    let (trailing_start, trailing_bytes) = match kind {
        FileKind::Jpeg => find_jpeg_eoi(data),
        FileKind::Png => find_png_iend(data),
        FileKind::Gif => find_gif_trailer(data),
        _ => (data.len(), 0),
    };

    let (trailing_data_detected, trailing_kind) = if trailing_bytes > 64 {
        let trailing = &data[trailing_start..];
        (true, Some(detect_kind_from_bytes(trailing)))
    } else {
        (false, None)
    };

    // Check archive contents
    let (archive_contents, suspicious_archive_entries) = match kind {
        FileKind::Zip | FileKind::Deb | FileKind::AppImage | FileKind::MsOfficeNew
        | FileKind::Odt => inspect_zip_contents(data),
        _ => (Vec::new(), Vec::new()),
    };

    PolyglotResult {
        trailing_data_detected,
        trailing_bytes: trailing_bytes as u64,
        trailing_kind,
        archive_contents,
        suspicious_archive_entries,
    }
}

fn find_jpeg_eoi(data: &[u8]) -> (usize, usize) {
    // Find last FFD9 (EOI marker)
    for i in (0..data.len().saturating_sub(1)).rev() {
        if data[i] == 0xFF && data[i + 1] == 0xD9 {
            let eoi_end = i + 2;
            return (eoi_end, data.len() - eoi_end);
        }
    }
    (data.len(), 0)
}

fn find_png_iend(data: &[u8]) -> (usize, usize) {
    // Find IEND chunk
    let iend_marker = b"IEND";
    for i in 0..data.len().saturating_sub(12) {
        if &data[i..i + 4] == iend_marker {
            // IEND chunk is 12 bytes: 4-len + 4-type + 0-data + 4-crc
            let end = i + 12;
            return (end, data.len().saturating_sub(end));
        }
    }
    (data.len(), 0)
}

fn find_gif_trailer(data: &[u8]) -> (usize, usize) {
    // GIF trailer is 0x3B at end
    if data.last() == Some(&0x3B) {
        (data.len(), 0)
    } else if let Some(pos) = data.iter().rposition(|&b| b == 0x3B) {
        (pos + 1, data.len() - pos - 1)
    } else {
        (data.len(), 0)
    }
}

fn inspect_zip_contents(data: &[u8]) -> (Vec<ArchiveEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut suspicious = Vec::new();

    let cursor = std::io::Cursor::new(data);
    if let Ok(mut archive) = zip::ZipArchive::new(cursor) {
        for i in 0..archive.len() {
            if let Ok(file) = archive.by_index(i) {
                let name = file.name().to_string();
                let size = file.size();
                let ext = std::path::Path::new(&name)
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase();

                let is_executable = matches!(
                    ext.as_str(),
                    "elf" | "exe" | "dll" | "so" | "appimage"
                ) || name.ends_with(".elf")
                    || (!name.contains('.') && size > 1024);

                let is_script = matches!(
                    ext.as_str(),
                    "sh" | "py" | "ps1" | "js" | "bat" | "vbs" | "php" | "pl" | "cmd"
                );

                if is_executable || is_script {
                    suspicious.push(name.clone());
                }

                entries.push(ArchiveEntry {
                    path: name,
                    size,
                    is_executable,
                    is_script,
                    extension: ext,
                });
            }
        }
    }

    (entries, suspicious)
}

// ─── Macro / PDF action detection ────────────────────────────────────────────

pub fn check_macros(data: &[u8], kind: &FileKind) -> MacroResult {
    match kind {
        FileKind::Pdf => check_pdf_actions(data),
        FileKind::MsOfficeOld => check_ole_macros(data),
        FileKind::MsOfficeNew => check_ooxml_macros(data),
        FileKind::Rtf => check_rtf_macros(data),
        _ => MacroResult {
            has_macros: false,
            macro_indicators: Vec::new(),
            has_external_links: false,
            external_links: Vec::new(),
            pdf_actions: Vec::new(),
            has_javascript: false,
            has_launch_action: false,
            has_open_action: false,
        },
    }
}

fn check_pdf_actions(data: &[u8]) -> MacroResult {
    let text = String::from_utf8_lossy(data);
    let mut actions = Vec::new();
    let mut has_js = false;
    let mut has_launch = false;
    let mut has_open = false;

    for keyword in &["/JavaScript", "/JS", "/OpenAction", "/Launch", "/URI", "/SubmitForm", "/RichMedia"] {
        if text.contains(keyword) {
            actions.push(keyword.to_string());
            if *keyword == "/JavaScript" || *keyword == "/JS" {
                has_js = true;
            }
            if *keyword == "/Launch" {
                has_launch = true;
            }
            if *keyword == "/OpenAction" {
                has_open = true;
            }
        }
    }

    // External URLs in PDF
    let external_links: Vec<String> = RE_URL
        .find_iter(&text)
        .map(|m| m.as_str().to_string())
        .collect();

    MacroResult {
        has_macros: has_js || has_launch || has_open,
        macro_indicators: actions.clone(),
        has_external_links: !external_links.is_empty(),
        external_links,
        pdf_actions: actions,
        has_javascript: has_js,
        has_launch_action: has_launch,
        has_open_action: has_open,
    }
}

fn check_ole_macros(data: &[u8]) -> MacroResult {
    // Look for VBA magic bytes in OLE2 stream
    let has_vba = data.windows(10).any(|w| {
        w == b"vbaProject" || w.starts_with(b"\xd0\xcf\x11\xe0") && data.windows(3).any(|w2| w2 == b"VBA")
    });

    let text = String::from_utf8_lossy(data);
    let mut indicators = Vec::new();

    for keyword in &["AutoOpen", "AutoClose", "Document_Open", "Workbook_Open", "Shell", "CreateObject", "WScript"] {
        if text.contains(keyword) {
            indicators.push(keyword.to_string());
        }
    }

    MacroResult {
        has_macros: has_vba || !indicators.is_empty(),
        macro_indicators: indicators,
        has_external_links: false,
        external_links: Vec::new(),
        pdf_actions: Vec::new(),
        has_javascript: false,
        has_launch_action: false,
        has_open_action: false,
    }
}

fn check_ooxml_macros(data: &[u8]) -> MacroResult {
    // OOXML is a ZIP, look for vbaProject.bin inside
    let cursor = std::io::Cursor::new(data);
    let mut has_vba = false;
    let mut external_links = Vec::new();

    if let Ok(mut archive) = zip::ZipArchive::new(cursor) {
        for i in 0..archive.len() {
            if let Ok(mut file) = archive.by_index(i) {
                let name = file.name().to_lowercase();
                if name.contains("vbaproject.bin") {
                    has_vba = true;
                }
                if name.contains("externallinks") || name.contains("external") {
                    let mut content = Vec::new();
                    let _ = file.read_to_end(&mut content);
                    let text = String::from_utf8_lossy(&content);
                    for m in RE_URL.find_iter(&text) {
                        external_links.push(m.as_str().to_string());
                    }
                }
            }
        }
    }

    MacroResult {
        has_macros: has_vba,
        macro_indicators: if has_vba { vec!["vbaProject.bin".to_string()] } else { Vec::new() },
        has_external_links: !external_links.is_empty(),
        external_links,
        pdf_actions: Vec::new(),
        has_javascript: false,
        has_launch_action: false,
        has_open_action: false,
    }
}

fn check_rtf_macros(data: &[u8]) -> MacroResult {
    let text = String::from_utf8_lossy(data);
    let mut indicators = Vec::new();

    for keyword in &["\\objemb", "\\object", "\\objocx", "objdata", "\\fldrslt"] {
        if text.contains(keyword) {
            indicators.push(keyword.to_string());
        }
    }

    MacroResult {
        has_macros: !indicators.is_empty(),
        macro_indicators: indicators,
        has_external_links: false,
        external_links: Vec::new(),
        pdf_actions: Vec::new(),
        has_javascript: false,
        has_launch_action: false,
        has_open_action: false,
    }
}

// ─── ELF parsing ─────────────────────────────────────────────────────────────

pub fn parse_elf(data: &[u8]) -> Option<ElfInfo> {
    if data.len() < 64 {
        return None;
    }
    if !data.starts_with(b"\x7fELF") {
        return None;
    }

    let is_64bit = data[4] == 2;
    let is_le = data[5] == 1;

    let arch = match if is_le { data[18] as u16 | ((data[19] as u16) << 8) } else { ((data[18] as u16) << 8) | data[19] as u16 } {
        0x03 => "x86 (32-bit)",
        0x3e => "x86-64",
        0x28 => "ARM",
        0xb7 => "AArch64 (ARM64)",
        0xf3 => "RISC-V",
        0x08 => "MIPS",
        _ => "Unknown",
    }.to_string();

    let entry_point = if is_64bit && is_le && data.len() >= 32 {
        let ep = u64::from_le_bytes(data[24..32].try_into().unwrap_or([0u8; 8]));
        format!("0x{:016x}", ep)
    } else {
        "N/A".to_string()
    };

    // Check for interpreter (PT_INTERP segment)
    let interpreter = extract_elf_interpreter(data);

    // Simple section parsing
    let sections = parse_elf_sections(data, is_64bit, is_le);

    // Check security flags (simplified heuristics)
    let has_pie = sections.iter().any(|s| s.name == ".got.plt");
    let has_nx = sections.iter().any(|s| s.name == ".note.gnu.property");
    let has_relro = sections.iter().any(|s| s.name == ".data.rel.ro");

    // Extract printable strings as dynamic lib names (simplified)
    let dynamic_libs = extract_elf_dynamic_libs(data);

    // Check if stripped (no .symtab)
    let is_stripped = !sections.iter().any(|s| s.name == ".symtab");

    // Symbol export (simplified)
    let symbols_exported: Vec<String> = Vec::new();

    Some(ElfInfo {
        arch,
        entry_point,
        is_stripped,
        has_nx,
        has_pie,
        has_relro,
        interpreter,
        sections,
        dynamic_libs,
        symbols_exported,
    })
}

fn extract_elf_interpreter(data: &[u8]) -> Option<String> {
    // Look for /lib/ld or /lib64/ld in the binary
    let markers = [b"/lib/ld" as &[u8], b"/lib64/ld", b"/usr/lib/ld"];
    for marker in &markers {
        if let Some(pos) = data.windows(marker.len()).position(|w| w == *marker) {
            let end = data[pos..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(64);
            if let Ok(s) = std::str::from_utf8(&data[pos..pos + end]) {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn parse_elf_sections(data: &[u8], is_64bit: bool, is_le: bool) -> Vec<ElfSection> {
    let mut sections = Vec::new();
    // ELF section header table parsing (simplified)
    // For 64-bit LE ELF
    if !is_64bit || !is_le || data.len() < 64 {
        return sections;
    }

    let shoff = u64::from_le_bytes(data[40..48].try_into().unwrap_or([0u8; 8])) as usize;
    let shentsize = u16::from_le_bytes(data[58..60].try_into().unwrap_or([0u8; 2])) as usize;
    let shnum = u16::from_le_bytes(data[60..62].try_into().unwrap_or([0u8; 2])) as usize;
    let shstrndx = u16::from_le_bytes(data[62..64].try_into().unwrap_or([0u8; 2])) as usize;

    if shoff == 0 || shentsize < 64 || shnum == 0 || shoff + shnum * shentsize > data.len() {
        return sections;
    }

    // Get string table section
    let strtab_offset = shoff + shstrndx * shentsize;
    if strtab_offset + 64 > data.len() {
        return sections;
    }
    let strtab_sh_off = u64::from_le_bytes(data[strtab_offset + 24..strtab_offset + 32].try_into().unwrap_or([0u8; 8])) as usize;
    let strtab_sh_size = u64::from_le_bytes(data[strtab_offset + 32..strtab_offset + 40].try_into().unwrap_or([0u8; 8])) as usize;

    for i in 0..shnum.min(64) {
        let sh_start = shoff + i * shentsize;
        if sh_start + shentsize > data.len() {
            break;
        }

        let sh_name_idx = u32::from_le_bytes(data[sh_start..sh_start + 4].try_into().unwrap_or([0u8; 4])) as usize;
        let sh_flags = u64::from_le_bytes(data[sh_start + 8..sh_start + 16].try_into().unwrap_or([0u8; 8]));
        let sh_size = u64::from_le_bytes(data[sh_start + 32..sh_start + 40].try_into().unwrap_or([0u8; 8]));

        let name = if strtab_sh_off > 0
            && strtab_sh_off + sh_name_idx < data.len()
            && strtab_sh_off + sh_name_idx < strtab_sh_off + strtab_sh_size
        {
            let start = strtab_sh_off + sh_name_idx;
            let end = data[start..]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(32);
            std::str::from_utf8(&data[start..start + end])
                .unwrap_or("")
                .to_string()
        } else {
            format!("<sect_{}>", i)
        };

        let mut flags_str = String::new();
        if sh_flags & 0x2 != 0 { flags_str.push('A'); }
        if sh_flags & 0x4 != 0 { flags_str.push('X'); }
        if sh_flags & 0x1 != 0 { flags_str.push('W'); }

        if !name.is_empty() {
            sections.push(ElfSection {
                name,
                size: sh_size,
                flags: flags_str,
            });
        }
    }

    sections
}

fn extract_elf_dynamic_libs(data: &[u8]) -> Vec<String> {
    let mut libs = Vec::new();
    // Look for .so library names
    let re_so = Regex::new(r"lib[a-zA-Z0-9_\-]+\.so(?:\.\d+)*").unwrap();
    let text = String::from_utf8_lossy(data);
    for m in re_so.find_iter(&text) {
        let lib = m.as_str().to_string();
        if !libs.contains(&lib) {
            libs.push(lib);
        }
    }
    libs
}

// ─── PE parsing (basic) ──────────────────────────────────────────────────────

pub fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if !data.starts_with(b"MZ") || data.len() < 64 {
        return None;
    }

    let pe_offset = u32::from_le_bytes(data[60..64].try_into().ok()?) as usize;
    if pe_offset + 24 > data.len() {
        return None;
    }
    if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return None;
    }

    let machine = u16::from_le_bytes(data[pe_offset + 4..pe_offset + 6].try_into().ok()?);
    let arch = match machine {
        0x8664 => "x86-64 (AMD64)",
        0x014c => "x86 (i386)",
        0xAA64 => "AArch64",
        0x01c4 => "ARM (Thumb-2)",
        _ => "Unknown",
    }.to_string();

    let characteristics = u16::from_le_bytes(data[pe_offset + 22..pe_offset + 24].try_into().ok()?);
    let is_dll = characteristics & 0x2000 != 0;

    let timestamp = u32::from_le_bytes(data[pe_offset + 8..pe_offset + 12].try_into().ok()?);
    let timestamp_str = format!("0x{:08X} (Unix epoch)", timestamp);

    let opt_magic = u16::from_le_bytes(data[pe_offset + 24..pe_offset + 26].try_into().ok()?);
    let is_pe32plus = opt_magic == 0x20B;

    let entry_point_offset = if is_pe32plus { 40 } else { 40 };
    let ep = if pe_offset + entry_point_offset + 4 <= data.len() {
        u32::from_le_bytes(data[pe_offset + entry_point_offset..pe_offset + entry_point_offset + 4].try_into().ok()?)
    } else {
        0
    };
    let entry_point = format!("0x{:08x}", ep);

    let subsystem_offset = if is_pe32plus { 92 } else { 92 };
    let subsystem = if pe_offset + subsystem_offset + 2 <= data.len() {
        match u16::from_le_bytes(data[pe_offset + subsystem_offset..pe_offset + subsystem_offset + 2].try_into().ok()?) {
            2 => "Windows GUI",
            3 => "Windows Console",
            9 => "Windows CE GUI",
            _ => "Unknown",
        }
    } else {
        "Unknown"
    }.to_string();

    // Extract imported DLL names
    let imports = extract_pe_imports(data, pe_offset, is_pe32plus);

    // Parse sections
    let sections = parse_pe_sections(data, pe_offset);

    // Check signature (Authenticode - look for PKCS#7)
    let has_signature = data.windows(4).any(|w| w == b"0\x82" || w == b"\x30\x82");

    Some(PeInfo {
        arch,
        entry_point,
        is_dll,
        subsystem,
        imports,
        sections,
        timestamp: timestamp_str,
        has_signature,
    })
}

fn extract_pe_imports(data: &[u8], pe_offset: usize, is_pe32plus: bool) -> Vec<String> {
    // Simple string scan for DLL names
    let mut imports = Vec::new();
    let re_dll = Regex::new(r"[A-Z][a-zA-Z0-9_]+\.dll").unwrap();
    let text = String::from_utf8_lossy(data);
    for m in re_dll.find_iter(&text) {
        let dll = m.as_str().to_string();
        if !imports.contains(&dll) {
            imports.push(dll);
        }
    }
    imports
}

fn parse_pe_sections(data: &[u8], pe_offset: usize) -> Vec<PeSection> {
    let mut sections = Vec::new();

    if pe_offset + 20 > data.len() {
        return sections;
    }

    let num_sections = u16::from_le_bytes(data[pe_offset + 6..pe_offset + 8].try_into().unwrap_or([0u8; 2])) as usize;
    let opt_header_size = u16::from_le_bytes(data[pe_offset + 20..pe_offset + 22].try_into().unwrap_or([0u8; 2])) as usize;

    let section_table_start = pe_offset + 24 + opt_header_size;

    for i in 0..num_sections.min(16) {
        let sec_start = section_table_start + i * 40;
        if sec_start + 40 > data.len() {
            break;
        }

        let name_bytes = &data[sec_start..sec_start + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();

        let virtual_size = u32::from_le_bytes(data[sec_start + 8..sec_start + 12].try_into().unwrap_or([0u8; 4])) as u64;
        let raw_size = u32::from_le_bytes(data[sec_start + 16..sec_start + 20].try_into().unwrap_or([0u8; 4])) as u64;
        let raw_offset = u32::from_le_bytes(data[sec_start + 20..sec_start + 24].try_into().unwrap_or([0u8; 4])) as usize;

        let section_data = if raw_offset < data.len() {
            &data[raw_offset..data.len().min(raw_offset + raw_size as usize)]
        } else {
            &[]
        };

        let entropy = shannon_entropy(section_data);

        sections.push(PeSection {
            name,
            virtual_size,
            raw_size,
            entropy,
        });
    }

    sections
}

// ─── String extraction ────────────────────────────────────────────────────────

pub fn extract_strings(data: &[u8], min_len: usize) -> Vec<StringEntry> {
    let mut strings = Vec::new();
    let mut current_start = 0usize;
    let mut current = Vec::new();

    for (i, &b) in data.iter().enumerate() {
        if b.is_ascii_graphic() || b == b' ' || b == b'\t' {
            if current.is_empty() {
                current_start = i;
            }
            current.push(b);
        } else {
            if current.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&current) {
                    strings.push(StringEntry {
                        value: s.to_string(),
                        offset: current_start as u64,
                        encoding: "ASCII".to_string(),
                        length: s.len(),
                    });
                }
            }
            current.clear();
        }
    }

    // Last string
    if current.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&current) {
            strings.push(StringEntry {
                value: s.to_string(),
                offset: current_start as u64,
                encoding: "ASCII".to_string(),
                length: s.len(),
            });
        }
    }

    strings
}

// ─── Risk scoring ─────────────────────────────────────────────────────────────

pub fn compute_risk(
    magic: &MagicResult,
    entropy: &EntropyResult,
    iocs: &[IocEntry],
    polyglot: &PolyglotResult,
    macros: &MacroResult,
) -> RiskScore {
    let mut factors: Vec<RiskFactor> = Vec::new();
    let mut total: u32 = 0;

    // Extension mismatch
    if magic.mismatch {
        factors.push(RiskFactor {
            description: "File extension does not match magic bytes (spoofing)".to_string(),
            weight: 25,
            severity: Severity::Critical,
        });
        total += 25;
    }

    // Polyglot
    if polyglot.trailing_data_detected {
        factors.push(RiskFactor {
            description: format!(
                "Trailing data ({} bytes) after image end marker — possible polyglot",
                polyglot.trailing_bytes
            ),
            weight: 20,
            severity: Severity::High,
        });
        total += 20;
    }

    if !polyglot.suspicious_archive_entries.is_empty() {
        factors.push(RiskFactor {
            description: format!(
                "{} hidden executable/script(s) in archive",
                polyglot.suspicious_archive_entries.len()
            ),
            weight: 15,
            severity: Severity::High,
        });
        total += 15;
    }

    // Macro/Script
    if macros.has_macros {
        factors.push(RiskFactor {
            description: "Document contains embedded macros or VBA code".to_string(),
            weight: 15,
            severity: Severity::High,
        });
        total += 15;
    }

    if macros.has_javascript {
        factors.push(RiskFactor {
            description: "PDF contains embedded JavaScript".to_string(),
            weight: 15,
            severity: Severity::High,
        });
        total += 15;
    }

    if macros.has_launch_action {
        factors.push(RiskFactor {
            description: "PDF has /Launch action (can execute programs)".to_string(),
            weight: 20,
            severity: Severity::Critical,
        });
        total += 20;
    }

    // High entropy (packed/obfuscated)
    if entropy.is_encrypted {
        factors.push(RiskFactor {
            description: format!(
                "Very high entropy ({:.2}) — likely encrypted or strongly obfuscated",
                entropy.overall
            ),
            weight: 15,
            severity: Severity::High,
        });
        total += 15;
    } else if entropy.is_packed {
        factors.push(RiskFactor {
            description: format!(
                "High entropy ({:.2}) — likely packed or compressed",
                entropy.overall
            ),
            weight: 8,
            severity: Severity::Medium,
        });
        total += 8;
    }

    // IOC severity
    for ioc in iocs {
        let w = match ioc.severity {
            Severity::Critical => 10,
            Severity::High => 6,
            Severity::Medium => 3,
            Severity::Low => 1,
            Severity::Info => 0,
        };
        if w > 0 {
            total += w;
            factors.push(RiskFactor {
                description: format!("[{}] {:?}: {}", format!("{:?}", ioc.severity), ioc.kind, ioc.value),
                weight: w,
                severity: ioc.severity.clone(),
            });
        }
    }

    // Cap at 100 and sort by weight desc
    total = total.min(100);
    factors.sort_by(|a, b| b.weight.cmp(&a.weight));
    factors.truncate(20);

    let level = match total {
        0..=15 => "CLEAN",
        16..=35 => "LOW",
        36..=55 => "MEDIUM",
        56..=75 => "HIGH",
        _ => "CRITICAL",
    }.to_string();

    RiskScore {
        score: total,
        level,
        factors,
    }
}
