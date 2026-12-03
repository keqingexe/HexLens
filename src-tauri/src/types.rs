use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub extension: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileKind {
    Elf,
    Pe,
    MachO,
    Wasm,
    JavaClass,
    Jar,
    Apk,
    AppImage,
    Deb,
    Rpm,
    SharedLib,
    Msi,
    Lnk,
    Pdf,
    MsOfficeOld,  // .doc/.xls/.ppt (OLE2)
    MsOfficeNew,  // .docx/.xlsx/.pptx (ZIP-based)
    Rtf,
    Odt,
    ShellScript,
    Python,
    PowerShell,
    JavaScript,
    BatchFile,
    Vbs,
    Php,
    Perl,
    Ruby,
    Html,
    Svg,
    Xml,
    Json,
    Sql,
    PlainText,
    Zip,
    Rar,
    SevenZip,
    TarGz,
    Xz,
    Bz2,
    Zstd,
    Iso,
    Sqlite,
    Jpeg,
    Png,
    Gif,
    Webp,
    Bmp,
    Ico,
    AudioVideo,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MagicResult {
    pub detected_kind: FileKind,
    pub declared_extension: String,
    pub mismatch: bool,
    pub mismatch_detail: Option<String>,
    pub magic_bytes_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashResult {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyBlock {
    pub offset: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyResult {
    pub overall: f64,
    pub blocks: Vec<EntropyBlock>,
    pub is_packed: bool,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IocKind {
    Ipv4,
    Url,
    Domain,
    Base64Blob,
    DangerousCall,
    SuspiciousString,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    pub kind: IocKind,
    pub value: String,
    pub context: Option<String>,
    pub offset: Option<u64>,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotResult {
    pub trailing_data_detected: bool,
    pub trailing_bytes: u64,
    pub trailing_kind: Option<FileKind>,
    pub archive_contents: Vec<ArchiveEntry>,
    pub suspicious_archive_entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub path: String,
    pub size: u64,
    pub is_executable: bool,
    pub is_script: bool,
    pub extension: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroResult {
    pub has_macros: bool,
    pub macro_indicators: Vec<String>,
    pub has_external_links: bool,
    pub external_links: Vec<String>,
    pub pdf_actions: Vec<String>,
    pub has_javascript: bool,
    pub has_launch_action: bool,
    pub has_open_action: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfInfo {
    pub arch: String,
    pub entry_point: String,
    pub is_stripped: bool,
    pub has_nx: bool,
    pub has_pie: bool,
    pub has_relro: bool,
    pub interpreter: Option<String>,
    pub sections: Vec<ElfSection>,
    pub dynamic_libs: Vec<String>,
    pub symbols_exported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfSection {
    pub name: String,
    pub size: u64,
    pub flags: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub arch: String,
    pub entry_point: String,
    pub is_dll: bool,
    pub subsystem: String,
    pub imports: Vec<String>,
    pub sections: Vec<PeSection>,
    pub timestamp: String,
    pub has_signature: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub value: String,
    pub offset: u64,
    pub encoding: String,
    pub length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScore {
    pub score: u32,
    pub level: String,
    pub factors: Vec<RiskFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub description: String,
    pub weight: u32,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub file_info: FileInfo,
    pub magic: MagicResult,
    pub hashes: HashResult,
    pub entropy: EntropyResult,
    pub iocs: Vec<IocEntry>,
    pub polyglot: PolyglotResult,
    pub macros: MacroResult,
    pub elf_info: Option<ElfInfo>,
    pub pe_info: Option<PeInfo>,
    pub strings: Vec<StringEntry>,
    pub risk: RiskScore,
    pub header_bytes: Vec<u8>,
    pub byte_histogram: Vec<u64>,
    pub format_notes: Vec<String>,
    pub analysis_duration_ms: u64,
    pub timestamp: String,
}
