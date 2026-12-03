export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FileKind =
  | 'ELF' | 'PE' | 'MACH_O' | 'WASM' | 'JAVA_CLASS' | 'JAR' | 'APK'
  | 'APP_IMAGE' | 'DEB' | 'RPM' | 'SHARED_LIB' | 'MSI' | 'LNK'
  | 'PDF' | 'MS_OFFICE_OLD' | 'MS_OFFICE_NEW' | 'RTF' | 'ODT'
  | 'SHELL_SCRIPT' | 'PYTHON' | 'POWER_SHELL' | 'JAVA_SCRIPT'
  | 'BATCH_FILE' | 'VBS' | 'PHP' | 'PERL' | 'RUBY'
  | 'HTML' | 'SVG' | 'XML' | 'JSON' | 'SQL' | 'PLAIN_TEXT'
  | 'ZIP' | 'RAR' | 'SEVEN_ZIP' | 'TAR_GZ' | 'XZ' | 'BZ2' | 'ZSTD' | 'ISO' | 'SQLITE'
  | 'JPEG' | 'PNG' | 'GIF' | 'WEBP' | 'BMP' | 'ICO' | 'AUDIO_VIDEO' | 'UNKNOWN';

export type IocKind = 'IPV4' | 'URL' | 'DOMAIN' | 'BASE64_BLOB' | 'DANGEROUS_CALL' | 'SUSPICIOUS_STRING';

export interface FileInfo {
  path: string;
  name: string;
  size: number;
  extension: string;
}

export interface MagicResult {
  detected_kind: FileKind;
  declared_extension: string;
  mismatch: boolean;
  mismatch_detail: string | null;
  magic_bytes_hex: string;
}

export interface HashResult {
  md5: string;
  sha1: string;
  sha256: string;
}

export interface EntropyBlock {
  offset: number;
  entropy: number;
}

export interface EntropyResult {
  overall: number;
  blocks: EntropyBlock[];
  is_packed: boolean;
  is_encrypted: boolean;
}

export interface IocEntry {
  kind: IocKind;
  value: string;
  context: string | null;
  offset: number | null;
  severity: Severity;
}

export interface PolyglotResult {
  trailing_data_detected: boolean;
  trailing_bytes: number;
  trailing_kind: FileKind | null;
  archive_contents: ArchiveEntry[];
  suspicious_archive_entries: string[];
}

export interface ArchiveEntry {
  path: string;
  size: number;
  is_executable: boolean;
  is_script: boolean;
  extension: string;
}

export interface MacroResult {
  has_macros: boolean;
  macro_indicators: string[];
  has_external_links: boolean;
  external_links: string[];
  pdf_actions: string[];
  has_javascript: boolean;
  has_launch_action: boolean;
  has_open_action: boolean;
}

export interface ElfSection {
  name: string;
  size: number;
  flags: string;
}

export interface ElfInfo {
  arch: string;
  entry_point: string;
  is_stripped: boolean;
  has_nx: boolean;
  has_pie: boolean;
  has_relro: boolean;
  interpreter: string | null;
  sections: ElfSection[];
  dynamic_libs: string[];
  symbols_exported: string[];
}

export interface PeSection {
  name: string;
  virtual_size: number;
  raw_size: number;
  entropy: number;
}

export interface PeInfo {
  arch: string;
  entry_point: string;
  is_dll: boolean;
  subsystem: string;
  imports: string[];
  sections: PeSection[];
  timestamp: string;
  has_signature: boolean;
}

export interface StringEntry {
  value: string;
  offset: number;
  encoding: string;
  length: number;
}

export interface RiskFactor {
  description: string;
  weight: number;
  severity: Severity;
}

export interface RiskScore {
  score: number;
  level: string;
  factors: RiskFactor[];
}

export interface AnalysisReport {
  file_info: FileInfo;
  magic: MagicResult;
  hashes: HashResult;
  entropy: EntropyResult;
  iocs: IocEntry[];
  polyglot: PolyglotResult;
  macros: MacroResult;
  elf_info: ElfInfo | null;
  pe_info: PeInfo | null;
  strings: StringEntry[];
  risk: RiskScore;
  header_bytes: number[];
  byte_histogram: number[];
  format_notes: string[];
  analysis_duration_ms: number;
  timestamp: string;
}

export type TabId = 'overview' | 'structure' | 'hex' | 'hidden' | 'network' | 'strings';

export type Language = 'tr' | 'en' | 'de' | 'ru' | 'pt' | 'es' | 'fr' | 'ja' | 'ko' | 'zh';
