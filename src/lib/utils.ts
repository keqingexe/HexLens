export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function formatOffset(offset: number): string {
  return `0x${offset.toString(16).toUpperCase().padStart(8, '0')}`;
}

export function severityColor(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL': return 'severity-critical';
    case 'HIGH': return 'severity-high';
    case 'MEDIUM': return 'severity-medium';
    case 'LOW': return 'severity-low';
    case 'CLEAN': return 'severity-clean';
    default: return 'severity-info';
  }
}

export function severityBg(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL': return 'severity-bg-critical';
    case 'HIGH': return 'severity-bg-high';
    case 'MEDIUM': return 'severity-bg-medium';
    case 'LOW': return 'severity-bg-low';
    case 'CLEAN': return 'severity-bg-clean';
    default: return 'severity-bg-info';
  }
}

export function riskColor(score: number): string {
  if (score <= 15) return '#10b981';
  if (score <= 35) return '#3b82f6';
  if (score <= 55) return '#f59e0b';
  if (score <= 75) return '#f97316';
  return '#ef4444';
}

export function entropyColor(entropy: number): string {
  if (entropy < 4.0) return '#10b981';
  if (entropy < 6.0) return '#3b82f6';
  if (entropy < 7.0) return '#f59e0b';
  if (entropy < 7.5) return '#f97316';
  return '#ef4444';
}

export function fileKindLabel(kind: string): string {
  const labels: Record<string, string> = {
    ELF: 'ELF Executable',
    PE: 'PE Executable',
    MACH_O: 'Mach-O Binary',
    WASM: 'WebAssembly',
    JAVA_CLASS: 'Java Class',
    JAR: 'Java Archive (JAR)',
    APK: 'Android Package (APK)',
    APP_IMAGE: 'AppImage',
    DEB: 'Debian Package',
    RPM: 'RPM Package',
    SHARED_LIB: 'Shared Library (.so)',
    MSI: 'Windows Installer (MSI)',
    LNK: 'Windows Shortcut (LNK)',
    PDF: 'PDF Document',
    MS_OFFICE_OLD: 'MS Office (OLE2)',
    MS_OFFICE_NEW: 'MS Office (OOXML)',
    RTF: 'Rich Text Format',
    ODT: 'OpenDocument',
    SHELL_SCRIPT: 'Shell Script',
    PYTHON: 'Python Script',
    POWER_SHELL: 'PowerShell Script',
    JAVA_SCRIPT: 'JavaScript',
    BATCH_FILE: 'Batch File',
    VBS: 'VBScript',
    PHP: 'PHP Script',
    PERL: 'Perl Script',
    RUBY: 'Ruby Script',
    HTML: 'HTML Document',
    SVG: 'SVG Vector Image',
    XML: 'XML Document',
    JSON: 'JSON Data',
    SQL: 'SQL Script',
    PLAIN_TEXT: 'Plain Text',
    ZIP: 'ZIP Archive',
    RAR: 'RAR Archive',
    SEVEN_ZIP: '7-Zip Archive',
    TAR_GZ: 'Tar/GZip Archive',
    XZ: 'XZ Archive',
    BZ2: 'BZip2 Archive',
    ZSTD: 'Zstandard Archive',
    ISO: 'ISO Disk Image',
    SQLITE: 'SQLite Database',
    JPEG: 'JPEG Image',
    PNG: 'PNG Image',
    GIF: 'GIF Image',
    WEBP: 'WebP Image',
    BMP: 'BMP Image',
    ICO: 'Icon Image',
    AUDIO_VIDEO: 'Media File',
    UNKNOWN: 'Unknown Binary',
  };
  return labels[kind] ?? kind;
}

export function copyToClipboard(text: string): Promise<void> {
  return navigator.clipboard.writeText(text);
}

export function downloadJson(data: unknown, filename: string): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
