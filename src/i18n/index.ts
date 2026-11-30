import { Language } from '../types';

export interface Translations {
  // App
  appName: string;
  appSubtitle: string;

  // Tabs
  overview: string;
  structureEntropy: string;
  hiddenPolyglot: string;
  networkIoc: string;
  stringsScript: string;

  // Drop zone
  dropFile: string;
  dropFileOr: string;
  browseFile: string;
  dropFileHint: string;
  dropFileAny: string;

  // Overview
  riskIndex: string;
  riskLevel: string;
  fileIdentity: string;
  fileName: string;
  fileSize: string;
  fileType: string;
  detectedType: string;
  extensionDeclared: string;
  extensionMismatch: string;
  analysisDuration: string;
  riskFactors: string;

  // Hashes
  hashes: string;
  copied: string;
  copy: string;

  // Structure
  entropy: string;
  overallEntropy: string;
  packed: string;
  encrypted: string;
  normal: string;
  sections: string;
  dynamicLibs: string;
  imports: string;
  elfDetails: string;
  peDetails: string;
  arch: string;
  entryPoint: string;
  stripped: string;
  yes: string;
  no: string;
  nx: string;
  pie: string;
  relro: string;
  signature: string;
  dll: string;
  subsystem: string;

  // Hidden
  polyglot: string;
  trailingData: string;
  trailingBytes: string;
  trailingType: string;
  archiveContents: string;
  suspiciousEntries: string;
  macros: string;
  pdfActions: string;
  externalLinks: string;
  noHiddenContent: string;

  // Network / IOC
  iocFindings: string;
  ipAddresses: string;
  urls: string;
  domains: string;
  base64Blobs: string;
  dangerousCalls: string;
  offset: string;
  context: string;
  severity: string;
  noIocs: string;

  // Strings
  strings: string;
  minLength: string;
  search: string;
  encoding: string;
  value: string;
  length: string;
  noStrings: string;

  // Severity labels
  critical: string;
  high: string;
  medium: string;
  low: string;
  info: string;
  clean: string;

  // Actions
  exportJson: string;
  newAnalysis: string;
  analyzing: string;

  // Errors
  errorReading: string;
  errorAnalysis: string;

  // Language
  language: string;

  // File sizes
  bytes: string;
  kb: string;
  mb: string;
  gb: string;
}

const tr: Translations = {
  appName: 'HexLens',
  appSubtitle: 'Statik Dosya & Güvenlik Analizi',
  overview: 'Genel Bakış',
  structureEntropy: 'Yapı & Entropi',
  hiddenPolyglot: 'Gizli İçerik & Polyglot',
  networkIoc: 'Ağ & IOC Bulguları',
  stringsScript: 'Strings & Betik',
  dropFile: 'Dosyayı buraya bırakın',
  dropFileOr: 'veya',
  browseFile: 'Dosya Seç',
  dropFileHint: 'ELF, PE, PDF, Ofis, Betik, Arşiv, Görsel…',
  dropFileAny: 'Herhangi bir dosyayı sürükleyip bırakın',
  riskIndex: 'Risk Endeksi',
  riskLevel: 'Risk Seviyesi',
  fileIdentity: 'Dosya Kimliği',
  fileName: 'Dosya Adı',
  fileSize: 'Boyut',
  fileType: 'Tür',
  detectedType: 'Algılanan Tür',
  extensionDeclared: 'Uzantı Bildirimi',
  extensionMismatch: 'UZANTI UYUMSUZLUĞU — Sahte Dosya Şüphesi',
  analysisDuration: 'Analiz Süresi',
  riskFactors: 'Risk Faktörleri',
  hashes: 'Kriptografik Özet',
  copied: 'Kopyalandı!',
  copy: 'Kopyala',
  entropy: 'Shannon Entropisi',
  overallEntropy: 'Genel Entropi',
  packed: 'Paketlenmiş',
  encrypted: 'Şifreli / Yoğun Obfuscated',
  normal: 'Normal',
  sections: 'Bölümler',
  dynamicLibs: 'Dinamik Kütüphaneler',
  imports: 'İçe Aktarmalar',
  elfDetails: 'ELF Detayları',
  peDetails: 'PE Detayları',
  arch: 'Mimari',
  entryPoint: 'Giriş Noktası',
  stripped: 'Strip Edilmiş',
  yes: 'Evet',
  no: 'Hayır',
  nx: 'NX (DEP)',
  pie: 'PIE (ASLR)',
  relro: 'RELRO',
  signature: 'İmza',
  dll: 'DLL',
  subsystem: 'Alt Sistem',
  polyglot: 'Polyglot & Gizli Veri',
  trailingData: 'Sona Eklenen Veri',
  trailingBytes: 'Fazladan Bayt',
  trailingType: 'Algılanan Gizli Tür',
  archiveContents: 'Arşiv İçeriği',
  suspiciousEntries: 'Şüpheli Kayıtlar',
  macros: 'Makro & Betik',
  pdfActions: 'PDF Eylemleri',
  externalLinks: 'Dış Bağlantılar',
  noHiddenContent: 'Gizli içerik tespit edilmedi',
  iocFindings: 'IOC Bulguları',
  ipAddresses: 'IP Adresleri',
  urls: 'URL\'ler',
  domains: 'Domain\'ler',
  base64Blobs: 'Base64 Bloklar',
  dangerousCalls: 'Tehlikeli Çağrılar',
  offset: 'Konum',
  context: 'Bağlam',
  severity: 'Önem',
  noIocs: 'IOC bulunamadı',
  strings: 'Metinler',
  minLength: 'Min. Uzunluk',
  search: 'Ara…',
  encoding: 'Kodlama',
  value: 'Değer',
  length: 'Uzunluk',
  noStrings: 'Metin bulunamadı',
  critical: 'KRİTİK',
  high: 'YÜKSEK',
  medium: 'ORTA',
  low: 'DÜŞÜK',
  info: 'BİLGİ',
  clean: 'TEMİZ',
  exportJson: 'JSON Raporu İndir',
  newAnalysis: 'Yeni Analiz',
  analyzing: 'Analiz ediliyor…',
  errorReading: 'Dosya okunamadı',
  errorAnalysis: 'Analiz hatası',
  language: 'Dil',
  bytes: 'B',
  kb: 'KB',
  mb: 'MB',
  gb: 'GB',
};

const en: Translations = {
  appName: 'HexLens',
  appSubtitle: 'Static File & Security Analysis',
  overview: 'Overview',
  structureEntropy: 'Structure & Entropy',
  hiddenPolyglot: 'Hidden Content & Polyglot',
  networkIoc: 'Network & IOC Findings',
  stringsScript: 'Strings & Script',
  dropFile: 'Drop file here',
  dropFileOr: 'or',
  browseFile: 'Browse File',
  dropFileHint: 'ELF, PE, PDF, Office, Script, Archive, Image…',
  dropFileAny: 'Drag & drop any file',
  riskIndex: 'Risk Index',
  riskLevel: 'Risk Level',
  fileIdentity: 'File Identity',
  fileName: 'File Name',
  fileSize: 'Size',
  fileType: 'Type',
  detectedType: 'Detected Type',
  extensionDeclared: 'Extension Declared',
  extensionMismatch: 'EXTENSION MISMATCH — Possible Spoofed File',
  analysisDuration: 'Analysis Duration',
  riskFactors: 'Risk Factors',
  hashes: 'Cryptographic Hashes',
  copied: 'Copied!',
  copy: 'Copy',
  entropy: 'Shannon Entropy',
  overallEntropy: 'Overall Entropy',
  packed: 'Packed',
  encrypted: 'Encrypted / Obfuscated',
  normal: 'Normal',
  sections: 'Sections',
  dynamicLibs: 'Dynamic Libraries',
  imports: 'Imports',
  elfDetails: 'ELF Details',
  peDetails: 'PE Details',
  arch: 'Architecture',
  entryPoint: 'Entry Point',
  stripped: 'Stripped',
  yes: 'Yes',
  no: 'No',
  nx: 'NX (DEP)',
  pie: 'PIE (ASLR)',
  relro: 'RELRO',
  signature: 'Signature',
  dll: 'DLL',
  subsystem: 'Subsystem',
  polyglot: 'Polyglot & Hidden Data',
  trailingData: 'Trailing Data',
  trailingBytes: 'Extra Bytes',
  trailingType: 'Hidden Type Detected',
  archiveContents: 'Archive Contents',
  suspiciousEntries: 'Suspicious Entries',
  macros: 'Macros & Scripts',
  pdfActions: 'PDF Actions',
  externalLinks: 'External Links',
  noHiddenContent: 'No hidden content detected',
  iocFindings: 'IOC Findings',
  ipAddresses: 'IP Addresses',
  urls: 'URLs',
  domains: 'Domains',
  base64Blobs: 'Base64 Blobs',
  dangerousCalls: 'Dangerous Calls',
  offset: 'Offset',
  context: 'Context',
  severity: 'Severity',
  noIocs: 'No IOCs found',
  strings: 'Strings',
  minLength: 'Min Length',
  search: 'Search…',
  encoding: 'Encoding',
  value: 'Value',
  length: 'Length',
  noStrings: 'No strings found',
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
  clean: 'CLEAN',
  exportJson: 'Export JSON Report',
  newAnalysis: 'New Analysis',
  analyzing: 'Analyzing…',
  errorReading: 'Cannot read file',
  errorAnalysis: 'Analysis error',
  language: 'Language',
  bytes: 'B',
  kb: 'KB',
  mb: 'MB',
  gb: 'GB',
};

const de: Translations = {
  ...en,
  appSubtitle: 'Statische Datei- & Sicherheitsanalyse',
  overview: 'Übersicht',
  structureEntropy: 'Struktur & Entropie',
  hiddenPolyglot: 'Versteckter Inhalt & Polyglot',
  networkIoc: 'Netzwerk & IOC-Befunde',
  stringsScript: 'Zeichenketten & Skript',
  dropFile: 'Datei hier ablegen',
  browseFile: 'Datei auswählen',
  dropFileHint: 'ELF, PE, PDF, Office, Skript, Archiv, Bild…',
  dropFileAny: 'Beliebige Datei ziehen & ablegen',
  riskIndex: 'Risikoindex',
  riskLevel: 'Risikoebene',
  packed: 'Gepackt',
  encrypted: 'Verschlüsselt / Obfuskiert',
  exportJson: 'JSON-Bericht exportieren',
  newAnalysis: 'Neue Analyse',
  analyzing: 'Analysiere…',
  language: 'Sprache',
};

const ru: Translations = {
  ...en,
  appSubtitle: 'Статический анализ файлов и безопасности',
  overview: 'Обзор',
  structureEntropy: 'Структура & Энтропия',
  hiddenPolyglot: 'Скрытое содержимое & Полиглот',
  networkIoc: 'Сеть & Индикаторы компрометации',
  stringsScript: 'Строки & Скрипт',
  dropFile: 'Перетащите файл сюда',
  browseFile: 'Выбрать файл',
  riskIndex: 'Индекс риска',
  riskLevel: 'Уровень риска',
  packed: 'Упакованный',
  encrypted: 'Зашифрованный / Обфусцированный',
  exportJson: 'Экспорт JSON-отчёта',
  newAnalysis: 'Новый анализ',
  analyzing: 'Анализируем…',
  language: 'Язык',
};

const pt: Translations = {
  ...en,
  appSubtitle: 'Análise Estática de Arquivos & Segurança',
  overview: 'Visão Geral',
  structureEntropy: 'Estrutura & Entropia',
  hiddenPolyglot: 'Conteúdo Oculto & Políglotas',
  networkIoc: 'Rede & Achados IOC',
  stringsScript: 'Strings & Script',
  dropFile: 'Solte o arquivo aqui',
  browseFile: 'Procurar Arquivo',
  riskIndex: 'Índice de Risco',
  riskLevel: 'Nível de Risco',
  packed: 'Empacotado',
  exportJson: 'Exportar Relatório JSON',
  newAnalysis: 'Nova Análise',
  analyzing: 'Analisando…',
  language: 'Idioma',
};

const es: Translations = {
  ...en,
  appSubtitle: 'Análisis Estático de Archivos & Seguridad',
  overview: 'Resumen',
  structureEntropy: 'Estructura & Entropía',
  hiddenPolyglot: 'Contenido Oculto & Políglota',
  networkIoc: 'Red & Hallazgos IOC',
  stringsScript: 'Cadenas & Script',
  dropFile: 'Suelte el archivo aquí',
  browseFile: 'Explorar Archivo',
  riskIndex: 'Índice de Riesgo',
  riskLevel: 'Nivel de Riesgo',
  packed: 'Empaquetado',
  exportJson: 'Exportar Informe JSON',
  newAnalysis: 'Nuevo Análisis',
  analyzing: 'Analizando…',
  language: 'Idioma',
};

const fr: Translations = {
  ...en,
  appSubtitle: 'Analyse Statique de Fichiers & Sécurité',
  overview: 'Vue d\'ensemble',
  structureEntropy: 'Structure & Entropie',
  hiddenPolyglot: 'Contenu Caché & Polyglotte',
  networkIoc: 'Réseau & Indicateurs IOC',
  stringsScript: 'Chaînes & Script',
  dropFile: 'Déposez le fichier ici',
  browseFile: 'Parcourir',
  riskIndex: 'Indice de Risque',
  riskLevel: 'Niveau de Risque',
  packed: 'Compressé',
  exportJson: 'Exporter le rapport JSON',
  newAnalysis: 'Nouvelle analyse',
  analyzing: 'Analyse…',
  language: 'Langue',
};

const ja: Translations = {
  ...en,
  appSubtitle: '静的ファイル & セキュリティ解析',
  overview: '概要',
  structureEntropy: '構造 & エントロピー',
  hiddenPolyglot: '隠しコンテンツ & ポリグロット',
  networkIoc: 'ネットワーク & IOC発見',
  stringsScript: '文字列 & スクリプト',
  dropFile: 'ファイルをここにドロップ',
  browseFile: 'ファイルを選択',
  riskIndex: 'リスク指数',
  riskLevel: 'リスクレベル',
  packed: 'パック済み',
  exportJson: 'JSONレポートを出力',
  newAnalysis: '新規解析',
  analyzing: '解析中…',
  language: '言語',
};

const ko: Translations = {
  ...en,
  appSubtitle: '정적 파일 & 보안 분석',
  overview: '개요',
  structureEntropy: '구조 & 엔트로피',
  hiddenPolyglot: '숨겨진 콘텐츠 & 폴리글롯',
  networkIoc: '네트워크 & IOC 발견',
  stringsScript: '문자열 & 스크립트',
  dropFile: '여기에 파일을 드롭하세요',
  browseFile: '파일 찾기',
  riskIndex: '위험 지수',
  riskLevel: '위험 수준',
  packed: '압축됨',
  exportJson: 'JSON 보고서 내보내기',
  newAnalysis: '새 분석',
  analyzing: '분석 중…',
  language: '언어',
};

const zh: Translations = {
  ...en,
  appSubtitle: '静态文件与安全分析',
  overview: '概览',
  structureEntropy: '结构与熵',
  hiddenPolyglot: '隐藏内容与多语言文件',
  networkIoc: '网络与IOC发现',
  stringsScript: '字符串与脚本',
  dropFile: '将文件拖放到此处',
  browseFile: '浏览文件',
  riskIndex: '风险指数',
  riskLevel: '风险等级',
  packed: '已打包',
  exportJson: '导出JSON报告',
  newAnalysis: '新建分析',
  analyzing: '分析中…',
  language: '语言',
};

export const TRANSLATIONS: Record<Language, Translations> = {
  tr, en, de, ru, pt, es, fr, ja, ko, zh,
};

export const LANGUAGE_LABELS: Record<Language, string> = {
  tr: 'Türkçe',
  en: 'English',
  de: 'Deutsch',
  ru: 'Русский',
  pt: 'Português',
  es: 'Español',
  fr: 'Français',
  ja: '日本語',
  ko: '한국어',
  zh: '中文',
};
