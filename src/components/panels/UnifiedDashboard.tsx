import React, { useState, useMemo, useCallback } from 'react';
import {
  AlertTriangle,
  Clock,
  Shield,
  CheckCircle2,
  FileCode,
  Archive,
  Search,
  Globe,
  Wifi,
  Terminal,
  Binary,
  Link,
  ChevronDown,
  ChevronUp,
  Info,
  type LucideIcon,
} from 'lucide-react';
import { AnalysisReport, IocEntry, IocKind } from '../../types';
import { Translations } from '../../i18n';
import { RiskGauge } from '../ui/RiskGauge';
import { EntropyChart } from '../ui/EntropyChart';
import { HexInspector } from '../ui/HexInspector';
import { Card, HashRow, InfoRow, SeverityBadge } from '../ui/index';
import { formatBytes, fileKindLabel, formatOffset, entropyColor } from '../../lib/utils';

interface UnifiedDashboardProps {
  report: AnalysisReport;
  t: Translations;
}

const IOC_KIND_ICON: Record<IocKind, LucideIcon> = {
  IPV4: Wifi,
  URL: Link,
  DOMAIN: Globe,
  BASE64_BLOB: Binary,
  DANGEROUS_CALL: Terminal,
  SUSPICIOUS_STRING: Search,
};

const KIND_OPTIONS: (IocKind | 'ALL')[] = [
  'ALL',
  'DANGEROUS_CALL',
  'URL',
  'DOMAIN',
  'IPV4',
  'BASE64_BLOB',
];

const PAGE_SIZE = 100;

export const UnifiedDashboard: React.FC<UnifiedDashboardProps> = ({ report, t }) => {
  const {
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
  } = report;

  // IOC filters
  const [iocSearch, setIocSearch] = useState('');
  const [iocKind, setIocKind] = useState<IocKind | 'ALL'>('ALL');

  // Strings filters
  const [strSearch, setStrSearch] = useState('');
  const [minLen, setMinLen] = useState(6);
  const [page, setPage] = useState(0);
  const [sortField, setSortField] = useState<'offset' | 'length' | 'value'>('offset');
  const [sortAsc, setSortAsc] = useState(true);

  const iocKindLabel = useCallback(
    (k: IocKind | 'ALL') => {
      switch (k) {
        case 'ALL': return t.all;
        case 'IPV4': return t.ipAddresses;
        case 'URL': return t.urls;
        case 'DOMAIN': return t.domains;
        case 'BASE64_BLOB': return t.base64Blobs;
        case 'DANGEROUS_CALL': return t.dangerousCalls;
        default: return k;
      }
    },
    [t]
  );

  const iocCounts = useMemo(
    () =>
      iocs.reduce((acc, item) => {
        acc[item.kind] = (acc[item.kind] ?? 0) + 1;
        return acc;
      }, {} as Record<string, number>),
    [iocs]
  );

  const filteredIocs = useMemo(() => {
    return iocs.filter((ioc) => {
      if (iocKind !== 'ALL' && ioc.kind !== iocKind) return false;
      if (iocSearch) {
        const q = iocSearch.toLowerCase();
        return (
          ioc.value.toLowerCase().includes(q) ||
          (ioc.context?.toLowerCase().includes(q) ?? false)
        );
      }
      return true;
    });
  }, [iocs, iocKind, iocSearch]);

  const filteredStrings = useMemo(() => {
    let arr = strings.filter((s) => s.length >= minLen);
    if (strSearch) {
      const q = strSearch.toLowerCase();
      arr = arr.filter((s) => s.value.toLowerCase().includes(q));
    }
    arr = [...arr].sort((a, b) => {
      let cmp = 0;
      if (sortField === 'offset') cmp = a.offset - b.offset;
      else if (sortField === 'length') cmp = a.length - b.length;
      else cmp = a.value.localeCompare(b.value);
      return sortAsc ? cmp : -cmp;
    });
    return arr;
  }, [strings, strSearch, minLen, sortField, sortAsc]);

  const pagedStrings = useMemo(
    () => filteredStrings.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
    [filteredStrings, page]
  );
  const totalPages = Math.ceil(filteredStrings.length / PAGE_SIZE);

  const handleSort = useCallback(
    (field: typeof sortField) => {
      if (sortField === field) setSortAsc((v) => !v);
      else {
        setSortField(field);
        setSortAsc(true);
      }
      setPage(0);
    },
    [sortField]
  );

  const hasHiddenContent =
    polyglot.trailing_data_detected ||
    polyglot.archive_contents.length > 0 ||
    macros.has_macros ||
    macros.has_javascript ||
    macros.has_launch_action ||
    macros.has_open_action ||
    macros.has_external_links;

  const hasMacroAlert = macros.has_macros || macros.has_javascript || macros.has_launch_action;
  const hasPolyglotAlert =
    polyglot.trailing_data_detected || polyglot.suspicious_archive_entries.length > 0;
  const hasHighIoc = iocs.some((i) => i.severity === 'CRITICAL' || i.severity === 'HIGH');

  return (
    <div className="h-full w-full overflow-y-auto studio-ambient">
      <div className="max-w-[1440px] mx-auto px-5 py-5 space-y-6 pb-12">
        {/* ══════════════════ SECTION 1: OVERVIEW & IDENTITY ══════════════════ */}
        <section id="section-overview" className="scroll-mt-4 space-y-4 animate-enter">
          <SectionHeading title={t.overview} badge={`${report.analysis_duration_ms} ms`} />

          {/* Top 4 KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <KpiCard
              label={t.macroScriptLabel}
              value={hasMacroAlert ? t.detected : t.clean}
              tone={
                macros.has_launch_action
                  ? 'critical'
                  : hasMacroAlert
                  ? 'high'
                  : 'clean'
              }
            />
            <KpiCard
              label={t.polyglotHiddenLabel}
              value={hasPolyglotAlert ? t.detected : t.clean}
              tone={hasPolyglotAlert ? 'high' : 'clean'}
            />
            <KpiCard
              label={t.iocFindingsLabel}
              value={iocs.length > 0 ? `${iocs.length} ${t.findings}` : t.clean}
              tone={hasHighIoc ? 'high' : iocs.length > 0 ? 'info' : 'clean'}
            />
            <KpiCard
              label={t.binarySecurityLabel}
              value={`${fileKindLabel(magic.detected_kind)} · ${entropy.overall.toFixed(2)}`}
              tone={magic.mismatch ? 'critical' : 'info'}
            />
          </div>

          {/* Main Overview Bento Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Risk Gauge + Identity */}
            <div className="lg:col-span-4 flex flex-col gap-4">
              <Card title={t.riskIndex}>
                <div className="flex flex-col items-center py-1">
                  <RiskGauge score={risk.score} level={risk.level} t={t} />
                </div>
              </Card>

              <Card title={t.fileIdentity} className="flex-1">
                <div className="space-y-0">
                  <InfoRow label={t.fileName} value={file_info.name} />
                  <InfoRow label={t.fileSize} value={formatBytes(file_info.size)} />
                  <InfoRow label={t.detectedType} value={fileKindLabel(magic.detected_kind)} />
                  <InfoRow
                    label={t.extensionDeclared}
                    value={file_info.extension ? `.${file_info.extension}` : '—'}
                    mono
                  />
                  <InfoRow
                    label={t.magicBytes}
                    value={<span className="font-mono text-[10px]">{magic.magic_bytes_hex}</span>}
                  />
                  <InfoRow
                    label={t.analysisDuration}
                    value={
                      <span className="inline-flex items-center gap-1 justify-end">
                        <Clock size={10} className="text-muted" />
                        {report.analysis_duration_ms} ms
                      </span>
                    }
                  />
                </div>

                {magic.mismatch && (
                  <div className="mt-3 flex items-start gap-2 px-3 py-2.5 rounded-lg bg-red-500/10 border border-red-500/25">
                    <AlertTriangle size={14} className="text-red-400 flex-shrink-0 mt-0.5" strokeWidth={2} />
                    <div>
                      <p className="text-xs font-semibold text-red-400">{t.extensionMismatch}</p>
                      {magic.mismatch_detail && (
                        <p className="text-[11px] text-red-300/75 mt-0.5 leading-relaxed">
                          {magic.mismatch_detail}
                        </p>
                      )}
                    </div>
                  </div>
                )}

                {format_notes.length > 0 && (
                  <div className="mt-3 pt-3 border-t border-white/[0.05] space-y-1.5">
                    <p className="text-[10px] text-muted uppercase tracking-widest flex items-center gap-1.5">
                      <Info size={10} /> {t.formatNotes}
                    </p>
                    {format_notes.map((note, idx) => (
                      <p
                        key={idx}
                        className="text-[11px] text-secondary/90 px-2.5 py-1.5 rounded-lg bg-white/[0.025] border border-white/[0.05]"
                      >
                        {note}
                      </p>
                    ))}
                  </div>
                )}
              </Card>
            </div>

            {/* Hashes + Risk Factors */}
            <div className="lg:col-span-8 flex flex-col gap-4">
              <Card title={t.hashes}>
                <HashRow label="MD5" value={hashes.md5} t={t} />
                <HashRow label="SHA-1" value={hashes.sha1} t={t} />
                <HashRow label="SHA-256" value={hashes.sha256} t={t} />
              </Card>

              <Card
                title={t.riskFactors}
                className="flex-1"
                titleRight={
                  <div className="flex items-center gap-1.5 text-muted">
                    <Shield size={11} />
                    <span className="text-[10px]">
                      {risk.factors.length} {t.factorsCount}
                    </span>
                  </div>
                }
              >
                {risk.factors.length === 0 ? (
                  <div className="flex items-center gap-3 py-6 px-3 rounded-xl bg-emerald-500/[0.04] border border-emerald-500/15">
                    <CheckCircle2 size={18} className="text-emerald-400 flex-shrink-0" strokeWidth={1.7} />
                    <p className="text-xs text-emerald-300/90">{t.noRiskFactors}</p>
                  </div>
                ) : (
                  <div className="space-y-1 max-h-64 overflow-y-auto pr-1">
                    {risk.factors.map((f, i) => (
                      <div
                        key={i}
                        className="flex items-start gap-2.5 py-2 px-2.5 rounded-lg data-row"
                      >
                        <SeverityBadge level={f.severity} t={t} />
                        <span className="text-xs text-secondary flex-1 leading-relaxed break-all">
                          {f.description}
                        </span>
                        <span className="text-xs font-mono font-semibold text-muted flex-shrink-0">
                          +{f.weight}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            </div>
          </div>
        </section>

        {/* ══════════════════ SECTION 2: STRUCTURE & ENTROPY ══════════════════ */}
        <section id="section-structure" className="scroll-mt-4 space-y-4 animate-enter stagger-1">
          <SectionHeading title={t.structureEntropy} />

          <Card title={`${t.entropy} (0.0 – 8.0)`}>
            <EntropyChart entropy={entropy} t={t} />
          </Card>

          {elf_info && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card title={t.elfDetails}>
                <InfoRow label={t.arch} value={elf_info.arch} />
                <InfoRow label={t.entryPoint} value={elf_info.entry_point} mono />
                <InfoRow
                  label={t.stripped}
                  value={
                    <span className={elf_info.is_stripped ? 'text-amber-400' : 'text-emerald-400'}>
                      {elf_info.is_stripped ? t.yes : t.no}
                    </span>
                  }
                />
                <InfoRow
                  label={t.nx}
                  value={
                    <span className={elf_info.has_nx ? 'text-emerald-400' : 'text-amber-400'}>
                      {elf_info.has_nx ? t.yes : t.no}
                    </span>
                  }
                />
                <InfoRow
                  label={t.pie}
                  value={
                    <span className={elf_info.has_pie ? 'text-emerald-400' : 'text-amber-400'}>
                      {elf_info.has_pie ? t.yes : t.no}
                    </span>
                  }
                />
                <InfoRow
                  label={t.relro}
                  value={
                    <span className={elf_info.has_relro ? 'text-emerald-400' : 'text-amber-400'}>
                      {elf_info.has_relro ? t.yes : t.no}
                    </span>
                  }
                />
                {elf_info.interpreter && (
                  <InfoRow label={t.interpreter} value={elf_info.interpreter} mono />
                )}
              </Card>

              <div className="space-y-4">
                <Card title={`${t.sections} (${elf_info.sections.length})`}>
                  <div className="space-y-1 max-h-40 overflow-y-auto pr-1">
                    {elf_info.sections.map((s, i) => (
                      <div key={i} className="flex items-center justify-between py-1 data-row">
                        <span className="text-xs font-mono text-secondary">{s.name}</span>
                        <div className="flex items-center gap-3">
                          <span className="text-[10px] font-mono text-blue-400/80">{s.flags || '—'}</span>
                          <span className="text-[10px] font-mono text-muted w-16 text-right">
                            {formatBytes(s.size)}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </Card>

                {elf_info.dynamic_libs.length > 0 && (
                  <Card title={`${t.dynamicLibs} (${elf_info.dynamic_libs.length})`}>
                    <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                      {elf_info.dynamic_libs.map((lib, i) => (
                        <span
                          key={i}
                          className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-white/[0.04] border border-white/[0.07] text-secondary"
                        >
                          {lib}
                        </span>
                      ))}
                    </div>
                  </Card>
                )}
              </div>
            </div>
          )}

          {pe_info && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <Card title={t.peDetails}>
                <InfoRow label={t.arch} value={pe_info.arch} />
                <InfoRow label={t.entryPoint} value={pe_info.entry_point} mono />
                <InfoRow
                  label={t.dll}
                  value={
                    <span className={pe_info.is_dll ? 'text-blue-400' : 'text-secondary'}>
                      {pe_info.is_dll ? t.yes : t.no}
                    </span>
                  }
                />
                <InfoRow label={t.subsystem} value={pe_info.subsystem} />
                <InfoRow
                  label={t.signature}
                  value={
                    <span className={pe_info.has_signature ? 'text-emerald-400' : 'text-amber-400'}>
                      {pe_info.has_signature ? `✓ ${t.signed}` : `✗ ${t.unsigned}`}
                    </span>
                  }
                />
                <InfoRow label={t.timestamp} value={pe_info.timestamp} mono />
              </Card>

              <div className="space-y-4">
                <Card title={`${t.sections} (${pe_info.sections.length})`}>
                  <div className="space-y-1 max-h-44 overflow-y-auto pr-1">
                    <div className="flex items-center gap-2 pb-1.5 border-b border-white/[0.06] text-[10px] text-muted uppercase tracking-widest">
                      <span className="flex-1">{t.name}</span>
                      <span className="w-20 text-right">{t.rawSize}</span>
                      <span className="w-14 text-right">{t.entropy}</span>
                    </div>
                    {pe_info.sections.map((s, i) => (
                      <div key={i} className="flex items-center gap-2 py-1 data-row">
                        <span className="flex-1 text-xs font-mono text-secondary">{s.name}</span>
                        <span className="text-[10px] font-mono text-muted w-20 text-right">
                          {formatBytes(s.raw_size)}
                        </span>
                        <span
                          className="text-[10px] font-mono w-14 text-right font-semibold"
                          style={{ color: entropyColor(s.entropy) }}
                        >
                          {s.entropy.toFixed(2)}
                        </span>
                      </div>
                    ))}
                  </div>
                </Card>

                {pe_info.imports.length > 0 && (
                  <Card title={`${t.imports} (${pe_info.imports.length})`}>
                    <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                      {pe_info.imports.map((dll, i) => (
                        <span
                          key={i}
                          className="text-[10px] font-mono px-2 py-0.5 rounded-md bg-white/[0.04] border border-white/[0.07] text-secondary"
                        >
                          {dll}
                        </span>
                      ))}
                    </div>
                  </Card>
                )}
              </div>
            </div>
          )}

          {!elf_info && !pe_info && (
            <div className="bento-card px-4 py-3 text-xs text-muted flex items-center gap-2">
              <Info size={13} className="text-muted/80" />
              <span>{t.noBinaryInfo}</span>
            </div>
          )}
        </section>

        {/* ══════════════════ SECTION 3: HEX & BYTE DISTRIBUTION ══════════════════ */}
        <section id="section-hex" className="scroll-mt-4 space-y-4 animate-enter stagger-2">
          <SectionHeading title={t.hexInspector} />
          <HexInspector headerBytes={header_bytes} byteHistogram={byte_histogram} t={t} />
        </section>

        {/* ══════════════════ SECTION 4: HIDDEN CONTENT & POLYGLOT ══════════════════ */}
        <section id="section-hidden" className="scroll-mt-4 space-y-4 animate-enter stagger-3">
          <SectionHeading title={t.hiddenPolyglot} />

          {!hasHiddenContent ? (
            <div className="bento-card p-5 flex items-center gap-3.5">
              <CheckCircle2 size={20} className="text-emerald-400/80 flex-shrink-0" strokeWidth={1.6} />
              <div>
                <p className="text-xs font-medium text-primary">{t.noHiddenContent}</p>
                <p className="text-[11px] text-muted mt-0.5">{t.noHiddenContentDesc}</p>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              {polyglot.trailing_data_detected && (
                <Card title={t.polyglot}>
                  <div className="flex items-start gap-3">
                    <div className="p-2 rounded-lg bg-orange-500/10 border border-orange-500/20">
                      <AlertTriangle size={16} className="text-orange-400" strokeWidth={2} />
                    </div>
                    <div>
                      <p className="text-xs font-semibold text-orange-400">{t.trailingData}</p>
                      <p className="text-xs text-secondary mt-1">
                        {t.trailingBytes}:{' '}
                        <span className="font-mono font-semibold">
                          {formatBytes(polyglot.trailing_bytes)}
                        </span>
                        {polyglot.trailing_kind && (
                          <>
                            {' — '}
                            {t.trailingType}:{' '}
                            <span className="text-orange-400 font-semibold">
                              {fileKindLabel(polyglot.trailing_kind)}
                            </span>
                          </>
                        )}
                      </p>
                    </div>
                  </div>
                </Card>
              )}

              {polyglot.archive_contents.length > 0 && (
                <Card
                  title={`${t.archiveContents} (${polyglot.archive_contents.length})`}
                  titleRight={
                    polyglot.suspicious_archive_entries.length > 0 ? (
                      <span className="text-[10px] text-orange-400 font-semibold flex items-center gap-1">
                        <AlertTriangle size={10} />
                        {polyglot.suspicious_archive_entries.length} {t.suspiciousEntries}
                      </span>
                    ) : undefined
                  }
                >
                  <div className="space-y-1 max-h-60 overflow-y-auto pr-1">
                    <div className="flex items-center gap-3 pb-1.5 border-b border-white/[0.06] text-[10px] text-muted uppercase tracking-widest">
                      <Archive size={10} />
                      <span className="flex-1">{t.path}</span>
                      <span className="w-16 text-right">{t.fileSize}</span>
                      <span className="w-20 text-right">{t.typeCol}</span>
                    </div>
                    {polyglot.archive_contents.map((entry, i) => (
                      <div
                        key={i}
                        className={[
                          'flex items-center gap-3 py-1.5 px-1.5 rounded-md data-row',
                          entry.is_executable || entry.is_script ? 'bg-orange-500/6' : '',
                        ].join(' ')}
                      >
                        <FileCode
                          size={11}
                          className={
                            entry.is_executable
                              ? 'text-red-400'
                              : entry.is_script
                              ? 'text-orange-400'
                              : 'text-muted'
                          }
                          strokeWidth={1.5}
                        />
                        <span className="flex-1 text-xs font-mono text-secondary truncate">
                          {entry.path}
                        </span>
                        <span className="text-[10px] font-mono text-muted w-16 text-right flex-shrink-0">
                          {formatBytes(entry.size)}
                        </span>
                        <span className="w-20 text-right flex-shrink-0">
                          {entry.is_executable || entry.is_script ? (
                            <span
                              className={`text-[10px] font-semibold ${
                                entry.is_executable ? 'text-red-400' : 'text-orange-400'
                              }`}
                            >
                              {entry.is_executable ? 'EXE' : 'SCRIPT'}
                            </span>
                          ) : (
                            <span className="text-[10px] text-muted">
                              .{entry.extension || '?'}
                            </span>
                          )}
                        </span>
                      </div>
                    ))}
                  </div>
                </Card>
              )}

              {(macros.has_macros ||
                macros.has_javascript ||
                macros.has_launch_action ||
                macros.has_open_action ||
                macros.has_external_links) && (
                <Card title={t.macros}>
                  <div className="space-y-3">
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      <MacroFlag label="VBA / Macro" active={macros.has_macros} level="high" />
                      <MacroFlag label="JavaScript / XSS" active={macros.has_javascript} level="high" />
                      <MacroFlag label="/Launch / Exec" active={macros.has_launch_action} level="critical" />
                      <MacroFlag label="/OpenAction" active={macros.has_open_action} level="medium" />
                    </div>

                    {macros.macro_indicators.length > 0 && (
                      <div>
                        <p className="text-[10px] text-muted uppercase tracking-widest mb-1.5">
                          {t.pdfActions}
                        </p>
                        <div className="flex flex-wrap gap-1.5">
                          {macros.macro_indicators.map((ind, i) => (
                            <span
                              key={i}
                              className="text-[10px] font-mono px-2 py-0.5 rounded bg-orange-500/10 border border-orange-500/20 text-orange-400"
                            >
                              {ind}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {macros.has_external_links && macros.external_links.length > 0 && (
                      <div>
                        <p className="text-[10px] text-muted uppercase tracking-widest mb-1.5">
                          {t.externalLinks} ({macros.external_links.length})
                        </p>
                        <div className="space-y-1 max-h-28 overflow-y-auto">
                          {macros.external_links.map((link, i) => (
                            <p key={i} className="text-[11px] font-mono text-blue-400/80 truncate">
                              {link}
                            </p>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </Card>
              )}
            </div>
          )}
        </section>

        {/* ══════════════════ SECTION 5: NETWORK & IOC FINDINGS ══════════════════ */}
        <section id="section-network" className="scroll-mt-4 space-y-4 animate-enter stagger-4">
          <SectionHeading title={t.iocFindings} badge={`${iocs.length}`} />

          <div className="bento-card overflow-hidden">
            <div className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-white/[0.06]">
              {KIND_OPTIONS.filter((k) => k === 'ALL' || (iocCounts[k] ?? 0) > 0).map((kind) => (
                <button
                  key={kind}
                  onClick={() => setIocKind(kind)}
                  className={[
                    'flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-medium',
                    'transition-gpu-fast border flex-shrink-0',
                    iocKind === kind
                      ? 'bg-blue-500/15 border-blue-500/35 text-blue-300'
                      : 'border-white/[0.06] text-muted hover:text-secondary hover:border-white/[0.12]',
                  ].join(' ')}
                >
                  <span>{iocKindLabel(kind)}</span>
                  <span className="tabular-nums opacity-70">
                    {kind === 'ALL' ? iocs.length : iocCounts[kind] ?? 0}
                  </span>
                </button>
              ))}

              <div className="ml-auto flex items-center gap-2 bg-white/[0.03] border border-white/[0.07] rounded-lg px-2.5 py-1">
                <Search size={11} className="text-muted" />
                <input
                  type="text"
                  value={iocSearch}
                  onChange={(e) => setIocSearch(e.target.value)}
                  placeholder={t.search}
                  className="bg-transparent outline-none text-xs text-secondary placeholder:text-muted w-40"
                />
              </div>
            </div>

            {filteredIocs.length === 0 ? (
              <div className="py-8 text-center text-xs text-muted">{t.noIocs}</div>
            ) : (
              <div className="max-h-80 overflow-y-auto">
                <div className="flex items-center gap-3 px-4 py-2 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest sticky top-0 bg-[#121216] z-10">
                  <span className="w-20 flex-shrink-0">{t.severity}</span>
                  <span className="w-28 flex-shrink-0">{t.kindCol}</span>
                  <span className="flex-1">{t.value}</span>
                  <span className="w-28 flex-shrink-0 text-right">{t.offset}</span>
                </div>
                {filteredIocs.map((ioc, idx) => (
                  <IocRow key={idx} ioc={ioc} t={t} kindLabel={iocKindLabel(ioc.kind)} />
                ))}
              </div>
            )}
          </div>
        </section>

        {/* ══════════════════ SECTION 6: STRINGS & SCRIPTS ══════════════════ */}
        <section id="section-strings" className="scroll-mt-4 space-y-4 animate-enter stagger-5">
          <SectionHeading
            title={t.strings}
            badge={`${filteredStrings.length.toLocaleString()} ${t.stringsCount}`}
          />

          <div className="bento-card overflow-hidden">
            <div className="flex flex-wrap items-center gap-3 px-4 py-3 border-b border-white/[0.06]">
              <div className="flex items-center gap-2 bg-white/[0.03] border border-white/[0.07] rounded-lg px-2.5 py-1.5 flex-1 min-w-[180px] max-w-xs">
                <Search size={11} className="text-muted flex-shrink-0" />
                <input
                  type="text"
                  value={strSearch}
                  onChange={(e) => {
                    setStrSearch(e.target.value);
                    setPage(0);
                  }}
                  placeholder={t.search}
                  className="bg-transparent outline-none text-xs text-secondary placeholder:text-muted w-full"
                />
              </div>

              <div className="flex items-center gap-2">
                <span className="text-xs text-muted">{t.minLength}:</span>
                <div className="flex items-center gap-1">
                  {[4, 6, 8, 12, 20].map((n) => (
                    <button
                      key={n}
                      onClick={() => {
                        setMinLen(n);
                        setPage(0);
                      }}
                      className={[
                        'px-2 py-0.5 rounded text-xs transition-gpu-fast border',
                        minLen === n
                          ? 'bg-blue-500/15 border-blue-500/35 text-blue-300'
                          : 'border-white/[0.06] text-muted hover:text-secondary',
                      ].join(' ')}
                    >
                      {n}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="max-h-96 overflow-y-auto">
              <div className="flex items-center gap-3 px-4 py-2 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest sticky top-0 bg-[#121216] z-10">
                <button
                  className="w-24 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast flex-shrink-0"
                  onClick={() => handleSort('offset')}
                >
                  {t.offset}
                  {sortField === 'offset' &&
                    (sortAsc ? <ChevronUp size={10} /> : <ChevronDown size={10} />)}
                </button>
                <button
                  className="w-16 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast flex-shrink-0"
                  onClick={() => handleSort('length')}
                >
                  {t.length}
                  {sortField === 'length' &&
                    (sortAsc ? <ChevronUp size={10} /> : <ChevronDown size={10} />)}
                </button>
                <span className="w-16 flex-shrink-0">{t.encoding}</span>
                <button
                  className="flex-1 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast"
                  onClick={() => handleSort('value')}
                >
                  {t.value}
                  {sortField === 'value' &&
                    (sortAsc ? <ChevronUp size={10} /> : <ChevronDown size={10} />)}
                </button>
              </div>

              {pagedStrings.length === 0 ? (
                <div className="py-10 text-center text-xs text-muted">{t.noStrings}</div>
              ) : (
                pagedStrings.map((s, i) => (
                  <div
                    key={i}
                    className="flex items-center gap-3 px-4 py-1.5 border-b border-white/[0.03] hover:bg-white/[0.02] transition-gpu-fast"
                  >
                    <span className="w-24 text-[10px] font-mono text-muted flex-shrink-0">
                      {formatOffset(s.offset)}
                    </span>
                    <span className="w-16 text-[10px] font-mono text-muted flex-shrink-0">
                      {s.length}
                    </span>
                    <span className="w-16 text-[10px] text-muted flex-shrink-0 uppercase tracking-wider">
                      {s.encoding}
                    </span>
                    <span className="flex-1 text-xs font-mono text-secondary truncate select-all">
                      {s.value}
                    </span>
                  </div>
                ))
              )}
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-center gap-3 px-4 py-2.5 border-t border-white/[0.05]">
                <button
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  disabled={page === 0}
                  className="px-3 py-1 rounded text-xs text-muted border border-white/[0.07] disabled:opacity-30 hover:text-primary transition-gpu-fast"
                >
                  ‹
                </button>
                <span className="text-xs font-mono text-muted">
                  {page + 1} / {totalPages}
                </span>
                <button
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                  disabled={page === totalPages - 1}
                  className="px-3 py-1 rounded text-xs text-muted border border-white/[0.07] disabled:opacity-30 hover:text-primary transition-gpu-fast"
                >
                  ›
                </button>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};

/* ─── Helper Subcomponents ─────────────────────────────────────────────────── */

const SectionHeading: React.FC<{ title: string; badge?: string }> = ({ title, badge }) => (
  <div className="flex items-center gap-3">
    <h2 className="text-xs font-semibold uppercase tracking-[0.14em] text-primary/90">
      {title}
    </h2>
    <div className="flex-1 h-px bg-white/[0.06]" />
    {badge && (
      <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-white/[0.07] bg-white/[0.025] text-muted">
        {badge}
      </span>
    )}
  </div>
);

const KpiCard: React.FC<{
  label: string;
  value: string;
  tone: 'clean' | 'info' | 'high' | 'critical';
}> = ({ label, value, tone }) => {
  const styles = {
    clean: 'bg-emerald-500/[0.04] border-emerald-500/20 text-emerald-400',
    info: 'bg-white/[0.02] border-white/[0.07] text-primary',
    high: 'bg-orange-500/[0.07] border-orange-500/25 text-orange-400',
    critical: 'bg-red-500/[0.08] border-red-500/25 text-red-400',
  }[tone];

  return (
    <div className={`rounded-xl px-4 py-3 border transition-gpu ${styles}`}>
      <p className="text-[10px] text-muted uppercase tracking-widest mb-1">{label}</p>
      <p className="text-xs font-semibold truncate">{value}</p>
    </div>
  );
};

const MacroFlag: React.FC<{ label: string; active: boolean; level: string }> = ({
  label,
  active,
  level,
}) => (
  <div
    className={[
      'flex items-center gap-2 px-2.5 py-2 rounded-lg border',
      active
        ? level === 'critical'
          ? 'bg-red-500/10 border-red-500/25'
          : level === 'high'
          ? 'bg-orange-500/10 border-orange-500/25'
          : 'bg-amber-500/10 border-amber-500/25'
        : 'bg-white/[0.02] border-white/[0.05]',
    ].join(' ')}
  >
    <span
      className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${
        active
          ? level === 'critical'
            ? 'bg-red-400'
            : level === 'high'
            ? 'bg-orange-400'
            : 'bg-amber-400'
          : 'bg-white/20'
      }`}
    />
    <span
      className={`text-[11px] font-medium truncate ${
        active
          ? level === 'critical'
            ? 'text-red-400'
            : level === 'high'
            ? 'text-orange-400'
            : 'text-amber-400'
          : 'text-muted'
      }`}
    >
      {label}
    </span>
  </div>
);

const IocRow: React.FC<{ ioc: IocEntry; t: Translations; kindLabel: string }> = ({
  ioc,
  t,
  kindLabel,
}) => {
  const Icon = IOC_KIND_ICON[ioc.kind];
  const [expanded, setExpanded] = useState(false);

  return (
    <div
      className="border-b border-white/[0.04] hover:bg-white/[0.02] transition-gpu-fast cursor-pointer"
      onClick={() => ioc.context && setExpanded((v) => !v)}
    >
      <div className="flex items-center gap-3 px-4 py-2">
        <div className="w-20 flex-shrink-0">
          <SeverityBadge level={ioc.severity} t={t} />
        </div>
        <div className="w-28 flex-shrink-0 flex items-center gap-1.5 text-muted">
          <Icon size={11} strokeWidth={1.5} />
          <span className="text-[10px] truncate">{kindLabel}</span>
        </div>
        <div className="flex-1 min-w-0">
          <span
            className={`text-xs font-mono truncate block ${
              ioc.kind === 'DANGEROUS_CALL'
                ? 'text-red-400'
                : ioc.kind === 'BASE64_BLOB'
                ? 'text-amber-400/85'
                : ioc.kind === 'URL'
                ? 'text-blue-400/85'
                : 'text-secondary'
            }`}
          >
            {ioc.value}
          </span>
        </div>
        <div className="w-28 flex-shrink-0 text-right">
          {ioc.offset != null && (
            <span className="text-[10px] font-mono text-muted">
              {formatOffset(ioc.offset)}
            </span>
          )}
        </div>
      </div>

      {expanded && ioc.context && (
        <div className="px-4 pb-2.5 ml-24">
          <div className="bg-white/[0.03] border border-white/[0.06] rounded-lg px-3 py-2">
            <p className="text-[11px] font-mono text-secondary/85 leading-relaxed break-all">
              {ioc.context}
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
