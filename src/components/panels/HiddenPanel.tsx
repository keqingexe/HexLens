import React from 'react';
import { AnalysisReport } from '../../types';
import { Translations } from '../../i18n';
import { Card } from '../ui/index';
import { formatBytes, fileKindLabel } from '../../lib/utils';
import { AlertTriangle, CheckCircle, FileCode, Archive } from 'lucide-react';

interface HiddenPanelProps {
  report: AnalysisReport;
  t: Translations;
}

export const HiddenPanel: React.FC<HiddenPanelProps> = ({ report, t }) => {
  const { polyglot, macros } = report;
  const hasAny =
    polyglot.trailing_data_detected ||
    polyglot.suspicious_archive_entries.length > 0 ||
    macros.has_macros ||
    macros.has_javascript ||
    macros.has_launch_action ||
    macros.has_open_action ||
    macros.has_external_links;

  if (!hasAny) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-3 text-center p-8">
        <CheckCircle size={36} className="text-emerald-500/60" strokeWidth={1.5} />
        <p className="text-sm font-medium text-secondary">{t.noHiddenContent}</p>
        <p className="text-xs text-muted max-w-xs leading-relaxed">
          Dosyada polyglot, gizli veri, makro veya şüpheli eylem tespit edilmedi.
        </p>
      </div>
    );
  }

  return (
    <div className="p-5 space-y-4 h-full overflow-y-auto">
      {/* Trailing / Polyglot */}
      {(polyglot.trailing_data_detected) && (
        <Card title={t.polyglot}>
          <div className="flex items-start gap-3 mb-4">
            <div className="p-2 rounded-lg bg-orange-500/10 border border-orange-500/20">
              <AlertTriangle size={16} className="text-orange-400" strokeWidth={2} />
            </div>
            <div>
              <p className="text-xs font-semibold text-orange-400">{t.trailingData}</p>
              <p className="text-xs text-secondary mt-1">
                {t.trailingBytes}: <span className="font-mono font-semibold">{formatBytes(polyglot.trailing_bytes)}</span>
                {polyglot.trailing_kind && (
                  <> — {t.trailingType}: <span className="text-orange-400 font-semibold">{fileKindLabel(polyglot.trailing_kind)}</span></>
                )}
              </p>
            </div>
          </div>
        </Card>
      )}

      {/* Archive contents */}
      {polyglot.archive_contents.length > 0 && (
        <Card
          title={t.archiveContents}
          titleRight={
            polyglot.suspicious_archive_entries.length > 0 ? (
              <span className="text-[10px] text-orange-400 font-semibold flex items-center gap-1">
                <AlertTriangle size={10} />
                {polyglot.suspicious_archive_entries.length} {t.suspiciousEntries}
              </span>
            ) : undefined
          }
        >
          <div className="space-y-1 max-h-56 overflow-y-auto">
            <div className="flex items-center gap-3 pb-1.5 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest">
              <Archive size={10} />
              <span className="flex-1">Path</span>
              <span className="w-16 text-right">Size</span>
              <span className="w-20 text-right">Type</span>
            </div>
            {polyglot.archive_contents.map((entry, i) => (
              <div
                key={i}
                className={[
                  'flex items-center gap-3 py-1.5 px-1 rounded-md data-row',
                  entry.is_executable || entry.is_script
                    ? 'bg-orange-500/5'
                    : '',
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
                <span className="text-[10px] text-muted w-16 text-right flex-shrink-0">
                  {formatBytes(entry.size)}
                </span>
                <span className="w-20 text-right flex-shrink-0">
                  {(entry.is_executable || entry.is_script) ? (
                    <span className={`text-[10px] font-semibold ${entry.is_executable ? 'text-red-400' : 'text-orange-400'}`}>
                      {entry.is_executable ? '⚡ EXE' : '📜 SCRIPT'}
                    </span>
                  ) : (
                    <span className="text-[10px] text-muted">.{entry.extension || '?'}</span>
                  )}
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Macros */}
      {(macros.has_macros || macros.has_javascript || macros.has_launch_action || macros.has_open_action) && (
        <Card title={t.macros}>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <MacroFlag label="VBA Macro" active={macros.has_macros} level="high" />
              <MacroFlag label="PDF JavaScript" active={macros.has_javascript} level="high" />
              <MacroFlag label="/Launch Action" active={macros.has_launch_action} level="critical" />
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
          ? 'bg-red-500/10 border-red-500/20'
          : level === 'high'
          ? 'bg-orange-500/10 border-orange-500/20'
          : 'bg-amber-500/10 border-amber-500/20'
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
      className={`text-[11px] font-medium ${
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
