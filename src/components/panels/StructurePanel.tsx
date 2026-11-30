import React from 'react';
import { AnalysisReport } from '../../types';
import { Translations } from '../../i18n';
import { EntropyChart } from '../ui/EntropyChart';
import { Card, InfoRow } from '../ui/index';
import { formatBytes, entropyColor } from '../../lib/utils';

interface StructurePanelProps {
  report: AnalysisReport;
  t: Translations;
}

export const StructurePanel: React.FC<StructurePanelProps> = ({ report, t }) => {
  const { entropy, elf_info, pe_info } = report;

  return (
    <div className="p-5 space-y-4 h-full overflow-y-auto">
      {/* Entropy */}
      <Card title={`${t.entropy} (Shannon)`}>
        <EntropyChart entropy={entropy} t={t} />
      </Card>

      {/* ELF details */}
      {elf_info && (
        <div className="grid grid-cols-2 gap-4">
          <Card title={t.elfDetails}>
            <InfoRow label={t.arch} value={elf_info.arch} />
            <InfoRow label={t.entryPoint} value={elf_info.entry_point} mono />
            <InfoRow
              label={t.stripped}
              value={
                <span className={elf_info.is_stripped ? 'text-orange-400' : 'text-emerald-400'}>
                  {elf_info.is_stripped ? t.yes : t.no}
                </span>
              }
            />
            <InfoRow
              label={t.nx}
              value={
                <span className={elf_info.has_nx ? 'text-emerald-400' : 'text-orange-400'}>
                  {elf_info.has_nx ? t.yes : t.no}
                </span>
              }
            />
            <InfoRow
              label={t.pie}
              value={
                <span className={elf_info.has_pie ? 'text-emerald-400' : 'text-orange-400'}>
                  {elf_info.has_pie ? t.yes : t.no}
                </span>
              }
            />
            <InfoRow
              label={t.relro}
              value={
                <span className={elf_info.has_relro ? 'text-emerald-400' : 'text-orange-400'}>
                  {elf_info.has_relro ? t.yes : t.no}
                </span>
              }
            />
            {elf_info.interpreter && (
              <InfoRow label="Interpreter" value={elf_info.interpreter} mono />
            )}
          </Card>

          <div className="space-y-4">
            {/* Sections */}
            <Card title={t.sections}>
              <div className="space-y-1 max-h-32 overflow-y-auto">
                {elf_info.sections.map((s, i) => (
                  <div key={i} className="flex items-center justify-between py-1 border-b border-white/[0.04] last:border-0">
                    <span className="text-xs font-mono text-secondary">{s.name}</span>
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-mono text-muted">{s.flags}</span>
                      <span className="text-[10px] text-muted">{formatBytes(s.size)}</span>
                    </div>
                  </div>
                ))}
              </div>
            </Card>

            {/* Dynamic libs */}
            {elf_info.dynamic_libs.length > 0 && (
              <Card title={t.dynamicLibs}>
                <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                  {elf_info.dynamic_libs.map((lib, i) => (
                    <span
                      key={i}
                      className="text-[10px] font-mono px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.06] text-secondary"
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

      {/* PE details */}
      {pe_info && (
        <div className="grid grid-cols-2 gap-4">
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
                <span className={pe_info.has_signature ? 'text-emerald-400' : 'text-orange-400'}>
                  {pe_info.has_signature ? '✓ Signed' : '✗ Unsigned'}
                </span>
              }
            />
            <InfoRow label="Timestamp" value={pe_info.timestamp} mono />
          </Card>

          <div className="space-y-4">
            {/* PE Sections with entropy */}
            <Card title={t.sections}>
              <div className="space-y-1 max-h-40 overflow-y-auto">
                <div className="flex items-center gap-2 pb-1 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest">
                  <span className="flex-1">Name</span>
                  <span className="w-16 text-right">Raw Size</span>
                  <span className="w-12 text-right">Entropy</span>
                </div>
                {pe_info.sections.map((s, i) => (
                  <div key={i} className="flex items-center gap-2 py-1 border-b border-white/[0.03] last:border-0">
                    <span className="flex-1 text-xs font-mono text-secondary">{s.name}</span>
                    <span className="text-[10px] text-muted w-16 text-right">{formatBytes(s.raw_size)}</span>
                    <span
                      className="text-[10px] font-mono w-12 text-right"
                      style={{ color: entropyColor(s.entropy) }}
                    >
                      {s.entropy.toFixed(2)}
                    </span>
                  </div>
                ))}
              </div>
            </Card>

            {/* Imports */}
            {pe_info.imports.length > 0 && (
              <Card title={t.imports}>
                <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                  {pe_info.imports.map((dll, i) => (
                    <span
                      key={i}
                      className="text-[10px] font-mono px-2 py-0.5 rounded bg-white/[0.04] border border-white/[0.06] text-secondary"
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

      {/* No binary info */}
      {!elf_info && !pe_info && (
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-6 text-center">
          <p className="text-xs text-muted">
            Bu dosya türü için yapısal ikili analiz mevcut değil
          </p>
        </div>
      )}
    </div>
  );
};
