import React, { useState, useMemo } from 'react';
import { AnalysisReport, IocEntry, IocKind } from '../../types';
import { Translations } from '../../i18n';
import { SeverityBadge } from '../ui/index';
import { formatOffset, severityColor } from '../../lib/utils';
import { Search, Globe, Wifi, Terminal, Binary, Link } from 'lucide-react';

interface NetworkPanelProps {
  report: AnalysisReport;
  t: Translations;
}

const IOC_KIND_LABEL: Record<IocKind, string> = {
  IPV4: 'IPv4',
  URL: 'URL',
  DOMAIN: 'Domain',
  BASE64_BLOB: 'Base64',
  DANGEROUS_CALL: 'Dangerous Call',
  SUSPICIOUS_STRING: 'Suspicious',
};

const IOC_KIND_ICON: Record<IocKind, React.ComponentType<{ size?: number; className?: string; strokeWidth?: number }>> = {
  IPV4: Wifi,
  URL: Link,
  DOMAIN: Globe,
  BASE64_BLOB: Binary,
  DANGEROUS_CALL: Terminal,
  SUSPICIOUS_STRING: Search,
};

const KIND_OPTIONS: (IocKind | 'ALL')[] = [
  'ALL', 'DANGEROUS_CALL', 'URL', 'DOMAIN', 'IPV4', 'BASE64_BLOB',
];

export const NetworkPanel: React.FC<NetworkPanelProps> = ({ report, t }) => {
  const [search, setSearch] = useState('');
  const [kindFilter, setKindFilter] = useState<IocKind | 'ALL'>('ALL');

  const filtered = useMemo(() => {
    return report.iocs.filter((ioc) => {
      if (kindFilter !== 'ALL' && ioc.kind !== kindFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        return (
          ioc.value.toLowerCase().includes(q) ||
          (ioc.context?.toLowerCase().includes(q) ?? false)
        );
      }
      return true;
    });
  }, [report.iocs, search, kindFilter]);

  if (report.iocs.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-3 text-center p-8">
        <Globe size={36} className="text-muted/40" strokeWidth={1.5} />
        <p className="text-sm font-medium text-secondary">{t.noIocs}</p>
      </div>
    );
  }

  // Count by kind
  const counts = report.iocs.reduce(
    (acc, ioc) => {
      acc[ioc.kind] = (acc[ioc.kind] ?? 0) + 1;
      return acc;
    },
    {} as Record<string, number>
  );

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Summary strip */}
      <div className="flex items-center gap-2 px-5 py-3 border-b border-white/[0.05] flex-shrink-0 overflow-x-auto">
        {KIND_OPTIONS.filter((k) => k === 'ALL' || (counts[k] ?? 0) > 0).map((kind) => (
          <button
            key={kind}
            onClick={() => setKindFilter(kind)}
            className={[
              'flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium',
              'transition-gpu-fast border flex-shrink-0',
              kindFilter === kind
                ? 'bg-blue-500/15 border-blue-500/30 text-blue-300'
                : 'border-white/[0.06] text-muted hover:text-secondary hover:border-white/[0.1]',
            ].join(' ')}
          >
            <span>{kind === 'ALL' ? 'ALL' : IOC_KIND_LABEL[kind as IocKind]}</span>
            <span className="tabular-nums opacity-70">
              {kind === 'ALL' ? report.iocs.length : (counts[kind] ?? 0)}
            </span>
          </button>
        ))}

        {/* Search */}
        <div className="ml-auto flex items-center gap-2 bg-white/[0.03] border border-white/[0.07] rounded-lg px-2.5 py-1 flex-shrink-0">
          <Search size={11} className="text-muted" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.search}
            className="bg-transparent outline-none text-xs text-secondary placeholder:text-muted w-40"
          />
        </div>
      </div>

      {/* Table */}
      <div className="flex-1 overflow-y-auto">
        {/* Header */}
        <div className="flex items-center gap-3 px-5 py-2 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest sticky top-0 bg-[#09090b]">
          <span className="w-20 flex-shrink-0">{t.severity}</span>
          <span className="w-20 flex-shrink-0">Kind</span>
          <span className="flex-1">Value</span>
          <span className="w-32 flex-shrink-0 text-right">{t.offset}</span>
        </div>

        {filtered.length === 0 ? (
          <div className="flex items-center justify-center py-12">
            <p className="text-xs text-muted">{t.noIocs}</p>
          </div>
        ) : (
          filtered.map((ioc, i) => (
            <IocRow key={i} ioc={ioc} t={t} />
          ))
        )}
      </div>
    </div>
  );
};

const IocRow: React.FC<{ ioc: IocEntry; t: Translations }> = ({ ioc, t }) => {
  const Icon = IOC_KIND_ICON[ioc.kind];
  const [expanded, setExpanded] = useState(false);

  return (
    <div
      className="border-b border-white/[0.04] hover:bg-white/[0.015] transition-gpu-fast cursor-pointer"
      onClick={() => ioc.context && setExpanded((v) => !v)}
    >
      <div className="flex items-center gap-3 px-5 py-2.5">
        <div className="w-20 flex-shrink-0">
          <SeverityBadge level={ioc.severity} />
        </div>
        <div className="w-20 flex-shrink-0 flex items-center gap-1.5 text-muted">
          <Icon size={11} strokeWidth={1.5} />
          <span className="text-[10px]">{IOC_KIND_LABEL[ioc.kind]}</span>
        </div>
        <div className="flex-1 min-w-0">
          <span
            className={`text-xs font-mono truncate block ${
              ioc.kind === 'DANGEROUS_CALL'
                ? 'text-red-400'
                : ioc.kind === 'BASE64_BLOB'
                ? 'text-amber-400/80'
                : ioc.kind === 'URL'
                ? 'text-blue-400/80'
                : 'text-secondary'
            }`}
          >
            {ioc.value}
          </span>
        </div>
        <div className="w-32 flex-shrink-0 text-right">
          {ioc.offset != null && (
            <span className="text-[10px] font-mono text-muted">
              {formatOffset(ioc.offset)}
            </span>
          )}
        </div>
      </div>

      {/* Expanded context */}
      {expanded && ioc.context && (
        <div className="px-5 pb-2.5 ml-[6.5rem]">
          <div className="bg-white/[0.03] border border-white/[0.06] rounded-lg px-3 py-2">
            <p className="text-[11px] font-mono text-secondary/80 leading-relaxed break-all">
              {ioc.context}
            </p>
          </div>
        </div>
      )}
    </div>
  );
};
