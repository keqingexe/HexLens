import React, { useState, useMemo, useCallback } from 'react';
import { AnalysisReport, StringEntry } from '../../types';
import { Translations } from '../../i18n';
import { formatOffset } from '../../lib/utils';
import { Search, ChevronDown, ChevronUp } from 'lucide-react';

interface StringsPanelProps {
  report: AnalysisReport;
  t: Translations;
}

const PAGE_SIZE = 200;

export const StringsPanel: React.FC<StringsPanelProps> = ({ report, t }) => {
  const [search, setSearch] = useState('');
  const [minLen, setMinLen] = useState(6);
  const [page, setPage] = useState(0);
  const [sortField, setSortField] = useState<'offset' | 'length' | 'value'>('offset');
  const [sortAsc, setSortAsc] = useState(true);

  const filtered = useMemo(() => {
    let arr = report.strings.filter((s) => s.length >= minLen);
    if (search) {
      const q = search.toLowerCase();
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
  }, [report.strings, search, minLen, sortField, sortAsc]);

  const paged = useMemo(
    () => filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
    [filtered, page]
  );

  const totalPages = Math.ceil(filtered.length / PAGE_SIZE);

  const handleSort = useCallback(
    (field: typeof sortField) => {
      if (sortField === field) setSortAsc((v) => !v);
      else { setSortField(field); setSortAsc(true); }
      setPage(0);
    },
    [sortField]
  );

  const SortIcon = ({ field }: { field: typeof sortField }) =>
    sortField === field ? (
      sortAsc ? <ChevronUp size={10} /> : <ChevronDown size={10} />
    ) : null;

  return (
    <div className="flex flex-col h-full overflow-hidden">
      {/* Controls */}
      <div className="flex items-center gap-3 px-5 py-3 border-b border-white/[0.05] flex-shrink-0">
        {/* Search */}
        <div className="flex items-center gap-2 bg-white/[0.03] border border-white/[0.07] rounded-lg px-2.5 py-1.5 flex-1 max-w-xs">
          <Search size={11} className="text-muted flex-shrink-0" />
          <input
            type="text"
            value={search}
            onChange={(e) => { setSearch(e.target.value); setPage(0); }}
            placeholder={t.search}
            className="bg-transparent outline-none text-xs text-secondary placeholder:text-muted w-full"
          />
        </div>

        {/* Min length */}
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted">{t.minLength}:</span>
          <div className="flex items-center gap-1">
            {[4, 6, 8, 12, 20].map((n) => (
              <button
                key={n}
                onClick={() => { setMinLen(n); setPage(0); }}
                className={[
                  'px-2 py-0.5 rounded text-xs transition-gpu-fast border',
                  minLen === n
                    ? 'bg-blue-500/15 border-blue-500/30 text-blue-300'
                    : 'border-white/[0.06] text-muted hover:text-secondary',
                ].join(' ')}
              >
                {n}
              </button>
            ))}
          </div>
        </div>

        {/* Count */}
        <span className="text-xs text-muted ml-auto">
          {filtered.length.toLocaleString()} strings
        </span>
      </div>

      {/* Table */}
      <div className="flex-1 overflow-y-auto">
        {/* Header */}
        <div className="flex items-center gap-3 px-5 py-2 border-b border-white/[0.05] text-[10px] text-muted uppercase tracking-widest sticky top-0 bg-[#09090b]">
          <button
            className="w-28 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast flex-shrink-0"
            onClick={() => handleSort('offset')}
          >
            {t.offset} <SortIcon field="offset" />
          </button>
          <button
            className="w-16 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast flex-shrink-0"
            onClick={() => handleSort('length')}
          >
            {t.length} <SortIcon field="length" />
          </button>
          <span className="w-16 flex-shrink-0">Enc.</span>
          <button
            className="flex-1 text-left flex items-center gap-1 hover:text-secondary transition-gpu-fast"
            onClick={() => handleSort('value')}
          >
            {t.value} <SortIcon field="value" />
          </button>
        </div>

        {paged.length === 0 ? (
          <div className="flex items-center justify-center py-12">
            <p className="text-xs text-muted">{t.noStrings}</p>
          </div>
        ) : (
          paged.map((s, i) => <StringRow key={i} s={s} />)
        )}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-center gap-2 px-5 py-2.5 border-t border-white/[0.05] flex-shrink-0">
          <button
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            disabled={page === 0}
            className="px-3 py-1 rounded text-xs text-muted border border-white/[0.06] disabled:opacity-30 hover:text-secondary transition-gpu-fast"
          >
            ‹
          </button>
          <span className="text-xs text-muted">
            {page + 1} / {totalPages}
          </span>
          <button
            onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
            disabled={page === totalPages - 1}
            className="px-3 py-1 rounded text-xs text-muted border border-white/[0.06] disabled:opacity-30 hover:text-secondary transition-gpu-fast"
          >
            ›
          </button>
        </div>
      )}
    </div>
  );
};

const StringRow: React.FC<{ s: StringEntry }> = ({ s }) => (
  <div className="flex items-center gap-3 px-5 py-1.5 border-b border-white/[0.03] hover:bg-white/[0.015] transition-gpu-fast group">
    <span className="w-28 text-[10px] font-mono text-muted flex-shrink-0">
      {formatOffset(s.offset)}
    </span>
    <span className="w-16 text-[10px] font-mono text-muted flex-shrink-0">
      {s.length}
    </span>
    <span className="w-16 text-[10px] text-muted flex-shrink-0 uppercase tracking-wider">
      {s.encoding}
    </span>
    <span className="flex-1 text-xs font-mono text-secondary truncate">
      {s.value}
    </span>
  </div>
);
