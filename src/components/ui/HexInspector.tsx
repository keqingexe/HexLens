import React, { useMemo } from 'react';
import { Translations } from '../../i18n';

interface HexInspectorProps {
  headerBytes: number[];
  byteHistogram: number[];
  t: Translations;
}

export const HexInspector: React.FC<HexInspectorProps> = ({
  headerBytes,
  byteHistogram,
  t,
}) => {
  const rows = useMemo(() => {
    const out: { offset: number; bytes: number[] }[] = [];
    for (let i = 0; i < headerBytes.length; i += 16) {
      out.push({ offset: i, bytes: headerBytes.slice(i, i + 16) });
    }
    return out;
  }, [headerBytes]);

  const maxBucket = useMemo(
    () => Math.max(1, ...byteHistogram),
    [byteHistogram]
  );

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      {/* Hex + ASCII Dump (first 256 bytes) */}
      <div className="xl:col-span-8 bento-card overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.06]">
          <h3 className="text-[11px] font-semibold text-secondary uppercase tracking-widest">
            {t.hexHeaderPreview}
          </h3>
          <span className="text-[10px] font-mono text-muted">
            {t.first256Bytes} ({headerBytes.length} B)
          </span>
        </div>

        <div className="p-3 overflow-x-auto">
          <div className="font-mono text-[11px] leading-[1.65] min-w-[560px]">
            {rows.map((row) => (
              <div
                key={row.offset}
                className="flex items-center gap-3 px-2 py-0.5 rounded hover:bg-white/[0.03] transition-gpu-fast"
              >
                {/* Offset */}
                <span className="text-muted/80 select-none w-16 flex-shrink-0">
                  {row.offset.toString(16).toUpperCase().padStart(8, '0')}
                </span>

                {/* Hex bytes */}
                <div className="flex items-center gap-1.5 flex-1">
                  {Array.from({ length: 16 }).map((_, idx) => {
                    const b = row.bytes[idx];
                    if (b === undefined) {
                      return (
                        <span key={idx} className="w-[18px] text-center opacity-0">
                          00
                        </span>
                      );
                    }
                    const isNull = b === 0;
                    const isAscii = b >= 0x20 && b <= 0x7e;
                    return (
                      <span
                        key={idx}
                        className={[
                          'w-[18px] text-center',
                          idx === 7 ? 'mr-1.5' : '',
                          isNull
                            ? 'text-muted/40'
                            : isAscii
                            ? 'text-blue-300/90'
                            : 'text-secondary/85',
                        ].join(' ')}
                      >
                        {b.toString(16).toUpperCase().padStart(2, '0')}
                      </span>
                    );
                  })}
                </div>

                {/* ASCII column */}
                <div className="pl-3 border-l border-white/[0.06] text-secondary/90 tracking-wider w-40 flex-shrink-0">
                  {row.bytes.map((b, idx) => {
                    const printable = b >= 0x20 && b <= 0x7e;
                    return (
                      <span
                        key={idx}
                        className={printable ? 'text-primary/90' : 'text-muted/35'}
                      >
                        {printable ? String.fromCharCode(b) : '.'}
                      </span>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 16-bucket Byte Distribution Histogram */}
      <div className="xl:col-span-4 bento-card flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.06]">
          <h3 className="text-[11px] font-semibold text-secondary uppercase tracking-widest">
            {t.byteDistribution}
          </h3>
          <span className="text-[10px] font-mono text-muted">16 bins</span>
        </div>

        <div className="p-4 flex-1 flex flex-col justify-between gap-3">
          <div className="flex items-end gap-1.5 h-44 pt-2">
            {byteHistogram.map((count, i) => {
              const pct = Math.max(4, Math.round((count / maxBucket) * 100));
              const isAsciiRange = i >= 2 && i <= 7;
              return (
                <div key={i} className="flex-1 flex flex-col items-center gap-1.5 h-full justify-end group">
                  <div
                    className="w-full rounded-t entropy-bar animate-bar"
                    style={{
                      height: `${pct}%`,
                      animationDelay: `${i * 22}ms`,
                      background: isAsciiRange
                        ? 'linear-gradient(180deg, rgba(59,130,246,0.85) 0%, rgba(59,130,246,0.3) 100%)'
                        : i === 0
                        ? 'linear-gradient(180deg, rgba(16,185,129,0.75) 0%, rgba(16,185,129,0.25) 100%)'
                        : 'linear-gradient(180deg, rgba(160,160,176,0.6) 0%, rgba(160,160,176,0.18) 100%)',
                    }}
                    title={`0x${(i * 16).toString(16).toUpperCase().padStart(2, '0')}–0x${(i * 16 + 15)
                      .toString(16)
                      .toUpperCase()
                      .padStart(2, '0')}: ${count.toLocaleString()}`}
                  />
                  <span className="text-[9px] font-mono text-muted group-hover:text-secondary transition-gpu-fast">
                    {i.toString(16).toUpperCase()}x
                  </span>
                </div>
              );
            })}
          </div>

          <div className="flex items-center justify-between text-[10px] text-muted pt-2 border-t border-white/[0.05]">
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400/80" /> 0x00–0x0F (Null/Ctrl)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-blue-400/85" /> 0x20–0x7F (ASCII)
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-zinc-400/70" /> 0x80–0xFF (High)
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
