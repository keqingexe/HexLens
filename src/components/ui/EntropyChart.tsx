import React, { useMemo } from 'react';
import { EntropyResult } from '../../types';
import { entropyColor } from '../../lib/utils';
import { Translations } from '../../i18n';

interface EntropyChartProps {
  entropy: EntropyResult;
  t: Translations;
}

export const EntropyChart: React.FC<EntropyChartProps> = ({ entropy, t }) => {
  const blocks = entropy.blocks;

  // Downsample if too many blocks
  const sampled = useMemo(() => {
    const maxBars = 200;
    if (blocks.length <= maxBars) return blocks;
    const step = Math.ceil(blocks.length / maxBars);
    const result = [];
    for (let i = 0; i < blocks.length; i += step) {
      const slice = blocks.slice(i, i + step);
      const avg = slice.reduce((s, b) => s + b.entropy, 0) / slice.length;
      result.push({ offset: blocks[i].offset, entropy: avg });
    }
    return result;
  }, [blocks]);

  const overallColor = entropyColor(entropy.overall);
  const statusLabel = entropy.is_encrypted
    ? t.encrypted
    : entropy.is_packed
    ? t.packed
    : t.normal;

  return (
    <div className="space-y-3">
      {/* Overall + status */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span
            className="text-2xl font-bold tabular-nums"
            style={{ color: overallColor }}
          >
            {entropy.overall.toFixed(3)}
          </span>
          <span className="text-xs text-muted">/ 8.0</span>
        </div>
        <span
          className="text-[10px] font-semibold px-2 py-0.5 rounded-full tracking-wider"
          style={{
            color: overallColor,
            background: `${overallColor}18`,
            border: `1px solid ${overallColor}30`,
          }}
        >
          {statusLabel}
        </span>
      </div>

      {/* Bar chart */}
      <div
        className="w-full h-16 flex items-end gap-px rounded-lg overflow-hidden bg-white/[0.02] p-1"
        title={t.entropy}
      >
        {sampled.map((block, i) => {
          const h = Math.max(2, (block.entropy / 8.0) * 100);
          const color = entropyColor(block.entropy);
          return (
            <div
              key={i}
              className="entropy-bar animate-bar flex-1"
              style={{
                height: `${h}%`,
                background: color,
                opacity: 0.72 + (block.entropy / 8.0) * 0.28,
                animationDelay: `${Math.min(i * 4, 240)}ms`,
              }}
              title={`Offset: 0x${block.offset.toString(16).toUpperCase()}\nEntropy: ${block.entropy.toFixed(3)}`}
            />
          );
        })}
      </div>

      {/* Legend */}
      <div className="flex items-center gap-4 text-[10px] text-muted">
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-emerald-500 opacity-80" />
          0–4.0: {t.normal}
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-amber-500 opacity-80" />
          4.0–7.0: {t.packed}
        </span>
        <span className="flex items-center gap-1.5">
          <span className="w-2 h-2 rounded-full bg-red-500 opacity-80" />
          7.0–8.0: {t.encrypted}
        </span>
      </div>
    </div>
  );
};
