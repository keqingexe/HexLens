import React, { useEffect, useState } from 'react';
import { riskColor } from '../../lib/utils';
import { Translations } from '../../i18n';

interface RiskGaugeProps {
  score: number;
  level: string;
  t: Translations;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, level, t }) => {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const id = requestAnimationFrame(() => setAnimatedScore(score));
    return () => cancelAnimationFrame(id);
  }, [score]);

  const radius = 52;
  const stroke = 5.5;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * (240 / 360);
  const offset = arcLength - (arcLength * animatedScore) / 100;
  const color = riskColor(score);

  const levelLabel = (() => {
    switch (level.toUpperCase()) {
      case 'CLEAN': return t.clean;
      case 'LOW': return t.low;
      case 'MEDIUM': return t.medium;
      case 'HIGH': return t.high;
      case 'CRITICAL': return t.critical;
      default: return level;
    }
  })();

  return (
    <div className="flex flex-col items-center gap-2.5">
      <div className="relative">
        <svg
          width="136"
          height="136"
          viewBox="0 0 136 136"
          className="overflow-visible"
          style={{ transform: 'rotate(-210deg)' }}
        >
          <circle
            cx="68"
            cy="68"
            r={radius}
            fill="none"
            stroke="rgba(255,255,255,0.06)"
            strokeWidth={stroke}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />
          <circle
            cx="68"
            cy="68"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeDashoffset={offset}
            strokeLinecap="round"
            className="risk-gauge-arc"
            style={{
              filter: `drop-shadow(0 0 8px ${color}55)`,
            }}
          />
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="text-4xl font-bold tabular-nums tracking-tight"
            style={{ color }}
          >
            {score}
          </span>
          <span className="text-[10px] text-muted uppercase tracking-widest mt-0.5">
            {t.riskIndex}
          </span>
        </div>
      </div>

      <div
        className="px-3.5 py-1 rounded-full text-[11px] font-semibold tracking-wider"
        style={{
          color,
          background: `${color}16`,
          border: `1px solid ${color}33`,
        }}
      >
        {levelLabel}
      </div>
    </div>
  );
};
