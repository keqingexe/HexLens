import React from 'react';
import { riskColor } from '../../lib/utils';
import { Translations } from '../../i18n';

interface RiskGaugeProps {
  score: number;
  level: string;
  t: Translations;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, level, t }) => {
  const radius = 54;
  const stroke = 5;
  const circumference = 2 * Math.PI * radius;
  // Arc: 240 degrees (from 150deg to 390deg = -210deg start)
  const arcLength = circumference * (240 / 360);
  const offset = arcLength - (arcLength * score) / 100;
  const color = riskColor(score);

  // Label from t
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
    <div className="flex flex-col items-center gap-3">
      <div className="relative">
        <svg
          width="140"
          height="140"
          viewBox="0 0 140 140"
          className="overflow-visible"
          style={{ transform: 'rotate(-210deg)' }}
        >
          {/* Background track */}
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="rgba(255,255,255,0.05)"
            strokeWidth={stroke}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
          />
          {/* Filled arc */}
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeDashoffset={offset}
            strokeLinecap="round"
            className="risk-gauge-arc"
            style={{
              filter: `drop-shadow(0 0 6px ${color}60)`,
            }}
          />
        </svg>

        {/* Center text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="text-4xl font-bold tabular-nums"
            style={{ color, textShadow: `0 0 20px ${color}40` }}
          >
            {score}
          </span>
          <span className="text-[10px] text-muted uppercase tracking-widest mt-1">
            {t.riskIndex}
          </span>
        </div>
      </div>

      {/* Level badge */}
      <div
        className="px-3 py-1 rounded-full text-[11px] font-semibold tracking-wider"
        style={{
          color,
          background: `${color}18`,
          border: `1px solid ${color}30`,
        }}
      >
        {levelLabel}
      </div>
    </div>
  );
};
