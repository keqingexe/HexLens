import React, { useState } from 'react';
import { Copy, Check } from 'lucide-react';
import { copyToClipboard } from '../../lib/utils';
import { Translations } from '../../i18n';

interface HashRowProps {
  label: string;
  value: string;
  t: Translations;
}

export const HashRow: React.FC<HashRowProps> = ({ label, value, t }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await copyToClipboard(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="flex items-center gap-3 py-2 border-b border-white/[0.05] last:border-0 group">
      <span className="w-16 text-[10px] font-semibold text-muted flex-shrink-0 font-mono uppercase tracking-widest">
        {label}
      </span>
      <span className="flex-1 hash-value truncate font-mono text-[11px] select-all">
        {value}
      </span>
      <button
        onClick={handleCopy}
        title={copied ? t.copied : t.copy}
        className={[
          'flex items-center gap-1 flex-shrink-0 px-2 py-1 rounded-md text-[10px]',
          'border transition-gpu-fast',
          copied
            ? 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10'
            : 'text-muted border-transparent hover:border-white/[0.08] hover:bg-white/[0.04] hover:text-primary',
        ].join(' ')}
      >
        {copied ? (
          <>
            <Check size={11} strokeWidth={2.5} />
            <span>{t.copied}</span>
          </>
        ) : (
          <Copy size={11} strokeWidth={1.6} />
        )}
      </button>
    </div>
  );
};

interface SeverityBadgeProps {
  level: string;
  t?: Translations;
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ level, t }) => {
  const upper = level.toUpperCase();
  const cls = (() => {
    switch (upper) {
      case 'CRITICAL': return 'severity-bg-critical severity-critical';
      case 'HIGH': return 'severity-bg-high severity-high';
      case 'MEDIUM': return 'severity-bg-medium severity-medium';
      case 'LOW': return 'severity-bg-low severity-low';
      case 'CLEAN': return 'severity-bg-clean severity-clean';
      default: return 'severity-bg-info severity-info';
    }
  })();

  const label = t
    ? (() => {
        switch (upper) {
          case 'CRITICAL': return t.critical;
          case 'HIGH': return t.high;
          case 'MEDIUM': return t.medium;
          case 'LOW': return t.low;
          case 'INFO': return t.info;
          case 'CLEAN': return t.clean;
          default: return upper;
        }
      })()
    : upper;

  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold tracking-wider flex-shrink-0 ${cls}`}>
      {label}
    </span>
  );
};

interface CardProps {
  title: string;
  children: React.ReactNode;
  className?: string;
  titleRight?: React.ReactNode;
}

export const Card: React.FC<CardProps> = ({ title, children, className = '', titleRight }) => (
  <div className={`bento-card overflow-hidden ${className}`}>
    <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.055]">
      <h3 className="text-[11px] font-semibold text-secondary uppercase tracking-widest">{title}</h3>
      {titleRight}
    </div>
    <div className="p-4">{children}</div>
  </div>
);

interface InfoRowProps {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}

export const InfoRow: React.FC<InfoRowProps> = ({ label, value, mono }) => (
  <div className="flex items-start justify-between gap-4 py-1.5 border-b border-white/[0.04] last:border-0">
    <span className="text-xs text-muted flex-shrink-0 w-32">{label}</span>
    <span className={`text-xs text-secondary text-right flex-1 break-all ${mono ? 'font-mono' : ''}`}>
      {value}
    </span>
  </div>
);
