import React from 'react';
import { AnalysisReport } from '../../types';
import { Translations } from '../../i18n';
import { RiskGauge } from '../ui/RiskGauge';
import { Card, HashRow, InfoRow, SeverityBadge } from '../ui/index';
import { formatBytes, fileKindLabel, formatOffset, severityColor } from '../../lib/utils';
import { AlertTriangle, Clock, Shield } from 'lucide-react';

interface OverviewPanelProps {
  report: AnalysisReport;
  t: Translations;
}

export const OverviewPanel: React.FC<OverviewPanelProps> = ({ report, t }) => {
  const { file_info, magic, hashes, risk, macros, polyglot } = report;

  return (
    <div className="grid grid-cols-12 gap-4 p-5 h-full overflow-y-auto">
      {/* Left column */}
      <div className="col-span-4 flex flex-col gap-4">
        {/* Risk gauge */}
        <Card title={t.riskIndex}>
          <div className="flex justify-center py-2">
            <RiskGauge score={risk.score} level={risk.level} t={t} />
          </div>
        </Card>

        {/* File identity */}
        <Card title={t.fileIdentity}>
          <div className="space-y-0">
            <InfoRow label={t.fileName} value={file_info.name} />
            <InfoRow label={t.fileSize} value={formatBytes(file_info.size)} />
            <InfoRow
              label={t.detectedType}
              value={fileKindLabel(magic.detected_kind)}
            />
            <InfoRow
              label={t.extensionDeclared}
              value={file_info.extension ? `.${file_info.extension}` : '—'}
              mono
            />
            <InfoRow
              label="Magic Bytes"
              value={
                <span className="font-mono text-[10px]">{magic.magic_bytes_hex}</span>
              }
            />
            <InfoRow
              label={t.analysisDuration}
              value={
                <span className="flex items-center gap-1 justify-end">
                  <Clock size={10} className="text-muted" />
                  {report.analysis_duration_ms}ms
                </span>
              }
            />
          </div>

          {/* Extension mismatch warning */}
          {magic.mismatch && (
            <div className="mt-3 flex items-start gap-2 px-3 py-2.5 rounded-lg bg-red-500/10 border border-red-500/20">
              <AlertTriangle size={13} className="text-red-400 flex-shrink-0 mt-0.5" strokeWidth={2} />
              <div>
                <p className="text-xs font-semibold text-red-400">{t.extensionMismatch}</p>
                {magic.mismatch_detail && (
                  <p className="text-[11px] text-red-400/70 mt-0.5 leading-relaxed">
                    {magic.mismatch_detail}
                  </p>
                )}
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Right column */}
      <div className="col-span-8 flex flex-col gap-4">
        {/* Hashes */}
        <Card title={t.hashes}>
          <div>
            <HashRow label="MD5" value={hashes.md5} t={t} />
            <HashRow label="SHA-1" value={hashes.sha1} t={t} />
            <HashRow label="SHA-256" value={hashes.sha256} t={t} />
          </div>
        </Card>

        {/* Quick status row */}
        <div className="grid grid-cols-3 gap-3">
          <StatusCard
            label="Makro / Script"
            active={macros.has_macros || macros.has_javascript || macros.has_launch_action}
            activeLabel="TESPİT EDİLDİ"
            inactiveLabel="TEMİZ"
            level={macros.has_launch_action ? 'CRITICAL' : macros.has_macros ? 'HIGH' : 'MEDIUM'}
          />
          <StatusCard
            label="Polyglot / Gizli"
            active={polyglot.trailing_data_detected || polyglot.suspicious_archive_entries.length > 0}
            activeLabel="TESPİT EDİLDİ"
            inactiveLabel="TEMİZ"
            level="HIGH"
          />
          <StatusCard
            label="IOC Bulgusu"
            active={report.iocs.some((i) => i.severity === 'CRITICAL' || i.severity === 'HIGH')}
            activeLabel={`${report.iocs.length} BULGU`}
            inactiveLabel={report.iocs.length > 0 ? `${report.iocs.length} BULGU` : 'TEMİZ'}
            level="HIGH"
          />
        </div>

        {/* Risk factors table */}
        <Card
          title={t.riskFactors}
          className="flex-1"
          titleRight={
            <div className="flex items-center gap-1 text-muted">
              <Shield size={11} />
              <span className="text-[10px]">{risk.factors.length} faktör</span>
            </div>
          }
        >
          <div className="space-y-1 max-h-56 overflow-y-auto pr-1">
            {risk.factors.length === 0 ? (
              <p className="text-xs text-muted text-center py-4">
                Risk faktörü bulunamadı
              </p>
            ) : (
              risk.factors.map((f, i) => (
                <div
                  key={i}
                  className="flex items-start gap-2.5 py-1.5 px-2 rounded-lg data-row"
                >
                  <SeverityBadge level={f.severity} />
                  <span className="text-xs text-secondary flex-1 leading-relaxed">
                    {f.description}
                  </span>
                  <span className="text-xs font-semibold text-muted flex-shrink-0">
                    +{f.weight}
                  </span>
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
};

const StatusCard: React.FC<{
  label: string;
  active: boolean;
  activeLabel: string;
  inactiveLabel: string;
  level: string;
}> = ({ label, active, activeLabel, inactiveLabel, level }) => (
  <div
    className={[
      'rounded-xl p-3 border',
      active
        ? level === 'CRITICAL'
          ? 'bg-red-500/8 border-red-500/20'
          : level === 'HIGH'
          ? 'bg-orange-500/8 border-orange-500/20'
          : 'bg-amber-500/8 border-amber-500/20'
        : 'bg-white/[0.02] border-white/[0.06]',
    ].join(' ')}
  >
    <p className="text-[10px] text-muted uppercase tracking-widest mb-1">{label}</p>
    <p
      className={[
        'text-xs font-semibold',
        active ? (level === 'CRITICAL' ? 'text-red-400' : level === 'HIGH' ? 'text-orange-400' : 'text-amber-400') : 'text-emerald-400',
      ].join(' ')}
    >
      {active ? activeLabel : inactiveLabel}
    </p>
  </div>
);
