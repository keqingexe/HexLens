import React from 'react';
import {
  LayoutDashboard,
  BarChart2,
  Binary,
  EyeOff,
  Globe,
  FileText,
  type LucideIcon,
} from 'lucide-react';
import { TabId, AnalysisReport, Language } from '../../types';
import { HexLensLogo } from '../ui/Logo';
import { LanguageSelector } from '../ui/LanguageSelector';
import { Translations } from '../../i18n';
import { formatBytes, fileKindLabel, riskColor } from '../../lib/utils';

interface SidebarProps {
  activeTab: TabId;
  onTabChange: (tab: TabId) => void;
  report: AnalysisReport | null;
  language: Language;
  onLanguageChange: (lang: Language) => void;
  t: Translations;
}

const TABS: { id: TabId; icon: LucideIcon; labelKey: keyof Translations }[] = [
  { id: 'overview', icon: LayoutDashboard, labelKey: 'overview' },
  { id: 'structure', icon: BarChart2, labelKey: 'structureEntropy' },
  { id: 'hex', icon: Binary, labelKey: 'hexInspector' },
  { id: 'hidden', icon: EyeOff, labelKey: 'hiddenPolyglot' },
  { id: 'network', icon: Globe, labelKey: 'networkIoc' },
  { id: 'strings', icon: FileText, labelKey: 'stringsScript' },
];

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  report,
  language,
  onLanguageChange,
  t,
}) => {
  return (
    <aside className="flex flex-col h-full w-56 flex-shrink-0 border-r border-white/[0.07] bg-anthracite overflow-hidden">
      {/* Logo + app name */}
      <div className="flex items-center gap-3 px-4 py-4 border-b border-white/[0.055]">
        <HexLensLogo size={30} />
        <div className="min-w-0">
          <div className="text-sm font-semibold text-primary tracking-tight">{t.appName}</div>
          <div className="text-[10px] text-muted leading-tight truncate">{t.appSubtitle}</div>
        </div>
      </div>

      {/* Section jump nav */}
      <nav className="flex-1 py-3 px-2 space-y-0.5 overflow-y-auto">
        {TABS.map(({ id, icon: Icon, labelKey }) => {
          const isActive = activeTab === id;
          return (
            <button
              key={id}
              onClick={() => onTabChange(id)}
              disabled={!report}
              className={[
                'sidebar-item w-full flex items-center gap-3 px-3 py-2 text-xs',
                'transition-gpu-fast disabled:opacity-40 disabled:cursor-default',
                isActive && report
                  ? 'active bg-blue-500/10 text-primary'
                  : 'text-secondary hover:bg-white/[0.04] hover:text-primary',
              ].join(' ')}
            >
              <Icon
                size={14}
                strokeWidth={isActive && report ? 2 : 1.5}
                className={isActive && report ? 'text-blue-400' : ''}
              />
              <span className={`truncate ${isActive && report ? 'font-medium' : ''}`}>
                {t[labelKey] as string}
              </span>
            </button>
          );
        })}
      </nav>

      {/* File metadata summary */}
      {report && (
        <div className="px-3.5 py-3 border-t border-white/[0.055] space-y-2 animate-scale-in">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-muted uppercase tracking-widest">
              {t.fileIdentity}
            </span>
            <span
              className="text-[10px] font-bold px-1.5 py-0.5 rounded tabular-nums"
              style={{
                color: riskColor(report.risk.score),
                background: `${riskColor(report.risk.score)}18`,
              }}
            >
              {report.risk.score}
            </span>
          </div>

          <div className="space-y-1">
            <MetaItem label={t.fileName} value={report.file_info.name} truncate />
            <MetaItem label={t.fileSize} value={formatBytes(report.file_info.size)} />
            <MetaItem label={t.detectedType} value={fileKindLabel(report.magic.detected_kind)} />
            {report.magic.mismatch && (
              <div className="mt-1.5 px-2 py-1 rounded bg-red-500/10 border border-red-500/20">
                <p className="text-[10px] text-red-400 font-medium leading-tight">
                  ⚠ {t.extensionMismatchShort}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Language selector */}
      <div className="px-3.5 py-3 border-t border-white/[0.055] flex items-center justify-between">
        <span className="text-[10px] text-muted uppercase tracking-widest">{t.language}</span>
        <LanguageSelector language={language} onChange={onLanguageChange} />
      </div>
    </aside>
  );
};

const MetaItem: React.FC<{ label: string; value: string; truncate?: boolean }> = ({
  label,
  value,
  truncate,
}) => (
  <div className="flex items-start gap-1.5">
    <span className="text-[10px] text-muted flex-shrink-0 w-16 leading-4 truncate">{label}</span>
    <span
      className={`text-[10px] text-secondary leading-4 ${truncate ? 'truncate' : ''}`}
      title={value}
    >
      {value}
    </span>
  </div>
);
