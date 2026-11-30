import React, { useState, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { AnalysisReport, TabId } from './types';
import { useLanguage } from './hooks/useLanguage';
import { Sidebar } from './components/sidebar/Sidebar';
import { DropZone } from './components/ui/DropZone';
import { OverviewPanel } from './components/panels/OverviewPanel';
import { StructurePanel } from './components/panels/StructurePanel';
import { HiddenPanel } from './components/panels/HiddenPanel';
import { NetworkPanel } from './components/panels/NetworkPanel';
import { StringsPanel } from './components/panels/StringsPanel';
import { downloadJson } from './lib/utils';
import { Download, RefreshCw, Loader2 } from 'lucide-react';

export default function App() {
  const { language, setLanguage, t } = useLanguage();
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFile = useCallback(async (path: string) => {
    setLoading(true);
    setError(null);
    setReport(null);
    setActiveTab('overview');
    try {
      const result = await invoke<AnalysisReport>('analyze_file', { path });
      setReport(result);
    } catch (err) {
      setError(String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  const handleExport = useCallback(() => {
    if (!report) return;
    const filename = `hexlens_${report.file_info.name}_${Date.now()}.json`;
    downloadJson(report, filename);
  }, [report]);

  const handleReset = useCallback(() => {
    setReport(null);
    setError(null);
    setActiveTab('overview');
  }, []);

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-obsidian">
      {/* Sidebar */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        report={report}
        language={language}
        onLanguageChange={setLanguage}
        t={t}
      />

      {/* Main content */}
      <main className="flex-1 flex flex-col overflow-hidden bg-obsidian">
        {/* Top bar */}
        <header className="flex items-center justify-between px-5 py-3 border-b border-white/[0.06] flex-shrink-0 h-12">
          <div className="flex items-center gap-2">
            {report && (
              <>
                <span className="text-xs font-medium text-secondary">{report.file_info.name}</span>
                <span className="text-muted">·</span>
                <span className="text-xs text-muted">{activeTab === 'overview' ? t.overview : activeTab === 'structure' ? t.structureEntropy : activeTab === 'hidden' ? t.hiddenPolyglot : activeTab === 'network' ? t.networkIoc : t.stringsScript}</span>
              </>
            )}
          </div>

          <div className="flex items-center gap-2">
            {report && (
              <>
                <button
                  onClick={handleExport}
                  className={[
                    'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium',
                    'border border-white/[0.08] bg-white/[0.03]',
                    'text-secondary hover:text-primary hover:bg-white/[0.06] transition-gpu-fast',
                  ].join(' ')}
                >
                  <Download size={12} strokeWidth={1.5} />
                  {t.exportJson}
                </button>
                <button
                  onClick={handleReset}
                  className={[
                    'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium',
                    'border border-white/[0.08] bg-white/[0.03]',
                    'text-secondary hover:text-primary hover:bg-white/[0.06] transition-gpu-fast',
                  ].join(' ')}
                >
                  <RefreshCw size={12} strokeWidth={1.5} />
                  {t.newAnalysis}
                </button>
              </>
            )}
          </div>
        </header>

        {/* Panel area */}
        <div className="flex-1 overflow-hidden">
          {/* Loading */}
          {loading && (
            <div className="flex flex-col items-center justify-center h-full gap-4">
              <div className="relative">
                <Loader2 size={32} className="text-blue-400/60 animate-spin" strokeWidth={1.5} />
              </div>
              <div className="text-center">
                <p className="text-sm font-medium text-secondary">{t.analyzing}</p>
                <p className="text-xs text-muted mt-1">Static analysis in progress…</p>
              </div>
            </div>
          )}

          {/* Error */}
          {!loading && error && (
            <div className="flex flex-col items-center justify-center h-full gap-4 p-8">
              <div className="text-center max-w-md">
                <p className="text-sm font-semibold text-red-400 mb-2">{t.errorAnalysis}</p>
                <p className="text-xs text-secondary bg-red-500/8 border border-red-500/15 rounded-xl px-4 py-3 font-mono break-all">
                  {error}
                </p>
                <button
                  onClick={handleReset}
                  className="mt-4 px-4 py-2 rounded-lg text-xs font-medium border border-white/[0.08] text-secondary hover:text-primary transition-gpu-fast"
                >
                  {t.newAnalysis}
                </button>
              </div>
            </div>
          )}

          {/* Drop zone */}
          {!loading && !error && !report && (
            <DropZone t={t} onFile={handleFile} />
          )}

          {/* Report panels */}
          {!loading && !error && report && (
            <>
              {activeTab === 'overview' && <OverviewPanel report={report} t={t} />}
              {activeTab === 'structure' && <StructurePanel report={report} t={t} />}
              {activeTab === 'hidden' && <HiddenPanel report={report} t={t} />}
              {activeTab === 'network' && <NetworkPanel report={report} t={t} />}
              {activeTab === 'strings' && <StringsPanel report={report} t={t} />}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
