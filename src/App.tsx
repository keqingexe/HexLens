import { useState, useCallback, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { AnalysisReport, TabId } from './types';
import { useLanguage } from './hooks/useLanguage';
import { Sidebar } from './components/sidebar/Sidebar';
import { DropZone } from './components/ui/DropZone';
import { UnifiedDashboard } from './components/panels/UnifiedDashboard';
import { downloadJson, formatBytes } from './lib/utils';
import { Download, RefreshCw, Loader2 } from 'lucide-react';

export default function App() {
  const { language, setLanguage, t } = useLanguage();
  const [activeTab, setActiveTab] = useState<TabId>('overview');
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [isNativeDragging, setIsNativeDragging] = useState(false);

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

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let active = true;

    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!active) return;
        if (event.payload.type === 'enter' || event.payload.type === 'over') {
          setIsNativeDragging(true);
        } else if (event.payload.type === 'drop') {
          setIsNativeDragging(false);
          const droppedPath = event.payload.paths?.[0];
          if (droppedPath) {
            void handleFile(droppedPath);
          }
        } else {
          setIsNativeDragging(false);
        }
      })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {
        // Ignore outside Tauri webview
      });

    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, [handleFile]);

  const handleTabJump = useCallback((tab: TabId) => {
    setActiveTab(tab);
    const el = document.getElementById(`section-${tab}`);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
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
    <div className="relative flex h-screen w-screen overflow-hidden bg-obsidian">
      {/* Native drag-drop overlay */}
      {isNativeDragging && (
        <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-obsidian/85 backdrop-blur-sm animate-scale-in">
          <div className="rounded-2xl border border-blue-500/45 bg-blue-500/10 px-12 py-9 text-center shadow-2xl">
            <p className="text-sm font-medium text-primary">{t.dropFile}</p>
            <p className="mt-1.5 text-xs text-secondary">{t.dropFileHint}</p>
          </div>
        </div>
      )}

      {/* Sidebar */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={handleTabJump}
        report={report}
        language={language}
        onLanguageChange={setLanguage}
        t={t}
      />

      {/* Main content */}
      <main className="flex-1 flex flex-col overflow-hidden bg-obsidian">
        {/* Top bar */}
        <header className="flex items-center justify-between px-5 border-b border-white/[0.06] flex-shrink-0 h-12 bg-obsidian/90 backdrop-blur-sm">
          <div className="flex items-center gap-2.5 min-w-0">
            {report ? (
              <>
                <span className="text-xs font-semibold text-primary truncate">
                  {report.file_info.name}
                </span>
                <span className="text-muted">·</span>
                <span className="text-[11px] font-mono text-muted flex-shrink-0">
                  {formatBytes(report.file_info.size)}
                </span>
              </>
            ) : (
              <span className="text-xs text-muted">{t.studioBadge}</span>
            )}
          </div>

          <div className="flex items-center gap-2 flex-shrink-0">
            {report && (
              <>
                <button
                  onClick={handleExport}
                  className={[
                    'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium',
                    'border border-white/[0.08] bg-white/[0.03]',
                    'text-secondary hover:text-primary hover:bg-white/[0.06] hover:border-white/[0.14] transition-gpu-fast',
                  ].join(' ')}
                >
                  <Download size={12} strokeWidth={1.6} />
                  {t.exportJson}
                </button>
                <button
                  onClick={handleReset}
                  className={[
                    'flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium',
                    'border border-blue-500/25 bg-blue-500/10',
                    'text-blue-300 hover:text-primary hover:bg-blue-500/20 transition-gpu-fast',
                  ].join(' ')}
                >
                  <RefreshCw size={12} strokeWidth={1.6} />
                  {t.newAnalysis}
                </button>
              </>
            )}
          </div>
        </header>

        {/* Content area */}
        <div className="flex-1 overflow-hidden">
          {loading && (
            <div className="flex flex-col items-center justify-center h-full gap-4 animate-scale-in">
              <div className="relative flex items-center justify-center">
                <div className="absolute w-14 h-14 rounded-full border border-blue-500/25 animate-radar" />
                <Loader2 size={28} className="text-blue-400 animate-spin" strokeWidth={1.6} />
              </div>
              <div className="text-center max-w-sm px-4">
                <p className="text-sm font-medium text-primary">{t.analyzing}</p>
                <p className="text-xs text-muted mt-1 leading-relaxed">{t.analyzingDesc}</p>
              </div>
            </div>
          )}

          {!loading && error && (
            <div className="flex flex-col items-center justify-center h-full gap-4 p-8 animate-scale-in">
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

          {!loading && !error && !report && <DropZone t={t} onFile={handleFile} />}

          {!loading && !error && report && <UnifiedDashboard report={report} t={t} />}
        </div>
      </main>
    </div>
  );
}
