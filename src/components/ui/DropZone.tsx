import React, { useRef, useState } from 'react';
import {
  Upload,
  FolderOpen,
  ShieldCheck,
  WifiOff,
  Cpu,
  Binary,
  FileText,
  Terminal,
  Archive,
} from 'lucide-react';
import { open } from '@tauri-apps/plugin-dialog';
import { Translations } from '../../i18n';
import { HexLensLogo } from './Logo';

interface DropZoneProps {
  t: Translations;
  onFile: (path: string) => void;
}

export const DropZone: React.FC<DropZoneProps> = ({ t, onFile }) => {
  const [dragging, setDragging] = useState(false);
  const dragCounter = useRef(0);

  const handleDragEnter = (e: React.DragEvent) => {
    e.preventDefault();
    dragCounter.current++;
    setDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    dragCounter.current--;
    if (dragCounter.current === 0) setDragging(false);
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    dragCounter.current = 0;
    setDragging(false);
    const files = Array.from(e.dataTransfer.files);
    if (files[0]) {
      const f = files[0] as File & { path?: string };
      if (f.path) onFile(f.path);
    }
  };

  const handleBrowse = async () => {
    try {
      const selected = await open({
        multiple: false,
        title: t.browseFile,
      });
      if (typeof selected === 'string') {
        onFile(selected);
      }
    } catch (err) {
      console.error('Dialog error:', err);
    }
  };

  const categories = [
    { icon: Binary, title: t.catBinaries, desc: t.catBinariesDesc, accent: 'text-blue-400 bg-blue-500/10 border-blue-500/20' },
    { icon: FileText, title: t.catDocuments, desc: t.catDocumentsDesc, accent: 'text-amber-400 bg-amber-500/10 border-amber-500/20' },
    { icon: Terminal, title: t.catScripts, desc: t.catScriptsDesc, accent: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20' },
    { icon: Archive, title: t.catArchives, desc: t.catArchivesDesc, accent: 'text-purple-400 bg-purple-500/10 border-purple-500/20' },
  ];

  return (
    <div
      className="flex flex-col justify-center h-full w-full overflow-y-auto px-6 py-8 studio-ambient"
      onDragEnter={handleDragEnter}
      onDragLeave={handleDragLeave}
      onDragOver={handleDragOver}
      onDrop={handleDrop}
    >
      <div className="w-full max-w-5xl mx-auto space-y-6">
        {/* Hero header */}
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 animate-enter">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full border border-white/[0.08] bg-white/[0.03] text-[11px] text-secondary">
              <HexLensLogo size={14} />
              <span>{t.studioBadge}</span>
            </div>
            <h1 className="text-2xl font-semibold tracking-tight text-primary">
              {t.appName} <span className="text-muted font-normal">— {t.appSubtitle}</span>
            </h1>
          </div>

          {/* Trust badges */}
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-emerald-500/20 bg-emerald-500/8 text-[11px] text-emerald-400">
              <ShieldCheck size={12} /> {t.readOnlyBadge}
            </span>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-white/[0.07] bg-white/[0.025] text-[11px] text-secondary">
              <WifiOff size={12} /> {t.offlineBadge}
            </span>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-blue-500/20 bg-blue-500/8 text-[11px] text-blue-400">
              <Cpu size={12} /> {t.pureRustBadge}
            </span>
          </div>
        </div>

        {/* Main interactive drop area */}
        <div
          className={[
            'relative flex flex-col items-center justify-center gap-5',
            'w-full rounded-2xl px-8 py-12 cursor-pointer overflow-hidden',
            'border transition-gpu animate-enter stagger-1',
            dragging
              ? 'drag-active border-blue-500/60 scale-[1.005]'
              : 'border-white/[0.08] bg-white/[0.018] hover:bg-white/[0.03] hover:border-white/[0.14]',
          ].join(' ')}
          onClick={handleBrowse}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') handleBrowse();
          }}
          aria-label={t.browseFile}
        >
          {/* Hex grid background */}
          <div className="absolute inset-0 pointer-events-none opacity-[0.035]">
            <svg width="100%" height="100%">
              <pattern id="hex-bg-welcome" x="0" y="0" width="40" height="46" patternUnits="userSpaceOnUse">
                <path d="M20 2L38 11.5V30.5L20 40L2 30.5V11.5Z" fill="none" stroke="white" strokeWidth="0.6" />
              </pattern>
              <rect width="100%" height="100%" fill="url(#hex-bg-welcome)" />
            </svg>
          </div>

          {/* Pulsing icon */}
          <div className="relative flex items-center justify-center">
            <div className="absolute w-20 h-20 rounded-2xl border border-blue-500/30 animate-radar pointer-events-none" />
            <div
              className={[
                'relative w-16 h-16 rounded-2xl flex items-center justify-center transition-gpu',
                dragging
                  ? 'bg-blue-500/20 border border-blue-500/40 scale-105'
                  : 'bg-white/[0.04] border border-white/[0.09]',
              ].join(' ')}
            >
              <Upload
                size={26}
                className={dragging ? 'text-blue-400' : 'text-secondary'}
                strokeWidth={1.5}
              />
            </div>
          </div>

          <div className="relative text-center space-y-1.5 max-w-xl">
            <p className="text-base font-medium text-primary">{t.dropFile}</p>
            <p className="text-xs text-muted">
              {t.dropFileOr}{' '}
              <span className="text-blue-400 hover:text-blue-300 font-medium">
                {t.browseFile.toLowerCase()}
              </span>
            </p>
            <p className="text-[11px] text-secondary/75 pt-1 leading-relaxed">
              {t.dropFileHint}
            </p>
          </div>

          <button
            onClick={(e) => {
              e.stopPropagation();
              handleBrowse();
            }}
            className={[
              'relative flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-medium',
              'border border-blue-500/30 bg-blue-500/12 text-blue-300',
              'hover:bg-blue-500/20 hover:border-blue-500/45 hover:text-primary',
              'transition-gpu-fast',
            ].join(' ')}
          >
            <FolderOpen size={14} strokeWidth={1.7} />
            {t.browseFile}
          </button>

          <p className="relative text-[11px] text-muted">{t.dropFileAny}</p>
        </div>

        {/* Supported Format Families Bento Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 animate-enter stagger-2">
          {categories.map(({ icon: Icon, title, desc, accent }, idx) => (
            <div
              key={idx}
              className="bento-card p-4 space-y-2.5 flex flex-col justify-between"
            >
              <div className="flex items-center gap-2.5">
                <div className={`w-8 h-8 rounded-lg border flex items-center justify-center flex-shrink-0 ${accent}`}>
                  <Icon size={15} strokeWidth={1.6} />
                </div>
                <h3 className="text-xs font-semibold text-primary leading-tight">{title}</h3>
              </div>
              <p className="text-[11px] text-muted leading-relaxed">{desc}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
