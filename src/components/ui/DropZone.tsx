import React, { useRef, useState } from 'react';
import { Upload, FolderOpen } from 'lucide-react';
import { open } from '@tauri-apps/plugin-dialog';
import { Translations } from '../../i18n';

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
      // Access path via webkitRelativePath or name fallback
      const f = files[0] as File & { path?: string };
      const filePath = f.path ?? f.name;
      onFile(filePath);
    }
  };

  const handleBrowse = async () => {
    try {
      const selected = await open({
        multiple: false,
        title: 'Select file to analyze',
      });
      if (typeof selected === 'string') {
        onFile(selected);
      }
    } catch (err) {
      console.error('Dialog error:', err);
    }
  };

  return (
    <div
      className={[
        'flex flex-col items-center justify-center h-full w-full',
        'transition-gpu',
      ].join(' ')}
      onDragEnter={handleDragEnter}
      onDragLeave={handleDragLeave}
      onDragOver={handleDragOver}
      onDrop={handleDrop}
    >
      {/* Drop zone card */}
      <div
        className={[
          'relative flex flex-col items-center justify-center gap-6',
          'w-full max-w-lg mx-auto rounded-2xl p-10 cursor-pointer',
          'border transition-gpu',
          dragging
            ? 'drag-active border-blue-500/50'
            : 'border-white/[0.07] bg-white/[0.015] hover:bg-white/[0.03] hover:border-white/[0.12]',
        ].join(' ')}
        onClick={handleBrowse}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') handleBrowse(); }}
        aria-label={t.browseFile}
      >
        {/* Background pattern */}
        <div className="absolute inset-0 rounded-2xl overflow-hidden pointer-events-none">
          <svg width="100%" height="100%" className="opacity-[0.03]">
            <pattern id="hex-bg" x="0" y="0" width="40" height="46" patternUnits="userSpaceOnUse">
              <path d="M20 2L38 11.5V30.5L20 40L2 30.5V11.5Z" fill="none" stroke="white" strokeWidth="0.5" />
            </pattern>
            <rect width="100%" height="100%" fill="url(#hex-bg)" />
          </svg>
        </div>

        {/* Icon */}
        <div
          className={[
            'w-16 h-16 rounded-2xl flex items-center justify-center transition-gpu',
            dragging
              ? 'bg-blue-500/20 border border-blue-500/30'
              : 'bg-white/[0.04] border border-white/[0.08]',
          ].join(' ')}
        >
          <Upload
            size={28}
            className={dragging ? 'text-blue-400' : 'text-white/40'}
            strokeWidth={1.5}
          />
        </div>

        {/* Text */}
        <div className="text-center space-y-2">
          <p className="text-sm font-medium text-primary">
            {t.dropFile}
          </p>
          <p className="text-xs text-muted">
            {t.dropFileOr}{' '}
            <span className="text-blue-400 hover:text-blue-300 cursor-pointer">
              {t.browseFile.toLowerCase()}
            </span>
          </p>
          <p className="text-xs text-muted mt-3 max-w-xs leading-relaxed">
            {t.dropFileHint}
          </p>
        </div>

        {/* Browse button */}
        <button
          onClick={(e) => { e.stopPropagation(); handleBrowse(); }}
          className={[
            'flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium',
            'border border-white/[0.08] bg-white/[0.04]',
            'text-secondary hover:text-primary hover:bg-white/[0.07] hover:border-white/[0.12]',
            'transition-gpu-fast',
          ].join(' ')}
        >
          <FolderOpen size={13} strokeWidth={1.5} />
          {t.browseFile}
        </button>
      </div>

      {/* Hint below */}
      <p className="mt-6 text-xs text-muted text-center">
        {t.dropFileAny}
      </p>
    </div>
  );
};
