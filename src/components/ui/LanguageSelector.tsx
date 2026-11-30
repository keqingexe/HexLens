import React, { useState, useRef, useEffect } from 'react';
import { ChevronDown, Check } from 'lucide-react';
import { Language } from '../../types';
import { LANGUAGE_LABELS } from '../../i18n';

interface LanguageSelectorProps {
  language: Language;
  onChange: (lang: Language) => void;
}

const LANGUAGES: Language[] = ['tr', 'en', 'de', 'ru', 'pt', 'es', 'fr', 'ja', 'ko', 'zh'];

export const LanguageSelector: React.FC<LanguageSelectorProps> = ({ language, onChange }) => {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    if (open) document.addEventListener('mousedown', handleClick);
    return () => document.removeEventListener('mousedown', handleClick);
  }, [open]);

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen((v) => !v)}
        className={[
          'flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs',
          'border transition-gpu-fast',
          open
            ? 'border-white/[0.12] bg-white/[0.06] text-primary'
            : 'border-white/[0.06] bg-transparent text-secondary hover:text-primary hover:border-white/[0.1]',
        ].join(' ')}
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <span className="font-medium">{LANGUAGE_LABELS[language]}</span>
        <ChevronDown
          size={11}
          className={`transition-transform duration-150 ${open ? 'rotate-180' : ''}`}
          strokeWidth={2}
        />
      </button>

      {open && (
        <div
          className={[
            'absolute bottom-full left-0 mb-1 w-36 z-50',
            'rounded-xl border border-white/[0.08] bg-[#1c1c21]',
            'shadow-2xl shadow-black/60 backdrop-blur-sm',
            'overflow-hidden',
          ].join(' ')}
          role="listbox"
        >
          <div className="py-1">
            {LANGUAGES.map((lang) => (
              <button
                key={lang}
                role="option"
                aria-selected={lang === language}
                onClick={() => { onChange(lang); setOpen(false); }}
                className={[
                  'w-full flex items-center justify-between px-3 py-2 text-xs',
                  'transition-gpu-fast text-left',
                  lang === language
                    ? 'text-primary bg-blue-500/10'
                    : 'text-secondary hover:text-primary hover:bg-white/[0.04]',
                ].join(' ')}
              >
                <span>{LANGUAGE_LABELS[lang]}</span>
                {lang === language && (
                  <Check size={11} className="text-blue-400" strokeWidth={2.5} />
                )}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
