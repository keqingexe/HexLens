import { useState, useCallback, useEffect } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { Language } from '../types';
import { TRANSLATIONS, Translations } from '../i18n';

const STORAGE_KEY = 'hexlens_language_user_choice';

function detectBrowserFallback(): Language {
  const nav = (navigator.language || 'en').slice(0, 2).toLowerCase() as Language;
  return nav in TRANSLATIONS ? nav : 'en';
}

export function useLanguage() {
  const [language, setLanguageState] = useState<Language>(() => {
    const stored = localStorage.getItem(STORAGE_KEY) as Language | null;
    if (stored && stored in TRANSLATIONS) return stored;
    return detectBrowserFallback();
  });

  useEffect(() => {
    // Only auto-detect OS locale if user hasn't manually overridden language
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored && stored in TRANSLATIONS) return;

    let active = true;
    invoke<string>('get_system_locale')
      .then((code) => {
        if (!active) return;
        const normalized = code.slice(0, 2).toLowerCase() as Language;
        if (normalized in TRANSLATIONS) {
          setLanguageState(normalized);
        }
      })
      .catch(() => {
        // Running outside Tauri — keep navigator.language fallback
      });

    return () => {
      active = false;
    };
  }, []);

  const t: Translations = TRANSLATIONS[language];

  const setLanguage = useCallback((lang: Language) => {
    setLanguageState(lang);
    localStorage.setItem(STORAGE_KEY, lang);
  }, []);

  return { language, setLanguage, t };
}
