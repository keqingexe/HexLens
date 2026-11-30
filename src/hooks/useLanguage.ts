import { useState, useCallback } from 'react';
import { Language } from '../types';
import { TRANSLATIONS, Translations } from '../i18n';

const STORAGE_KEY = 'hexlens_language';

export function useLanguage() {
  const [language, setLanguageState] = useState<Language>(() => {
    const stored = localStorage.getItem(STORAGE_KEY) as Language | null;
    if (stored && stored in TRANSLATIONS) return stored;
    const nav = navigator.language.slice(0, 2) as Language;
    if (nav in TRANSLATIONS) return nav;
    return 'en';
  });

  const t: Translations = TRANSLATIONS[language];

  const setLanguage = useCallback((lang: Language) => {
    setLanguageState(lang);
    localStorage.setItem(STORAGE_KEY, lang);
  }, []);

  return { language, setLanguage, t };
}
