import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';

export type Language = 'id' | 'en';

export const LANG_STORAGE_KEY = 'mecoptera.ui.lang.v1';

interface I18nContextValue {
  lang: Language;
  setLang: (next: Language) => void;
  toggleLang: () => void;
  tx: (idText: string, enText: string) => string;
  locale: string;
}

function readInitialLanguage(): Language {
  try {
    const raw = localStorage.getItem(LANG_STORAGE_KEY);
    return raw === 'en' || raw === 'id' ? raw : 'id';
  } catch {
    return 'id';
  }
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Language>(readInitialLanguage);

  useEffect(() => {
    document.documentElement.lang = lang;
    try {
      localStorage.setItem(LANG_STORAGE_KEY, lang);
    } catch {
      // ignore storage restriction
    }
  }, [lang]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key !== LANG_STORAGE_KEY) return;
      if (e.newValue === 'en' || e.newValue === 'id') {
        setLangState(e.newValue);
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  const setLang = useCallback((next: Language) => {
    setLangState(next);
  }, []);

  const toggleLang = useCallback(() => {
    setLangState((prev) => (prev === 'id' ? 'en' : 'id'));
  }, []);

  const tx = useCallback(
    (idText: string, enText: string) => (lang === 'en' ? enText : idText),
    [lang],
  );

  const locale = lang === 'en' ? 'en-US' : 'id-ID';

  const value = useMemo<I18nContextValue>(
    () => ({ lang, setLang, toggleLang, tx, locale }),
    [lang, setLang, toggleLang, tx, locale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    return {
      lang: 'id',
      setLang: () => undefined,
      toggleLang: () => undefined,
      tx: (idText) => idText,
      locale: 'id-ID',
    };
  }
  return ctx;
}

export function LanguageToggle({ compact = false }: { compact?: boolean }) {
  const { lang, setLang, tx } = useI18n();
  return (
    <div
      role="group"
      aria-label={tx('Pilih Bahasa', 'Select Language')}
      title={tx('Ganti bahasa tampilan (Indonesia / English)', 'Switch interface language (Indonesian / English)')}
      className={`${
        compact ? 'h-9' : 'h-[36px]'
      } inline-flex items-center p-0.5 gap-0.5 rounded-lg bg-[var(--switch-track)] border border-[var(--line-strong)] shrink-0`}
    >
      {(['id', 'en'] as const).map((code) => {
        const active = lang === code;
        return (
          <button
            key={code}
            type="button"
            aria-pressed={active}
            onClick={() => setLang(code)}
            className={`h-full px-2 inline-flex items-center justify-center rounded-md border text-[11px] font-mono-tabular font-semibold uppercase transition-colors ${
              active
                ? 'bg-[var(--ws-accent-soft)] text-[var(--ws-accent-text)] border-[var(--ws-accent-line)] shadow-xs'
                : 'border-transparent text-[var(--muted)] hover:text-[var(--text)] hover:bg-[var(--surface-hover)]/60'
            }`}
          >
            {code.toUpperCase()}
          </button>
        );
      })}
    </div>
  );
}
