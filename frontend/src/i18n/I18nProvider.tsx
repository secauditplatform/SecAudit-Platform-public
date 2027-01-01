import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { getLocaleMeta, isLocale, type Locale } from "./locales";
import type { TranslationDict } from "./locales/ru";

export type { Locale };

const STORAGE_KEY = "secaudit_locale";

const loaders: Record<Locale, () => Promise<TranslationDict>> = {
  en: () => import("./locales/en").then((mod) => mod.en),
  ru: () => import("./locales/ru").then((mod) => mod.ru),
  ar: () => import("./locales/ar").then((mod) => mod.ar),
  bn: () => import("./locales/bn").then((mod) => mod.bn),
  zh: () => import("./locales/zh").then((mod) => mod.zh),
  fr: () => import("./locales/fr").then((mod) => mod.fr),
  de: () => import("./locales/de").then((mod) => mod.de),
  hi: () => import("./locales/hi").then((mod) => mod.hi),
  ja: () => import("./locales/ja").then((mod) => mod.ja),
  ko: () => import("./locales/ko").then((mod) => mod.ko),
  pt: () => import("./locales/pt").then((mod) => mod.pt),
  es: () => import("./locales/es").then((mod) => mod.es),
};

const dictionaryCache = new Map<Locale, TranslationDict>();

function detectLocale(): Locale {
  const stored = localStorage.getItem(STORAGE_KEY);
  if (isLocale(stored)) return stored;
  // Platform default is English; users can switch via the language picker.
  return "en";
}

function loadLocale(locale: Locale): Promise<TranslationDict> {
  const cached = dictionaryCache.get(locale);
  if (cached) return Promise.resolve(cached);
  return loaders[locale]().then((dict) => {
    dictionaryCache.set(locale, dict);
    return dict;
  });
}

type Params = Record<string, string | number>;

type I18nContextValue = {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: string, params?: Params) => string;
  dateLocale: string;
};

const I18nContext = createContext<I18nContextValue | null>(null);

function getNested(dict: TranslationDict, path: string): string | undefined {
  const parts = path.split(".");
  let current: string | TranslationDict | undefined = dict;
  for (const part of parts) {
    if (typeof current !== "object" || current == null) return undefined;
    current = current[part] as string | TranslationDict | undefined;
  }
  return typeof current === "string" ? current : undefined;
}

function interpolate(text: string, params?: Params): string {
  if (!params) return text;
  return Object.entries(params).reduce(
    (result, [key, value]) => result.replaceAll(`{{${key}}}`, String(value)),
    text
  );
}

function applyDocumentLocale(locale: Locale) {
  const meta = getLocaleMeta(locale);
  document.documentElement.lang = meta?.dateLocale ?? locale;
  document.documentElement.dir = meta?.dir ?? "ltr";
  void import("../api/requestLocale").then((mod) => mod.setRequestLocale(locale));
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(detectLocale);
  const [dict, setDict] = useState<TranslationDict | null>(() => dictionaryCache.get(detectLocale()) ?? null);

  useEffect(() => {
    applyDocumentLocale(locale);
  }, [locale]);

  useEffect(() => {
    let cancelled = false;
    void loadLocale(locale).then((loaded) => {
      if (!cancelled) setDict(loaded);
    });
    return () => {
      cancelled = true;
    };
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    localStorage.setItem(STORAGE_KEY, next);
    setLocaleState(next);
    applyDocumentLocale(next);
  }, []);

  const value = useMemo<I18nContextValue>(() => {
    const active = dictionaryCache.get(locale) ?? dict;
    const meta = getLocaleMeta(locale);
    return {
      locale,
      setLocale,
      dateLocale: meta?.dateLocale ?? "en-US",
      t: (key: string, params?: Params) => {
        if (!active) return key;
        const en = dictionaryCache.get("en");
        const ru = dictionaryCache.get("ru");
        const text =
          getNested(active, key) ??
          (en ? getNested(en, key) : undefined) ??
          (ru ? getNested(ru, key) : undefined) ??
          key;
        return interpolate(text, params);
      },
    };
  }, [dict, locale, setLocale]);

  if (!dict) return null;

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useTranslation() {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useTranslation must be used within I18nProvider");
  return ctx;
}
