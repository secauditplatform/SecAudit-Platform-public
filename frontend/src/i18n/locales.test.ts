import { describe, expect, it } from "vitest";

import { ar } from "./locales/ar";
import { bn } from "./locales/bn";
import { de } from "./locales/de";
import { en } from "./locales/en";
import { es } from "./locales/es";
import { fr } from "./locales/fr";
import { hi } from "./locales/hi";
import { ja } from "./locales/ja";
import { ko } from "./locales/ko";
import { pt } from "./locales/pt";
import { ru } from "./locales/ru";
import { zh } from "./locales/zh";
import type { TranslationDict } from "./locales/ru";

const dictionaries: Record<string, TranslationDict> = {
  ar,
  bn,
  de,
  en,
  es,
  fr,
  hi,
  ja,
  ko,
  pt,
  ru,
  zh,
};

function leafEntries(dict: TranslationDict): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (node: TranslationDict, prefix: string) => {
    for (const [key, value] of Object.entries(node)) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (typeof value === "string") out.set(path, value);
      else if (value && typeof value === "object") walk(value as TranslationDict, path);
    }
  };
  walk(dict, "");
  return out;
}

function placeholders(text: string): string[] {
  return Array.from(text.matchAll(/\{\{(\w+)\}\}/g), (match) => match[1]).sort();
}

const reference = leafEntries(en);

describe("i18n dictionaries", () => {
  it.each(Object.keys(dictionaries))("%s has the same keys as en", (locale) => {
    const entries = leafEntries(dictionaries[locale]);
    const missing = [...reference.keys()].filter((key) => !entries.has(key));
    const extra = [...entries.keys()].filter((key) => !reference.has(key));
    expect({ missing, extra }).toEqual({ missing: [], extra: [] });
  });

  it.each(Object.keys(dictionaries).filter((locale) => locale !== "en"))(
    "%s keeps en placeholders",
    (locale) => {
      const entries = leafEntries(dictionaries[locale]);
      const mismatched: string[] = [];
      for (const [key, value] of reference) {
        const translated = entries.get(key);
        if (translated == null) continue;
        const expected = placeholders(value);
        const actual = placeholders(translated);
        if (expected.join(",") !== actual.join(",")) {
          mismatched.push(`${key}: expected ${expected.join(", ") || "none"}, got ${actual.join(", ") || "none"}`);
        }
      }
      expect(mismatched).toEqual([]);
    }
  );

  it("covers the script-variant and UNIX sections in every locale", () => {
    const required = [
      "profiles.uploadScripts",
      "profiles.uploadAuditScriptsHint",
      "profiles.uploadRemediationScriptsHint",
      "profiles.deleteScriptConfirm",
      "profiles.noRemediationScripts",
      "profiles.platform.unix",
      "trends.platform_unix",
      "playbooks.scopeUnix",
      "playbooks.templateNames.unix-inventory",
      "hosts.osUnix",
    ];
    const absent: string[] = [];
    for (const [locale, dict] of Object.entries(dictionaries)) {
      const entries = leafEntries(dict);
      for (const key of required) {
        if (!entries.has(key)) absent.push(`${locale}:${key}`);
      }
    }
    expect(absent).toEqual([]);
  });

  it("keeps Portuguese from copying Spanish sentences", () => {
    const ptEntries = leafEntries(pt);
    const spanishMarkers = [...ptEntries.entries()].filter(([, value]) =>
      /\b(Hay|Guardar|Descartarlos|cambios|reglas|nombre técnico|No hay)\b/.test(value),
    );
    expect(spanishMarkers).toEqual([]);
  });
});
