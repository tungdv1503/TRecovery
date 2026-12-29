import { create } from "zustand";
import en from "./en.json";
import vi from "./vi.json";

export type Locale = "vi" | "en";
export type MessageKey = keyof typeof en;

const DICTIONARIES: Record<Locale, Record<MessageKey, string>> = { vi, en };

function detectDefaultLocale(): Locale {
  if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("vi")) {
    return "vi";
  }
  return "en";
}

interface I18nState {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  toggleLocale: () => void;
}

export const useI18nStore = create<I18nState>((set) => ({
  locale: detectDefaultLocale(),
  setLocale: (locale) => set({ locale }),
  toggleLocale: () => set((s) => ({ locale: s.locale === "vi" ? "en" : "vi" })),
}));

export function useT() {
  const locale = useI18nStore((s) => s.locale);
  const dict = DICTIONARIES[locale];
  return (key: MessageKey, params?: Record<string, string | number>): string => {
    let text = dict[key] ?? en[key] ?? key;
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        text = text.replace(`{${k}}`, String(v));
      }
    }
    return text;
  };
}
