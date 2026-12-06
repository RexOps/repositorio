export const locales = ["en", "de"] as const;
export type Locale = (typeof locales)[number];

export const defaultLocale: Locale = "en";
export const localeCookie = "repositorio_locale";
export const localeLabels: Record<Locale, string> = {
  en: "English",
  de: "Deutsch",
};

export function isLocale(value: unknown): value is Locale {
  return typeof value === "string" && (locales as readonly string[]).includes(value);
}

export function resolveLocaleFromHeader(acceptLanguage: string | null | undefined): Locale {
  if (!acceptLanguage || typeof acceptLanguage !== "string") return defaultLocale;

  const candidates: Array<{ tag: string; q: number; index: number }> = [];
  const entries = acceptLanguage.split(",");

  for (let index = 0; index < entries.length; index++) {
    const parts = entries[index].split(";").map((part) => part.trim());
    const tag = parts[0]?.toLowerCase() ?? "";
    if (!tag || tag === "*" || !/^[a-z]{1,8}(?:-[a-z0-9]{1,8})*$/.test(tag)) continue;

    let q = 1;
    let validQ = true;
    for (let i = 1; i < parts.length; i++) {
      const param = parts[i];
      if (!param) continue;
      const match = /^q\s*=\s*(.+)$/i.exec(param);
      if (!match) continue;
      const parsed = Number(match[1].trim());
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1) {
        validQ = false;
        break;
      }
      q = parsed;
    }

    if (!validQ || q === 0) continue;
    candidates.push({ tag, q, index });
  }

  candidates.sort((a, b) => (a.q !== b.q ? b.q - a.q : a.index - b.index));

  for (const { tag } of candidates) {
    if (isLocale(tag)) return tag;
    const primary = tag.split("-")[0];
    if (isLocale(primary)) return primary;
  }

  return defaultLocale;
}
