"use client";

import { ChevronDown, Globe } from "lucide-react";
import { useRouter } from "next/navigation";
import { useLocale, useTranslations } from "next-intl";
import { useTransition } from "react";
import { isLocale, localeLabels, locales } from "../i18n/config";
import { setLocale } from "./locale-actions";

export function LanguageSwitcher({ variant = "light" }: { variant?: "light" | "dark" }) {
  const locale = useLocale();
  const t = useTranslations("common");
  const router = useRouter();
  const [isPending, startTransition] = useTransition();

  function handleChange(next: string) {
    if (!isLocale(next) || next === locale) return;
    startTransition(async () => {
      await setLocale(next);
      router.refresh();
    });
  }

  const wrapperClass =
    variant === "dark"
      ? "relative inline-flex items-center text-white"
      : "relative inline-flex items-center text-ink";
  const selectClass =
    variant === "dark"
      ? "h-8 appearance-none rounded-md border border-[#35563b] bg-[#24432a] py-1 pr-7 pl-7 text-xs font-medium text-white hover:bg-[#2c5233] disabled:opacity-60"
      : "h-8 appearance-none rounded-md border border-line bg-white py-1 pr-7 pl-7 text-xs font-medium text-ink hover:bg-canvas disabled:opacity-60";
  const iconClass =
    variant === "dark"
      ? "pointer-events-none absolute left-2 text-[#b8cdb8]"
      : "pointer-events-none absolute left-2 text-muted";
  const chevronClass =
    variant === "dark"
      ? "pointer-events-none absolute right-2 text-[#b8cdb8]"
      : "pointer-events-none absolute right-2 text-muted";

  return (
    <div className={wrapperClass}>
      <Globe size={14} aria-hidden="true" className={iconClass} />
      <select
        name="locale"
        aria-label={t("language")}
        data-testid="language-switcher"
        value={locale}
        disabled={isPending}
        aria-busy={isPending}
        onChange={(event) => handleChange(event.target.value)}
        className={selectClass}
      >
        {locales.map((code) => (
          <option key={code} value={code} lang={code} className="bg-white text-ink">
            {localeLabels[code]}
          </option>
        ))}
      </select>
      <ChevronDown size={13} aria-hidden="true" className={chevronClass} />
    </div>
  );
}
