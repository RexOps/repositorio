import { cookies, headers } from "next/headers";
import { getRequestConfig } from "next-intl/server";
import { defaultLocale, isLocale, localeCookie, resolveLocaleFromHeader, type Locale } from "./config";

const messageLoaders: Record<Locale, () => Promise<{ default: Record<string, unknown> }>> = {
  en: () => import("../messages/en.json"),
  de: () => import("../messages/de.json"),
};

export default getRequestConfig(async () => {
  const cookieStore = await cookies();
  const cookieValue = cookieStore.get(localeCookie)?.value;

  let locale: Locale = defaultLocale;
  if (isLocale(cookieValue)) {
    locale = cookieValue;
  } else {
    const headerList = await headers();
    locale = resolveLocaleFromHeader(headerList.get("accept-language"));
  }

  const messages = (await messageLoaders[locale]()).default;

  return {
    locale,
    messages,
    timeZone: "UTC",
  };
});
