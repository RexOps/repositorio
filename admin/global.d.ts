import type en from "./messages/en.json";
import type { Locale } from "./i18n/config";

type Messages = typeof en;

declare module "next-intl" {
  interface AppConfig {
    Locale: Locale;
    Messages: Messages;
  }
}
