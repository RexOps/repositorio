import { getLocale, getTranslations } from "next-intl/server";
import { defaultLocale, isLocale } from "../i18n/config";
import { resolvePrincipal } from "./auth";
import { AdminFrame } from "./frame";
import { getDemoRepositories, getInventory } from "./inventory";
import { LoginForm } from "./login-form";
import { RepositoryOverview } from "./repository-overview";

export const dynamic = "force-dynamic";

export default async function Page() {
  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    const rawLocale = await getLocale();
    const locale = isLocale(rawLocale) ? rawLocale : defaultLocale;
    return <AdminFrame demo><RepositoryOverview mode="demo" repositories={getDemoRepositories(locale)} /></AdminFrame>;
  }

  const auth = await resolvePrincipal();
  if (auth.status === "unconfigured") return <LoginForm configured={false} />;
  if (auth.status === "unauthenticated") {
    return <LoginForm configured expired={auth.expired} allowAnonymousReturn={auth.anonymousEnabled} />;
  }
  if (auth.status === "unavailable") {
    const t = await getTranslations("repositories");
    return (
      <AdminFrame>
        <RepositoryOverview mode="unavailable" repositories={[]} error={t("unavailableMessage")} />
      </AdminFrame>
    );
  }

  const inventory = await getInventory(auth.token);
  if (inventory.mode === "unauthorized") return <LoginForm configured expired />;

  return (
    <AdminFrame principal={auth.principal}>
      <RepositoryOverview
        mode={inventory.mode}
        repositories={inventory.mode === "unavailable" ? [] : inventory.repositories}
        error={inventory.mode === "unavailable" ? inventory.message : undefined}
      />
    </AdminFrame>
  );
}
