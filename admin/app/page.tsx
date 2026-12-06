import { getLocale } from "next-intl/server";
import { defaultLocale, isLocale } from "../i18n/config";
import { adminOrigin, sessionToken } from "./admin-api";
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

  const configured = Boolean(adminOrigin());
  const token = await sessionToken();
  if (!configured || !token) return <LoginForm configured={configured} />;

  const inventory = await getInventory(token);
  if (inventory.mode === "unauthorized") return <LoginForm configured expired />;

  return (
    <AdminFrame username={inventory.mode === "live" ? inventory.username : undefined}>
      <RepositoryOverview
        mode={inventory.mode}
        repositories={inventory.mode === "unavailable" ? [] : inventory.repositories}
        error={inventory.mode === "unavailable" ? inventory.message : undefined}
      />
    </AdminFrame>
  );
}
