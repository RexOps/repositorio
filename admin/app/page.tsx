import { adminOrigin, sessionToken } from "./admin-api";
import { demoRepositories, getInventory } from "./inventory";
import { LoginForm } from "./login-form";
import { RepositoryOverview } from "./repository-overview";
import { AdminFrame } from "./frame";

export const dynamic = "force-dynamic";

export default async function Page() {
  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    return <AdminFrame demo><RepositoryOverview mode="demo" repositories={demoRepositories} /></AdminFrame>;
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
