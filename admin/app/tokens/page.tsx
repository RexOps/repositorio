import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { requestAdmin } from "../admin-api";
import { resolvePrincipal, type TokenScope } from "../auth";
import { AdminFrame } from "../frame";
import { LoginForm } from "../login-form";
import { ViewError } from "../management-views";
import type { ApiTokenRecord } from "./actions";
import { TokensView } from "./view";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("metadata");
  return { title: t("sections.tokens") };
}

const demoTokens: ApiTokenRecord[] = [
  {
    id: "1",
    name: "k8s-prod-controller",
    username: "admin",
    scope: "infrastructure",
    status: "active",
    createdAt: "2026-12-01T10:00:00Z",
    expiresAt: "2027-03-01T10:00:00Z",
    lastUsedAt: "2026-12-06T12:15:00Z",
    revokedAt: null,
  },
];

export default async function TokensPage() {
  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    return (
      <AdminFrame section="tokens" demo>
        <TokensView tokens={demoTokens} availableScopes={["infrastructure", "repository", "admin"]} editable={false} />
      </AdminFrame>
    );
  }

  const auth = await resolvePrincipal();
  if (auth.status === "unconfigured") return <LoginForm configured={false} />;
  if (auth.status === "unauthenticated") {
    return <LoginForm configured expired={auth.expired} allowAnonymousReturn={auth.anonymousEnabled} />;
  }
  if (auth.status === "unavailable") {
    const t = await getTranslations("tokens.errors");
    return (
      <AdminFrame section="tokens">
        <ViewError message={t("loadFailed")} />
      </AdminFrame>
    );
  }

  if (!auth.principal.permissions.tokensAccess) {
    const t = await getTranslations("tokens.errors");
    return (
      <AdminFrame section="tokens" principal={auth.principal}>
        <ViewError message={t("forbidden")} />
      </AdminFrame>
    );
  }

  let data: { tokens: ApiTokenRecord[]; username: string; allowedScopes?: TokenScope[] };
  try {
    const response = await requestAdmin("/tokens", undefined, auth.token);
    if (response.status === 401) return <LoginForm configured expired />;
    if (response.status === 403) {
      const t = await getTranslations("tokens.errors");
      return (
        <AdminFrame section="tokens" principal={auth.principal}>
          <ViewError message={t("forbidden")} />
        </AdminFrame>
      );
    }
    if (!response.ok) throw new Error("Unsuccessful tokens request");
    data = await response.json();
  } catch {
    const t = await getTranslations("tokens.errors");
    return (
      <AdminFrame section="tokens" principal={auth.principal}>
        <ViewError message={t("loadFailed")} />
      </AdminFrame>
    );
  }

  const availableScopes = data.allowedScopes ?? auth.principal.allowedTokenScopes;
  return (
    <AdminFrame section="tokens" principal={auth.principal}>
      <TokensView tokens={data.tokens} availableScopes={availableScopes} editable={availableScopes.length > 0} />
    </AdminFrame>
  );
}
