import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { adminOrigin, requestAdmin, sessionToken } from "../admin-api";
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
        <TokensView tokens={demoTokens} editable={false} />
      </AdminFrame>
    );
  }

  const configured = Boolean(adminOrigin());
  const token = await sessionToken();
  if (!configured || !token) return <LoginForm configured={configured} />;

  let data: { tokens: ApiTokenRecord[]; username: string };
  try {
    const response = await requestAdmin("/tokens", undefined, token);
    if (response.status === 401) return <LoginForm configured expired />;
    if (!response.ok) throw new Error("Unsuccessful tokens request");
    data = await response.json();
  } catch {
    const t = await getTranslations("tokens.errors");
    return (
      <AdminFrame section="tokens">
        <ViewError message={t("loadFailed")} />
      </AdminFrame>
    );
  }

  return (
    <AdminFrame section="tokens" username={data.username}>
      <TokensView tokens={data.tokens} editable />
    </AdminFrame>
  );
}
