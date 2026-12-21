import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { requestAdmin } from "../admin-api";
import { resolvePrincipal } from "../auth";
import { AdminFrame } from "../frame";
import { LoginForm } from "../login-form";
import { ViewError } from "../management-views";
import { demoUsersData, type UsersPayload } from "./model";
import { UsersView } from "./view";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("metadata");
  return { title: t("sections.users") };
}

export default async function UsersPage({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const query = await searchParams;
  const initialTab = query.tab === "roles" ? "roles" : "users";

  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    return (
      <AdminFrame section="users" demo>
        <UsersView
          data={demoUsersData()}
          currentUsername="admin"
          editable={false}
          initialTab={initialTab}
        />
      </AdminFrame>
    );
  }

  const auth = await resolvePrincipal();
  if (auth.status === "unconfigured") return <LoginForm configured={false} />;
  if (auth.status === "unauthenticated") {
    return <LoginForm configured expired={auth.expired} allowAnonymousReturn={auth.anonymousEnabled} />;
  }
  const tErrors = await getTranslations("users.errors");
  if (auth.status === "unavailable") {
    return (
      <AdminFrame section="users">
        <ViewError message={tErrors("loadFailed")} />
      </AdminFrame>
    );
  }

  if (!auth.principal.permissions.usersManage) {
    return (
      <AdminFrame section="users" principal={auth.principal}>
        <ViewError message={tErrors("forbidden")} />
      </AdminFrame>
    );
  }

  let data: UsersPayload;
  try {
    const response = await requestAdmin("/users", undefined, auth.token);
    if (response.status === 401) return <LoginForm configured expired />;
    if (response.status === 403) {
      return (
        <AdminFrame section="users" principal={auth.principal}>
          <ViewError message={tErrors("forbidden")} />
        </AdminFrame>
      );
    }
    if (!response.ok) throw new Error("Unsuccessful users request");
    data = await response.json();
  } catch {
    return (
      <AdminFrame section="users" principal={auth.principal}>
        <ViewError message={tErrors("loadFailed")} />
      </AdminFrame>
    );
  }

  return (
    <AdminFrame section="users" principal={auth.principal}>
      <UsersView
        data={data}
        currentUsername={auth.principal.username}
        editable
        initialTab={initialTab}
      />
    </AdminFrame>
  );
}
