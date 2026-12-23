import { redirect } from "next/navigation";
import { adminOrigin } from "../admin-api";
import { resolvePrincipal } from "../auth";
import { LoginForm } from "../login-form";

export const dynamic = "force-dynamic";

export default async function LoginPage() {
  const configured = Boolean(adminOrigin());
  if (!configured) return <LoginForm configured={false} />;

  const auth = await resolvePrincipal();
  if (auth.status === "ok" && auth.principal.authenticated) {
    redirect("/");
  }

  const allowAnonymousReturn =
    (auth.status === "ok" && auth.principal.isAnonymous) ||
    (auth.status === "unauthenticated" && auth.anonymousEnabled);
  const expired = auth.status === "unauthenticated" && auth.expired;

  return (
    <LoginForm
      configured
      expired={expired}
      redirectTo="/"
      allowAnonymousReturn={allowAnonymousReturn}
    />
  );
}
