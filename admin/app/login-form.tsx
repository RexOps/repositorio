"use client";

import { Layers3, LogOut } from "lucide-react";
import { useActionState } from "react";
import { login, logout } from "./session-actions";

export function LoginForm({ configured, expired }: { configured: boolean; expired?: boolean }) {
  const [state, action, pending] = useActionState(login, {});
  const field = "h-11 w-full rounded-md border border-line bg-white px-3 text-sm text-ink";

  return (
    <main className="grid min-h-screen place-items-center px-5 py-10">
      <div className="w-full max-w-[410px] overflow-hidden rounded-xl border border-line bg-white">
        <div className="flex items-center gap-3 bg-forest px-7 py-5 text-white">
          <span className="grid size-10 place-items-center rounded-lg bg-brand">
            <Layers3 size={22} aria-hidden="true" />
          </span>
          <div>
            <div className="text-lg font-semibold">Repositorio</div>
            <div className="text-xs text-[#b8cdb8]">Administration</div>
          </div>
        </div>
        <div className="px-7 py-7">
          <h1 className="text-2xl font-bold tracking-tight">Anmelden</h1>
          {expired && <p className="mt-2 text-sm text-muted">Deine Sitzung ist abgelaufen. Bitte melde dich erneut an.</p>}
          {configured ? (
            <form action={action} className="mt-5 grid gap-4">
              <label className="grid gap-1.5 text-sm font-medium">
                Benutzername
                <input name="username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                  required maxLength={64} className={field} />
              </label>
              <label className="grid gap-1.5 text-sm font-medium">
                Passwort
                <input name="password" type="password" autoComplete="current-password"
                  required maxLength={256} className={field} />
              </label>
              {state.error && <p role="alert" className="rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">{state.error}</p>}
              <button type="submit" disabled={pending}
                className="h-11 rounded-md bg-brand px-4 text-sm font-semibold text-white hover:bg-brand-strong disabled:opacity-70">
                {pending ? "Anmeldung läuft …" : "Anmelden"}
              </button>
            </form>
          ) : (
            <p className="mt-3 text-sm text-muted">Für die Anmeldung muss die Repositorio-API über <code>REPOSITORIO_API_URL</code> verbunden sein.</p>
          )}
        </div>
      </div>
    </main>
  );
}

export function LogoutButton() {
  const [state, action, pending] = useActionState(logout, {});
  return (
    <form action={action} className="flex flex-wrap items-center gap-2">
      {state.error && <span role="alert" className="max-w-56 text-xs text-red-800">{state.error}</span>}
      <button type="submit" disabled={pending} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1.5 text-sm text-ink hover:bg-canvas disabled:opacity-70">
        <LogOut size={15} aria-hidden="true" /> {pending ? "Abmeldung …" : "Abmelden"}
      </button>
    </form>
  );
}
