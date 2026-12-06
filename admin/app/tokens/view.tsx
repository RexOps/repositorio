"use client";

import { useActionState, useState } from "react";
import { Check, Copy, KeyRound, ShieldAlert, Trash2 } from "lucide-react";
import {
  createApiToken,
  revokeApiToken,
  type ApiTokenRecord,
  type TokenActionState,
  type TokenScope,
  type TokenStatus,
} from "./actions";

const panel = "rounded-lg border border-line bg-white";
const field = "min-h-10 rounded-md border border-line bg-white px-3 py-2 text-sm text-ink";
const primary = "inline-flex min-h-9 items-center justify-center gap-2 rounded-md bg-brand-strong px-3 py-2 text-sm font-medium text-white hover:bg-forest disabled:opacity-50";
const subtleButton = "inline-flex min-h-9 items-center justify-center gap-1.5 rounded-md border border-line bg-white px-3 py-1.5 text-sm font-medium text-ink hover:bg-mint disabled:opacity-50";

const scopeLabels: Record<TokenScope, string> = {
  infrastructure: "Infrastruktur",
  admin: "Administrator",
};

const statusInfo: Record<TokenStatus, { label: string; style: string }> = {
  active: { label: "Aktiv", style: "bg-mint text-brand-strong" },
  expired: { label: "Abgelaufen", style: "bg-amber-100 text-amber-950" },
  revoked: { label: "Widerrufen", style: "bg-red-100 text-red-900" },
};

const dateFormat = new Intl.DateTimeFormat("de-DE", { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
function stamp(value: string | null) {
  return value ? `${dateFormat.format(new Date(value))} UTC` : "—";
}

function RevokeButton({ token, editable }: { token: ApiTokenRecord; editable: boolean }) {
  const [state, submit, pending] = useActionState(revokeApiToken, {});
  if (!editable || token.status === "revoked") return null;

  return (
    <form action={submit} className="inline-flex flex-col items-end gap-1">
      <input type="hidden" name="id" value={token.id} />
      <button type="submit" disabled={pending} className={subtleButton}>
        <Trash2 size={14} aria-hidden="true" />
        {pending ? "Widerrufe…" : "Widerrufen"}
      </button>
      {state.error && <span role="alert" className="text-xs text-red-800">{state.error}</span>}
    </form>
  );
}

export function TokensView({ tokens, editable }: { tokens: ApiTokenRecord[]; editable: boolean }) {
  const [state, submit, pending] = useActionState<TokenActionState, FormData>(createApiToken, {});
  const [copied, setCopied] = useState(false);

  async function copyToken(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="grid gap-6">
      <section className={`${panel} p-5`}>
        <div className="mb-4 flex items-center gap-2">
          <KeyRound size={18} className="text-brand-strong" aria-hidden="true" />
          <h1 className="text-base font-semibold text-ink">Neuen JWT API-Token erstellen</h1>
        </div>
        <p className="mb-4 text-sm text-muted">
          Mit einem API-Token authentifizieren sich automatisierte Clients wie <code className="font-mono">repositorio-k8s</code> ohne Benutzername und Passwort per Bearer-JWT.
        </p>

        {editable ? (
          <form action={submit} className="grid gap-4 sm:grid-cols-[minmax(0,2fr)_minmax(0,1.5fr)_140px_auto] sm:items-end">
            <label className="grid gap-1.5 text-sm font-medium text-ink">
              <span>Bezeichnung</span>
              <input
                type="text"
                name="name"
                required
                maxLength={120}
                placeholder="z. B. k8s-prod-controller"
                className={field}
              />
            </label>
            <label className="grid gap-1.5 text-sm font-medium text-ink">
              <span>Berechtigungs-Scope</span>
              <select name="scope" defaultValue="infrastructure" className={field}>
                <option value="infrastructure">Infrastruktur (Service Tree &amp; SBOMs)</option>
                <option value="admin">Administrator (Vollzugriff)</option>
              </select>
            </label>
            <label className="grid gap-1.5 text-sm font-medium text-ink">
              <span>Laufzeit (Tage)</span>
              <input
                type="number"
                name="expiresInDays"
                min={1}
                max={365}
                defaultValue={90}
                required
                className={field}
              />
            </label>
            <button type="submit" disabled={pending} className={primary}>
              {pending ? "Erstelle…" : "Token erstellen"}
            </button>
          </form>
        ) : (
          <p className="text-sm text-muted">Im Demomodus ist das Erstellen und Widerrufen von Tokens deaktiviert.</p>
        )}

        {state.error && <p role="alert" className="mt-3 text-sm text-red-800">{state.error}</p>}
        {state.notice && !state.createdToken && <p role="status" className="mt-3 text-sm text-brand-strong">{state.notice}</p>}

        {state.createdToken && (
          <div role="status" className="mt-4 rounded-md border border-brand bg-mint p-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-forest">
                <ShieldAlert size={16} aria-hidden="true" />
                <span>API-Token „{state.createdToken.name}“ erstellt</span>
              </div>
              <button type="button" onClick={() => copyToken(state.createdToken!.token)} className={subtleButton}>
                {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                {copied ? "Kopiert" : "JWT kopieren"}
              </button>
            </div>
            <p className="mb-2 text-xs text-forest">
              Dieser JWT-Token wird aus Sicherheitsgründen nur ein einziges Mal im Klartext angezeigt. Speichere ihn z. B. direkt als <code className="font-mono">REPOSITORIO_API_TOKEN</code> im Kubernetes-Secret.
            </p>
            <textarea
              readOnly
              rows={3}
              aria-label="Erzeugter JWT API-Token"
              value={state.createdToken.token}
              className="w-full rounded border border-line bg-white p-2.5 font-mono text-xs text-ink"
            />
          </div>
        )}
      </section>

      <section className={`${panel} overflow-hidden`}>
        <div className="border-b border-line px-5 py-4">
          <h2 className="text-base font-semibold text-ink">Registrierte API-Tokens ({tokens.length})</h2>
        </div>
        {tokens.length === 0 ? (
          <p className="px-5 py-6 text-sm text-muted">Noch keine API-Tokens vorhanden.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-line bg-canvas text-xs font-medium text-muted">
                  <th className="px-4 py-3">Bezeichnung</th>
                  <th className="px-4 py-3">Benutzer</th>
                  <th className="px-4 py-3">Scope</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Erstellt</th>
                  <th className="px-4 py-3">Läuft ab</th>
                  <th className="px-4 py-3">Zuletzt genutzt</th>
                  <th className="px-4 py-3 text-right">Aktion</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {tokens.map((tok) => {
                  const status = statusInfo[tok.status];
                  return (
                    <tr key={tok.id} className="align-middle">
                      <td className="px-4 py-3 font-medium text-ink">{tok.name}</td>
                      <td className="px-4 py-3 text-muted">{tok.username}</td>
                      <td className="px-4 py-3">
                        <span className="inline-block rounded bg-stone-100 px-2 py-0.5 font-mono text-xs text-ink">
                          {scopeLabels[tok.scope]} ({tok.scope})
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <span className={`inline-block rounded-full px-2.5 py-0.5 text-xs font-medium ${status.style}`}>
                          {status.label}
                        </span>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap text-muted">{stamp(tok.createdAt)}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-muted">{stamp(tok.expiresAt)}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-muted">{stamp(tok.lastUsedAt)}</td>
                      <td className="px-4 py-3 text-right">
                        <RevokeButton token={tok} editable={editable} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
