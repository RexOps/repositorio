"use server";

import { revalidatePath } from "next/cache";
import { requestAdmin, sessionToken, type AdminEndpoint } from "../admin-api";

export type TokenScope = "infrastructure" | "admin";
export type TokenStatus = "active" | "expired" | "revoked";

export type ApiTokenRecord = {
  id: string;
  name: string;
  username: string;
  scope: TokenScope;
  status: TokenStatus;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
};

export type CreatedApiToken = ApiTokenRecord & { token: string };

export type TokenActionState = {
  error?: string;
  notice?: string;
  createdToken?: CreatedApiToken;
};

const root = "/tokens";
const idPattern = /^[1-9][0-9]{0,18}$/;

export async function createApiToken(_: TokenActionState, fields: FormData): Promise<TokenActionState> {
  const session = await sessionToken();
  if (!session) return { error: "Bitte melde dich erneut an." };

  const name = typeof fields.get("name") === "string" ? (fields.get("name") as string).trim() : "";
  const scope = fields.get("scope") === "admin" ? "admin" : "infrastructure";
  const rawDays = typeof fields.get("expiresInDays") === "string" ? (fields.get("expiresInDays") as string).trim() : "90";
  const days = Number.parseInt(rawDays, 10);

  if (!name || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) {
    return { error: "Gib einen Token-Namen mit 1 bis 120 Zeichen ein." };
  }
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    return { error: "Die Gültigkeit muss zwischen 1 und 365 Tagen liegen." };
  }

  try {
    const response = await requestAdmin("/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, scope, expiresInDays: days }),
    }, session);

    if (response.status === 401) return { error: "Deine Anmeldung ist abgelaufen." };
    const data = await response.json();
    if (!response.ok) {
      return { error: typeof data?.error === "string" ? data.error : "Der API-Token konnte nicht erstellt werden." };
    }
    revalidatePath(root);
    return {
      notice: `API-Token „${data.name}“ erstellt.`,
      createdToken: data as CreatedApiToken,
    };
  } catch {
    return { error: "Die Token-Verwaltung ist gerade nicht erreichbar." };
  }
}

export async function revokeApiToken(_: TokenActionState, fields: FormData): Promise<TokenActionState> {
  const session = await sessionToken();
  if (!session) return { error: "Bitte melde dich erneut an." };

  const id = fields.get("id");
  if (typeof id !== "string" || !idPattern.test(id)) {
    return { error: "Ungültige Token-ID." };
  }

  const endpoint: AdminEndpoint = `/tokens/${id}`;
  try {
    const response = await requestAdmin(endpoint, { method: "DELETE" }, session);
    if (response.status === 401) return { error: "Deine Anmeldung ist abgelaufen." };
    if (!response.ok) {
      const data = await response.json();
      return { error: typeof data?.error === "string" ? data.error : "Der API-Token konnte nicht widerrufen werden." };
    }
    revalidatePath(root);
    return { notice: "API-Token widerrufen." };
  } catch {
    return { error: "Die Token-Verwaltung ist gerade nicht erreichbar." };
  }
}
