"use server";

import { revalidatePath } from "next/cache";
import { getTranslations } from "next-intl/server";
import { requestAdmin, sessionToken, type AdminEndpoint } from "../admin-api";
import type { TokenScope } from "../auth";

export type { TokenScope };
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
  const tAuth = await getTranslations("auth.errors");
  const t = await getTranslations("tokens.actions");

  const session = await sessionToken();
  if (!session) return { error: tAuth("reauthenticate") };

  const name = typeof fields.get("name") === "string" ? (fields.get("name") as string).trim() : "";
  const rawScope = fields.get("scope");
  const scope: TokenScope = rawScope === "admin" || rawScope === "repository" || rawScope === "infrastructure"
    ? rawScope
    : "infrastructure";
  const rawDays = typeof fields.get("expiresInDays") === "string" ? (fields.get("expiresInDays") as string).trim() : "90";
  const days = Number.parseInt(rawDays, 10);

  if (!name || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) {
    return { error: t("invalidName") };
  }
  if (!Number.isInteger(days) || days < 1 || days > 365) {
    return { error: t("invalidDays") };
  }

  try {
    const response = await requestAdmin("/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, scope, expiresInDays: days }),
    }, session);

    if (response.status === 401) return { error: tAuth("sessionExpired") };
    if (response.status === 403) return { error: tAuth("forbidden") };
    const data = await response.json();
    if (!response.ok) {
      return { error: typeof data?.error === "string" ? data.error : t("createFailed") };
    }
    revalidatePath(root);
    return {
      notice: t("created", { name: String(data.name) }),
      createdToken: data as CreatedApiToken,
    };
  } catch {
    return { error: t("unavailable") };
  }
}

export async function revokeApiToken(_: TokenActionState, fields: FormData): Promise<TokenActionState> {
  const tAuth = await getTranslations("auth.errors");
  const t = await getTranslations("tokens.actions");

  const session = await sessionToken();
  if (!session) return { error: tAuth("reauthenticate") };

  const id = fields.get("id");
  if (typeof id !== "string" || !idPattern.test(id)) {
    return { error: t("invalidId") };
  }

  const endpoint: AdminEndpoint = `/tokens/${id}`;
  try {
    const response = await requestAdmin(endpoint, { method: "DELETE" }, session);
    if (response.status === 401) return { error: tAuth("sessionExpired") };
    if (response.status === 403) return { error: tAuth("forbidden") };
    if (!response.ok) {
      const data = await response.json();
      return { error: typeof data?.error === "string" ? data.error : t("revokeFailed") };
    }
    revalidatePath(root);
    return { notice: t("revoked") };
  } catch {
    return { error: t("unavailable") };
  }
}
