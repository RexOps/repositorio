"use server";

import { revalidatePath } from "next/cache";
import { getTranslations } from "next-intl/server";
import { requestAdmin, sessionToken } from "../admin-api";
import { ANONYMOUS_ROLES, ASSIGNABLE_ROLES, type AnonymousRole, type UserRole } from "./model";

export type UserActionState = {
  error?: string;
  notice?: string;
  ok?: boolean;
};

const root = "/users";
const usernamePattern = /^[a-z0-9][a-z0-9_.-]{2,63}$/i;
const assignableSet = new Set<string>(ASSIGNABLE_ROLES);
const anonymousSet = new Set<string>(ANONYMOUS_ROLES);

function readRoles(fields: FormData): UserRole[] {
  const unique = new Set<UserRole>();
  for (const value of fields.getAll("roles")) {
    if (typeof value === "string" && assignableSet.has(value)) {
      unique.add(value as UserRole);
    }
  }
  return ASSIGNABLE_ROLES.filter((role) => unique.has(role));
}

function readAnonymousRoles(fields: FormData): AnonymousRole[] {
  const unique = new Set<AnonymousRole>();
  for (const value of fields.getAll("roles")) {
    if (typeof value === "string" && anonymousSet.has(value)) {
      unique.add(value as AnonymousRole);
    }
  }
  return ANONYMOUS_ROLES.filter((role) => unique.has(role));
}

async function handleFailure(response: Response, fallback: string): Promise<UserActionState> {
  const tAuth = await getTranslations("auth.errors");
  if (response.status === 401) return { error: tAuth("sessionExpired") };
  if (response.status === 403) return { error: tAuth("forbidden") };
  try {
    const data = await response.json();
    if (typeof data?.error === "string") return { error: data.error };
  } catch {
    // ignore invalid JSON error payload
  }
  return { error: fallback };
}

export async function createUser(_: UserActionState, fields: FormData): Promise<UserActionState> {
  const t = await getTranslations("users.actions");
  const username = typeof fields.get("username") === "string" ? (fields.get("username") as string).trim().toLowerCase() : "";
  const password = typeof fields.get("password") === "string" ? (fields.get("password") as string) : "";
  const confirmPassword = typeof fields.get("confirmPassword") === "string" ? (fields.get("confirmPassword") as string) : "";
  const disabled = fields.get("status") === "disabled";
  const roles = readRoles(fields);

  if (!usernamePattern.test(username)) return { error: t("invalidUsername") };
  if (username === "anonymous") return { error: t("reservedUsername") };
  if (roles.length === 0) return { error: t("missingRoles") };
  if (password.length < 12 || password.length > 256) return { error: t("invalidPassword") };
  if (password !== confirmPassword) return { error: t("passwordMismatch") };

  try {
    const token = await sessionToken();
    const response = await requestAdmin("/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password, roles, disabled }),
    }, token);
    if (!response.ok) return handleFailure(response, t("createFailed"));
    revalidatePath(root);
    return { ok: true, notice: t("created", { username }) };
  } catch {
    return { error: t("unavailable") };
  }
}

export async function updateUser(_: UserActionState, fields: FormData): Promise<UserActionState> {
  const t = await getTranslations("users.actions");
  const username = typeof fields.get("username") === "string" ? (fields.get("username") as string).trim().toLowerCase() : "";
  const password = typeof fields.get("password") === "string" ? (fields.get("password") as string) : "";
  const confirmPassword = typeof fields.get("confirmPassword") === "string" ? (fields.get("confirmPassword") as string) : "";
  const disabled = fields.get("status") === "disabled";
  const revokeSessions = fields.get("revokeSessions") === "on";
  const roles = readRoles(fields);

  if (!usernamePattern.test(username) || username === "anonymous") return { error: t("invalidUsername") };
  if (roles.length === 0) return { error: t("missingRoles") };

  const body: Record<string, unknown> = { roles, disabled, revokeSessions };
  if (password.length > 0 || confirmPassword.length > 0) {
    if (password.length < 12 || password.length > 256) return { error: t("invalidPassword") };
    if (password !== confirmPassword) return { error: t("passwordMismatch") };
    body.password = password;
  }

  try {
    const token = await sessionToken();
    const response = await requestAdmin(`/users/${encodeURIComponent(username)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }, token);
    if (!response.ok) return handleFailure(response, t("updateFailed"));
    revalidatePath("/", "layout");
    return { ok: true, notice: t("updated", { username }) };
  } catch {
    return { error: t("unavailable") };
  }
}

export async function toggleUserStatus(_: UserActionState, fields: FormData): Promise<UserActionState> {
  const t = await getTranslations("users.actions");
  const username = typeof fields.get("username") === "string" ? (fields.get("username") as string).trim().toLowerCase() : "";
  const disable = fields.get("disabled") === "true";

  if (!usernamePattern.test(username) || username === "anonymous") return { error: t("invalidUsername") };

  try {
    const token = await sessionToken();
    const response = await requestAdmin(`/users/${encodeURIComponent(username)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ disabled: disable }),
    }, token);
    if (!response.ok) return handleFailure(response, t("updateFailed"));
    revalidatePath(root);
    return { ok: true, notice: disable ? t("disabled", { username }) : t("enabled", { username }) };
  } catch {
    return { error: t("unavailable") };
  }
}

export async function deleteUser(_: UserActionState, fields: FormData): Promise<UserActionState> {
  const t = await getTranslations("users.actions");
  const username = typeof fields.get("username") === "string" ? (fields.get("username") as string).trim().toLowerCase() : "";

  if (!usernamePattern.test(username) || username === "anonymous") return { error: t("invalidUsername") };

  try {
    const token = await sessionToken();
    const response = await requestAdmin(`/users/${encodeURIComponent(username)}`, {
      method: "DELETE",
    }, token);
    if (!response.ok) return handleFailure(response, t("deleteFailed"));
    revalidatePath(root);
    return { ok: true, notice: t("deleted", { username }) };
  } catch {
    return { error: t("unavailable") };
  }
}

export async function saveAnonymousConfig(_: UserActionState, fields: FormData): Promise<UserActionState> {
  const t = await getTranslations("users.actions");
  const enabled = fields.get("enabled") === "true";
  const roles = readAnonymousRoles(fields);

  if (enabled && roles.length === 0) return { error: t("anonymousMissingRoles") };

  try {
    const token = await sessionToken();
    const response = await requestAdmin("/users/anonymous", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled, roles }),
    }, token);
    if (!response.ok) return handleFailure(response, t("anonymousSaveFailed"));
    revalidatePath("/", "layout");
    return { ok: true, notice: t("anonymousSaved") };
  } catch {
    return { error: t("unavailable") };
  }
}
