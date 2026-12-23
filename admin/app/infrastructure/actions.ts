"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { requestAdmin, sessionToken, type AdminEndpoint } from "../admin-api";

export type ActionState = { error?: string; notice?: string };
const root = "/infrastructure";
const maxUpload = 10 * 1024 * 1024;
const idPattern = /^[1-9][0-9]{0,18}$/;

async function mutate(path: AdminEndpoint, init: RequestInit, notice: string, query?: URLSearchParams) {
  const tAuth = await getTranslations("auth.errors");
  const tErrors = await getTranslations("infrastructure.errors");

  const token = await sessionToken();
  try {
    const response = await requestAdmin(path, init, token, query);
    if (response.status === 401) return { state: { error: tAuth("sessionExpired") } };
    if (response.status === 403) return { state: { error: tAuth("forbidden") } };
    const data = response.status === 204 ? null : await response.json();
    if (!response.ok) return { state: { error: typeof data?.error === "string" ? data.error : tErrors("saveFailed") } };
    revalidatePath(root);
    return { state: { notice }, data };
  } catch {
    return { state: { error: tErrors("unavailable") } };
  }
}

function json(method: string, body: Record<string, FormDataEntryValue | number | null>) {
  return { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
}

export async function saveNode(_: ActionState, fields: FormData): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  const id = fields.get("id");
  if (id && (typeof id !== "string" || !idPattern.test(id))) return { error: tErrors("invalidEntry") };
  const path: AdminEndpoint = id ? `/infrastructure/nodes/${id}` : "/infrastructure/nodes";
  const parentId = fields.get("parentId");
  const { state } = await mutate(path, json(id ? "PUT" : "POST", {
    kind: fields.get("kind"), name: fields.get("name"), parentId: parentId || null, environment: fields.get("environment"),
  }), tActions("nodeSaved"));
  return state;
}

export async function saveLink(_: ActionState, fields: FormData): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  const id = fields.get("id");
  if (id && (typeof id !== "string" || !idPattern.test(id))) return { error: tErrors("invalidLink") };
  const { state } = await mutate(id ? `/infrastructure/links/${id}` : "/infrastructure/links", json(id ? "PUT" : "POST", {
    sourceId: fields.get("sourceId"), targetId: fields.get("targetId"), relationship: fields.get("relationship"), impact: fields.get("impact"),
    createOnly: id ? null : "1",
  }), tActions("linkSaved"));
  return state;
}

export async function savePosition(id: string, parentId: string | null, x: number, y: number): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  if (!idPattern.test(id) || (parentId !== null && !idPattern.test(parentId)) || ![x, y].every(Number.isSafeInteger)) {
    return { error: tErrors("invalidPosition") };
  }
  const { state } = await mutate(`/infrastructure/nodes/${id}/position`, json("PUT", { parentId, x, y }), tActions("positionSaved"));
  return state;
}

export async function deleteLink(_: ActionState, fields: FormData): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  const id = fields.get("id");
  if (typeof id !== "string" || !idPattern.test(id)) return { error: tErrors("invalidLink") };
  const { state } = await mutate(`/infrastructure/links/${id}`, { method: "DELETE" }, tActions("linkDeleted"));
  return state;
}

export async function uploadSbom(_: ActionState, fields: FormData): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  const file = fields.get("sbom");
  const target = fields.get("target");
  if (!(file instanceof File) || !file.size) return { error: tErrors("selectSbom") };
  if (file.size > maxUpload) return { error: tErrors("maxSize") };
  if (typeof target !== "string" || !idPattern.test(target)) return { error: tErrors("selectTarget") };
  const { state, data } = await mutate("/infrastructure/imports", {
    method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file,
  }, tActions("sbomImported"), new URLSearchParams({ target, filename: file.name }));
  if (typeof data?.id === "string") redirect(`${root}?tab=import&import=${data.id}`);
  return state;
}

export async function rescan(_: ActionState, fields: FormData): Promise<ActionState> {
  const tErrors = await getTranslations("infrastructure.errors");
  const tActions = await getTranslations("infrastructure.actions");

  const id = fields.get("id");
  if (typeof id !== "string" || !idPattern.test(id)) return { error: tErrors("invalidImport") };
  const { state } = await mutate(`/infrastructure/imports/${id}/rescan`, { method: "POST" }, tActions("scanStarted"));
  return state;
}
