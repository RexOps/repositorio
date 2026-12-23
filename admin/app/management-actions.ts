"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { getTranslations } from "next-intl/server";
import { requestAdmin, sessionToken, type AdminEndpoint } from "./admin-api";

type ActionState = { error?: string; message?: string };

export async function runAdminAction(_state: ActionState, form: FormData): Promise<ActionState> {
  const tAuth = await getTranslations("auth.errors");
  const tErrors = await getTranslations("errors");
  const tMirrors = await getTranslations("mirrors.actions");
  const tRegistry = await getTranslations("registry.actions");
  const tSecurity = await getTranslations("security.actions");

  const token = await sessionToken();

  const action = form.get("action");
  let endpoint: AdminEndpoint;
  let fields: string[];
  let method = "POST";
  let message: string;
  switch (action) {
    case "mirror":
      endpoint = "/mirrors";
      fields = ["name", "url", "type", "arch", "dist", "component", "ecosystem", "sync", "ipFamily", "downloadTimeout", "downloadParallelism"];
      message = tMirrors("mirrorCreated");
      break;
    case "mirrorDownload":
      endpoint = "/mirrors/download";
      fields = ["repository", "ipFamily", "downloadTimeout", "downloadParallelism"];
      method = "PUT";
      message = tMirrors("downloadSaved");
      break;
    case "operation":
      endpoint = "/operations";
      fields = ["repository", "kind", "tag", "source"];
      message = form.get("kind") === "delete_mirror" ? tMirrors("mirrorDeleting") : tMirrors("jobStarted");
      break;
    case "controlOperation":
      endpoint = "/operations/control";
      fields = ["id", "command"];
      message = form.get("command") === "cancel" ? tMirrors("cancelRequested") : tMirrors("resumeScheduled");
      break;
    case "deleteTag":
      endpoint = "/registry/tag";
      fields = ["registry", "image", "tag", "digest"];
      method = "DELETE";
      message = tRegistry("tagDeleted");
      break;
    case "securitySource":
      endpoint = "/security/source";
      fields = ["repository", "mode", "ecosystem"];
      method = "PUT";
      message = tSecurity("sourceSaved");
      break;
    case "osvCatalog":
      endpoint = "/security/catalog";
      fields = ["ecosystem"];
      message = tSecurity("osvScheduled");
      break;
    default:
      return { error: tErrors("unknownAction") };
  }

  const body: Record<string, string> = {};
  for (const field of fields) {
    const value = form.get(field);
    if (typeof value === "string") body[field] = value.trim();
  }

  let resumedJob: string | undefined;
  try {
    const response = await requestAdmin(endpoint, {
      method,
      body: JSON.stringify(body),
      headers: { "Content-Type": "application/json" },
    }, token);
    if (response.status === 401) return { error: tAuth("reauthenticate") };
    if (response.status === 403) return { error: tAuth("forbidden") };
    if (!response.ok) {
      const result = await response.json();
      return { error: response.status < 500 && typeof result.error === "string"
        ? result.error : tErrors("actionFailed") };
    }
    if (action === "controlOperation" && body.command === "resume") {
      const { id } = await response.json();
      if (typeof id === "string" && /^[1-9][0-9]{0,18}$/.test(id)) resumedJob = id;
    }
    revalidatePath("/", "layout");
  } catch {
    return { error: tErrors("adminApiUnavailable") };
  }
  if (resumedJob) redirect(`/mirror?job=${resumedJob}`);
  return { message };
}
