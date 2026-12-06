"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { requestAdmin, sessionToken, type AdminEndpoint } from "./admin-api";

type ActionState = { error?: string; message?: string };

export async function runAdminAction(_state: ActionState, form: FormData): Promise<ActionState> {
  const token = await sessionToken();
  if (!token) return { error: "Bitte melde dich erneut an." };

  const action = form.get("action");
  let endpoint: AdminEndpoint;
  let fields: string[];
  let method = "POST";
  let message: string;
  switch (action) {
    case "mirror":
      endpoint = "/mirrors";
      fields = ["name", "url", "type", "arch", "dist", "component", "ecosystem", "sync", "ipFamily", "downloadTimeout", "downloadParallelism"];
      message = "Mirror angelegt. Synchronisierung eingeplant.";
      break;
    case "mirrorDownload":
      endpoint = "/mirrors/download";
      fields = ["repository", "ipFamily", "downloadTimeout", "downloadParallelism"];
      method = "PUT";
      message = "Download-Einstellungen gespeichert.";
      break;
    case "operation":
      endpoint = "/operations";
      fields = ["repository", "kind", "tag", "source"];
      message = form.get("kind") === "delete_mirror" ? "Mirror wird entfernt." : "Auftrag gestartet.";
      break;
    case "controlOperation":
      endpoint = "/operations/control";
      fields = ["id", "command"];
      message = form.get("command") === "cancel" ? "Abbruch angefordert." : "Fortsetzung eingeplant.";
      break;
    case "deleteTag":
      endpoint = "/registry/tag";
      fields = ["registry", "image", "tag", "digest"];
      method = "DELETE";
      message = "Tag entfernt.";
      break;
    case "securitySource":
      endpoint = "/security/source";
      fields = ["repository", "mode", "ecosystem"];
      method = "PUT";
      message = "Datenquelle gespeichert.";
      break;
    case "osvCatalog":
      endpoint = "/security/catalog";
      fields = ["ecosystem"];
      message = "OSV-Download eingeplant.";
      break;
    default:
      return { error: "Unbekannte Aktion." };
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
    if (response.status === 401) return { error: "Bitte melde dich erneut an." };
    if (!response.ok) {
      const result = await response.json();
      return { error: response.status < 500 && typeof result.error === "string"
        ? result.error : "Die Aktion konnte nicht ausgeführt werden." };
    }
    if (action === "controlOperation" && body.command === "resume") {
      const { id } = await response.json();
      if (typeof id === "string" && /^[1-9][0-9]{0,18}$/.test(id)) resumedJob = id;
    }
    revalidatePath("/", "layout");
  } catch {
    return { error: "Die Verbindung zur Admin-API ist gerade nicht verfügbar." };
  }
  if (resumedJob) redirect(`/mirror?job=${resumedJob}`);
  return { message };
}
