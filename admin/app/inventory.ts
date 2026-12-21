import { getTranslations } from "next-intl/server";
import type { Locale } from "../i18n/config";
import { requestAdmin } from "./admin-api";
import type { Repository } from "./repositories";

type Inventory =
  | { mode: "live"; repositories: Repository[]; username: string }
  | { mode: "unauthorized" }
  | { mode: "unavailable"; message: string };

const demoRepositoriesByLocale: Record<Locale, Repository[]> = {
  en: [
    { name: "base-packages", format: "Apt", kind: "mirror", ready: true, architecture: "amd64", distribution: "stable", component: "main", sourceHost: "packages.example.invalid", snapshots: ["release-11", "preview-12"] },
    { name: "docs-packages", format: "Plain", kind: "local", ready: true, architecture: null, distribution: null, component: null, sourceHost: null, snapshots: [] },
    { name: "release-packages", format: "Apt", kind: "mirror", ready: true, architecture: "arm64", distribution: "stable", component: "main", sourceHost: "packages.example.invalid", snapshots: ["release-12"] },
    { name: "security-updates", format: "Apt", kind: "mirror", ready: true, architecture: "amd64", distribution: "stable-security", component: "main", sourceHost: "security.example.invalid", snapshots: [] },
    { name: "test-packages", format: "Yum", kind: "local", ready: false, architecture: "x86_64", distribution: null, component: null, sourceHost: null, snapshots: [] },
    { name: "tools", format: "OpenSuSE", kind: "mirror", ready: true, architecture: "x86_64", distribution: null, component: null, sourceHost: "tools.example.invalid", snapshots: ["preview-12"] },
  ],
  de: [
    { name: "basis-pakete", format: "Apt", kind: "mirror", ready: true, architecture: "amd64", distribution: "stable", component: "main", sourceHost: "packages.example.invalid", snapshots: ["freigabe-11", "vorschau-12"] },
    { name: "dokumentation-pakete", format: "Plain", kind: "local", ready: true, architecture: null, distribution: null, component: null, sourceHost: null, snapshots: [] },
    { name: "release-pakete", format: "Apt", kind: "mirror", ready: true, architecture: "arm64", distribution: "stable", component: "main", sourceHost: "packages.example.invalid", snapshots: ["freigabe-12"] },
    { name: "sicherheits-updates", format: "Apt", kind: "mirror", ready: true, architecture: "amd64", distribution: "stable-security", component: "main", sourceHost: "security.example.invalid", snapshots: [] },
    { name: "test-pakete", format: "Yum", kind: "local", ready: false, architecture: "x86_64", distribution: null, component: null, sourceHost: null, snapshots: [] },
    { name: "werkzeuge", format: "OpenSuSE", kind: "mirror", ready: true, architecture: "x86_64", distribution: null, component: null, sourceHost: "tools.example.invalid", snapshots: ["vorschau-12"] },
  ],
};

export function getDemoRepositories(locale: Locale): Repository[] {
  return demoRepositoriesByLocale[locale];
}

function isRepository(value: unknown): value is Repository {
  if (!value || typeof value !== "object") return false;
  const row = value as Record<keyof Repository, unknown>;
  const download = row.download as Repository["download"];
  return typeof row.name === "string" &&
    typeof row.format === "string" &&
    (row.kind === "mirror" || row.kind === "local") &&
    typeof row.ready === "boolean" &&
    [row.architecture, row.distribution, row.component, row.sourceHost]
      .every((field) => field === null || typeof field === "string") &&
    Array.isArray(row.snapshots) && row.snapshots.every((tag) => typeof tag === "string") &&
    (download === undefined || (download !== null &&
      ["default", "both", "ipv4", "ipv6"].includes(download.ipFamily) &&
      (download.timeout === null || typeof download.timeout === "number") &&
      typeof download.defaultTimeout === "number" &&
      typeof download.parallelism === "number"));
}

export async function getInventory(token?: string): Promise<Inventory> {
  try {
    const response = await requestAdmin("/repositories", undefined, token);
    if (response.status === 401) return { mode: "unauthorized" };
    if (!response.ok) throw new Error("Inventory request failed");
    const payload = await response.json();
    if (typeof payload?.username !== "string" ||
        !Array.isArray(payload.repositories) || !payload.repositories.every(isRepository)) {
      throw new Error("Invalid inventory response");
    }
    return { mode: "live", repositories: payload.repositories, username: payload.username };
  } catch {
    const t = await getTranslations("repositories");
    return {
      mode: "unavailable",
      message: t("unavailableMessage"),
    };
  }
}
