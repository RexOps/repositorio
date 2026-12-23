import { getTranslations } from "next-intl/server";
import { requestAdmin, type AdminEndpoint } from "./admin-api";

export type Operation = {
  id: string;
  repository: string;
  kind: "mirror" | "snapshot" | "delete_snapshot" | "delete_mirror" | "storage" | "osv";
  state: "queued" | "running" | "cancelling" | "cancelled" | "succeeded" | "failed" | "interrupted";
  message: string | null;
  createdAt: string;
};

export type MirrorOperation = Operation & {
  latest: boolean;
  progress: {
    phase: "metadata" | "planning" | "packages" | "images" | "publishing";
    transferredBytes: number;
    remainingPackageBytes: number | null;
    totalPackageBytes: number | null;
    files: { path: string; receivedBytes: number; totalBytes: number | null }[];
  } | null;
};

export type Activity = {
  recent: Operation[];
  mirrors: Operation[];
  daily: { day: string; succeeded: number; failed: number }[];
  storage: { repository: string; bytes: string; measuredAt: string }[];
};

export type Registry = {
  registries: string[];
  registry: string | null;
  images: string[];
  image: string | null;
  tags: { tag: string; digest: string | null }[];
  manifestError?: string;
  manifest?: { tag: string; digest: string; mediaType: string; bytes: number; content: unknown };
};

export type Advisory = {
  id: string;
  aliases?: string[];
  synopsis?: string;
  status?: string;
  available_version?: string;
  fixed_versions?: string[];
  vendor_fixed_versions?: string[];
  fix_mirrored?: boolean;
  severity?: { type: string; score: string }[];
};

export type Security = {
  sources: { repository: string; format: string; mode: string; ecosystem: string | null; importedAt: string | null }[];
  report?: {
    package: string;
    version: string;
    status: "affected" | "no_known_issues" | "unknown";
    advisories: Advisory[];
    updates: Record<string, (Omit<Advisory, "id"> & { advisory_name?: string; source?: string })[]>;
  };
};

export type CatalogAdvisory = Advisory & {
  release: string;
  versions: string[];
  ranges: { type: string; repo?: string; events: Record<string, string>[] }[];
};

export type SecurityCatalog = {
  ecosystems: string[];
  catalogs: { ecosystem: string; releases: string[]; packageCount: number; importedAt: string }[];
  jobs: (Pick<Operation, "state" | "message"> & { ecosystem: string })[];
  report?: { package: string; entries: CatalogAdvisory[]; page: number; hasMore: boolean };
};

export async function fetchSection<T>(path: AdminEndpoint, token?: string, query?: URLSearchParams): Promise<
  { data: T } | { error: string }
> {
  const tErrors = await getTranslations("errors");
  try {
    const response = await requestAdmin(path, undefined, token, query);
    if (response.ok) return { data: await response.json() as T };
    const result = await response.json();
    return { error: response.status < 500 && typeof result.error === "string"
      ? result.error : tErrors("loadDataFailed") };
  } catch {
    return { error: tErrors("adminApiUnavailable") };
  }
}
