"use client";

import { useActionState, type ReactNode } from "react";
import { ShieldAlert } from "lucide-react";
import { type ActionState } from "./actions";
import {
  type Cve, type ImportSummary, type InfraNode, type Severity, scanLabels, severityLabels, severities, uniqueCves,
} from "./model";

export type Tab = "overview" | "tree" | "import";
export type TreeView = "tree" | "impact" | "packages" | "manage";
export type Selection = { tab: Tab; nodeId?: string; view: TreeView; environment?: string };
export const panel = "rounded-lg border border-line bg-white";
export const field = "min-h-10 rounded-md border border-line bg-white px-3 py-2 text-sm text-ink";
export const button = "inline-flex min-h-9 items-center justify-center gap-2 rounded-md border border-line bg-white px-3 py-2 text-sm font-medium hover:bg-mint disabled:opacity-50";
export const primary = "inline-flex min-h-9 items-center justify-center gap-2 rounded-md bg-brand-strong px-3 py-2 text-sm font-medium text-white hover:bg-forest disabled:opacity-50";
export const textLink = "font-medium text-brand-strong hover:underline";

export function infraPath({ tab = "overview", nodeId, view, environment, importId }: Partial<Selection> & { importId?: string } = {}) {
  const params = new URLSearchParams();
  if (tab !== "overview") params.set("tab", tab);
  if (nodeId) params.set("node", nodeId);
  if (view && view !== "tree") params.set("view", view);
  if (environment) params.set("env", environment);
  if (importId) params.set("import", importId);
  return params.size ? `/infrastruktur?${params}` : "/infrastruktur";
}

const severityStyle: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-900",
  HIGH: "bg-indigo-100 text-indigo-900",
  MEDIUM: "bg-amber-100 text-amber-950",
  LOW: "bg-slate-100 text-slate-700",
  UNKNOWN: "bg-stone-100 text-stone-700",
};

export function SeverityBadge({ severity, count }: { severity: Severity; count?: number }) {
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-medium ${severityStyle[severity]}`}>
    {severity === "CRITICAL" && <ShieldAlert size={13} aria-hidden="true" />}
    {count === undefined ? severityLabels[severity] : `${count} ${severityLabels[severity]}`}
  </span>;
}

export function CveBadges({ cves, scanned, showZero }: { cves: Cve[]; scanned?: number; showZero?: boolean }) {
  const counts = new Map<Severity, number>();
  for (const { severity } of uniqueCves(cves)) counts.set(severity, (counts.get(severity) ?? 0) + 1);
  if (!counts.size && !showZero) return <span className="text-sm text-muted">{scanned ? "Keine CVEs gefunden" : "Nicht gescannt"}</span>;
  return <span className="flex flex-wrap gap-1.5">
    {severities.filter(severity => counts.has(severity) || (showZero && severity !== "UNKNOWN"))
      .map(severity => <SeverityBadge key={severity} severity={severity} count={counts.get(severity) ?? 0} />)}
  </span>;
}

export function ScanBadge({ scan }: { scan?: ImportSummary }) {
  const tone = scan?.state === "scanned" ? "bg-mint text-brand-strong"
    : scan?.state === "queued" ? "bg-amber-100 text-amber-950"
    : scan?.state === "scanning" ? "bg-indigo-100 text-indigo-900"
    : scan?.state === "failed" || scan?.state === "interrupted" ? "bg-red-100 text-red-900" : "bg-stone-100 text-muted";
  return <span className={`inline-block rounded-full px-2 py-1 text-xs font-medium ${tone}`}>
    {scan ? scanLabels[scan.state] : "Nicht gescannt"}
  </span>;
}

export function ScanCoverage({ scanned, total }: { scanned: number; total: number }) {
  if (!total) return <span className="text-sm text-muted">Keine Scan-Ziele</span>;
  return <span className="text-sm text-muted">{scanned} von {total} {total === 1 ? "Ziel" : "Zielen"} gescannt</span>;
}

const dateFormat = new Intl.DateTimeFormat("de-DE", { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
export function stamp(value: string | null) {
  return value ? `${dateFormat.format(new Date(value))} UTC` : "—";
}

export function ActionForm({ action, children, className, onReset }: {
  action: (state: ActionState, fields: FormData) => Promise<ActionState>;
  children: (pending: boolean) => ReactNode;
  className?: string;
  onReset?: () => void;
}) {
  const [state, submit, pending] = useActionState(action, {});
  return <form action={submit} className={className} onReset={onReset}>
    {children(pending)}
    {state.error && <p role="alert" className="mt-2 text-sm text-red-800">{state.error}</p>}
    {state.notice && <p role="status" className="mt-2 text-sm text-brand-strong">{state.notice}</p>}
  </form>;
}

export function Labeled({ name, children }: { name: string; children: ReactNode }) {
  return <label className="grid gap-1.5 text-sm font-medium">{name}{children}</label>;
}

export function nodePath(node: InfraNode, byId: Map<string, InfraNode>) {
  const parent = node.parentId ? byId.get(node.parentId) : undefined;
  if (!parent) return node.kind === "service" ? `Nicht zugeordnet / ${node.name}` : node.name;
  return `${parent.name} / ${node.name}`;
}
