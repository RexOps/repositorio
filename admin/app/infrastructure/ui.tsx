"use client";

import { useFormatter, useTranslations } from "next-intl";
import { useActionState, type ReactNode } from "react";
import Link from "next/link";
import { ShieldAlert } from "lucide-react";
import { type ActionState } from "./actions";
import {
  type Cve, type ImportSummary, type InfraNode, type Severity, severities, uniqueCves,
} from "./model";

export type Tab = "overview" | "tree" | "import";
export type TreeView = "tree" | "impact" | "packages" | "vulnerabilities" | "manage";
export type PackageDisplay = "table" | "tree";
export type PackageTreeMode = "dependencies" | "dependents";
export type Selection = {
  tab: Tab;
  nodeId?: string;
  view: TreeView;
  environment?: string;
  severity?: Severity;
  component?: string;
  display?: PackageDisplay;
  treeMode?: PackageTreeMode;
};
export const panel = "rounded-lg border border-line bg-white";
export const field = "min-h-10 rounded-md border border-line bg-white px-3 py-2 text-sm text-ink";
export const button = "inline-flex min-h-9 items-center justify-center gap-2 rounded-md border border-line bg-white px-3 py-2 text-sm font-medium hover:bg-mint disabled:opacity-50";
export const primary = "inline-flex min-h-9 items-center justify-center gap-2 rounded-md bg-brand-strong px-3 py-2 text-sm font-medium text-white hover:bg-forest disabled:opacity-50";
export const textLink = "font-medium text-brand-strong hover:underline";

export function infraPath({
  tab = "overview",
  nodeId,
  view,
  environment,
  importId,
  severity,
  component,
  display,
  treeMode,
}: Partial<Selection> & { importId?: string } = {}) {
  const params = new URLSearchParams();
  if (tab !== "overview") params.set("tab", tab);
  if (nodeId) params.set("node", nodeId);
  if (view && view !== "tree") params.set("view", view);
  if (environment) params.set("env", environment);
  if (importId) params.set("import", importId);
  if (severity) params.set("severity", severity);
  if (component) params.set("component", component);
  if (display === "tree") params.set("display", "tree");
  if (display === "tree" && treeMode === "dependents") params.set("treeMode", "dependents");
  return params.size ? `/infrastructure?${params}` : "/infrastructure";
}

export const severityStyle: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-900",
  HIGH: "bg-indigo-100 text-indigo-900",
  MEDIUM: "bg-amber-100 text-amber-950",
  LOW: "bg-slate-100 text-slate-700",
  UNKNOWN: "bg-stone-100 text-stone-700",
};

export function SeverityBadge({ severity, count }: { severity: Severity; count?: number }) {
  const t = useTranslations("infrastructure.severityLabels");
  const label = t(severity);
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded px-2 py-1 text-xs font-medium ${severityStyle[severity]}`}>
    {severity === "CRITICAL" && <ShieldAlert size={13} aria-hidden="true" />}
    {count === undefined ? label : `${count} ${label}`}
  </span>;
}

export function CveBadges({ cves, scanned, showZero, hrefFor, linkClassName }: {
  cves: Cve[];
  scanned?: number;
  showZero?: boolean;
  hrefFor?: (severity: Severity) => string;
  linkClassName?: string;
}) {
  const tUi = useTranslations("infrastructure.ui");
  const tSev = useTranslations("infrastructure.severityLabels");
  const counts = new Map<Severity, number>();
  for (const { severity } of uniqueCves(cves)) counts.set(severity, (counts.get(severity) ?? 0) + 1);
  if (!counts.size && !showZero) return <span className="text-sm text-muted">{scanned ? tUi("noCvesFound") : tUi("notScanned")}</span>;
  return <span className="flex flex-wrap gap-1.5">
    {severities.filter(severity => counts.has(severity) || (showZero && severity !== "UNKNOWN"))
      .map(severity => {
        const badge = <SeverityBadge severity={severity} count={counts.get(severity) ?? 0} />;
        if (!hrefFor) return <span key={severity}>{badge}</span>;
        return <Link key={severity} href={hrefFor(severity)} onClick={event => event.stopPropagation()}
          title={tUi("showSeverityTooltip", { severity: tSev(severity) })}
          className={`inline-flex rounded transition-shadow hover:ring-2 hover:ring-brand/50 ${linkClassName ?? ""}`}>
          {badge}
        </Link>;
      })}
  </span>;
}

export function ScanBadge({ scan }: { scan?: ImportSummary }) {
  const tScan = useTranslations("infrastructure.scanLabels");
  const tUi = useTranslations("infrastructure.ui");
  const tone = scan?.state === "scanned" ? "bg-mint text-brand-strong"
    : scan?.state === "queued" ? "bg-amber-100 text-amber-950"
    : scan?.state === "scanning" ? "bg-indigo-100 text-indigo-900"
    : scan?.state === "failed" || scan?.state === "interrupted" ? "bg-red-100 text-red-900" : "bg-stone-100 text-muted";
  return <span className={`inline-block rounded-full px-2 py-1 text-xs font-medium ${tone}`}>
    {scan ? tScan(scan.state) : tUi("notScanned")}
  </span>;
}

export function ScanCoverage({ scanned, total }: { scanned: number; total: number }) {
  const tUi = useTranslations("infrastructure.ui");
  if (!total) return <span className="text-sm text-muted">{tUi("noScanTargets")}</span>;
  return <span className="text-sm text-muted">{tUi("scannedTargets", { scanned, total })}</span>;
}

export function useStamp() {
  const format = useFormatter();
  const tCommon = useTranslations("common");
  return (value: string | null) => {
    if (!value) return "—";
    const timestamp = format.dateTime(new Date(value), { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
    return tCommon("utcTimestamp", { timestamp });
  };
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

export function nodePath(node: InfraNode, byId: Map<string, InfraNode>, unassignedLabel = "Unassigned") {
  const parent = node.parentId ? byId.get(node.parentId) : undefined;
  if (!parent) return node.kind === "service" ? `${unassignedLabel} / ${node.name}` : node.name;
  return `${parent.name} / ${node.name}`;
}
