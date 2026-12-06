"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowLeft, ArrowRight, Folder, Network, Package, Server, ShieldCheck, Upload, Workflow } from "lucide-react";
import { RescanForm, UploadForm } from "./forms";
import {
  type ImportDetails, type InfraNode, type Infrastructure, type ScopeFinding, type Severity,
  hierarchy, scanSummary, severityLabels, severities,
} from "./model";
import { PackageWorkspace } from "./packages";
import { TreeWorkspace } from "./tree";
import { VulnerabilitiesWorkspace } from "./vulnerabilities";
import {
  button, CveBadges, field, infraPath, Labeled, panel, primary, ScanBadge, ScanCoverage, type Selection, stamp, textLink,
} from "./ui";

type Hierarchy = ReturnType<typeof hierarchy>;
type Scans = Map<string, Infrastructure["latest"][number]>;

function Overview({ data, tree, scans, environment, editable }: {
  data: Infrastructure; tree: Hierarchy; scans: Scans; environment?: string; editable: boolean;
}) {
  const [query, setQuery] = useState("");
  const [group, setGroup] = useState("");
  const [selectedEnvironment, setEnvironment] = useState(environment ?? "");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [scanStatus, setScanStatus] = useState("");
  const unassignedFilter = "__unassigned__";
  const groups = (tree.children.get(null) ?? []).filter(node => node.kind === "group");
  const systems = data.nodes.filter(node => node.kind === "system");
  const unassignedServices = data.nodes.filter(node => node.kind === "service" && !node.parentId);
  const entries = data.nodes.filter(node => node.kind === "system" || node.kind === "project" || (node.kind === "service" && !node.parentId));
  const environments = [...new Set(systems.flatMap(node => node.environment ? [node.environment] : []))].sort();
  const q = query.trim().toLocaleLowerCase();
  const inventory = entries.flatMap(node => {
    if ((group === unassignedFilter ? node.parentId !== null : group && group !== node.parentId) || (selectedEnvironment && selectedEnvironment !== node.environment)) return [];
    const services = tree.children.get(node.id) ?? [];
    const owner = node.parentId ? (tree.byId.get(node.parentId)?.name ?? "") : "";
    const summary = scanSummary([node, ...services], scans);
    if (q && ![node.name, owner || "Nicht zugeordnet", ...services.map(item => item.name), ...summary.cves.map(item => item.id)].some(value => value.toLocaleLowerCase().includes(q))) return [];
    if (severity && !summary.cves.some(cve => cve.severity === severity)) return [];
    const status = summary.scanned === summary.total ? "complete" : summary.scanned ? "partial" : "missing";
    if (scanStatus && status !== scanStatus) return [];
    return [{ node, services, owner, summary }];
  });
  const targets = inventory.flatMap(({ node, services }) => [node, ...services]);
  const summary = scanSummary(targets, scans);
  const filtered = Boolean(q || group || selectedEnvironment || severity || scanStatus);
  const counts = [
    { label: "Gruppen", number: filtered ? new Set(inventory.flatMap(row => row.node.parentId ? [row.node.parentId] : [])).size : groups.length, icon: Folder },
    { label: "Systeme", number: inventory.filter(row => row.node.kind === "system").length, icon: Server },
    { label: "Dienste", number: summary.services, icon: Workflow },
    { label: "Softwareprojekte", number: inventory.filter(row => row.node.kind === "project").length, icon: Package },
    { label: "Dienste gescannt", number: `${summary.scannedServices} von ${summary.services}`, icon: ShieldCheck },
  ];
  return <section className="grid gap-5">
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 2xl:grid-cols-5">
      {counts.map(({ label, number, icon: Icon }) => <article key={label} className={`${panel} flex items-center justify-between gap-2 p-4`}>
        <div><p className="text-sm text-muted">{label}</p><p className="mt-1 text-2xl font-semibold tabular-nums">{number}</p></div>
        <span className="rounded-md bg-mint p-2 text-brand-strong"><Icon size={20} aria-hidden="true" /></span>
      </article>)}
    </div>
    <div className={`${panel} flex flex-wrap items-center gap-3 p-4`}>
      <h2 className="text-sm font-semibold">Eindeutige CVEs</h2>
      <CveBadges cves={summary.cves} scanned={summary.scanned} showZero={summary.scanned > 0}
        hrefFor={severity => infraPath({ tab: "tree", view: "vulnerabilities", severity })} />
      <span className="ml-auto text-xs text-muted">Letzter Scan {stamp(summary.lastScan)}</span>
    </div>
    <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_250px]">
      <section className={`${panel} min-w-0`}>
        <div className="border-b border-line p-4">
          <h2 className="mb-3 font-semibold">{unassignedServices.length ? "Systeme, Projekte und unzugeordnete Dienste" : "Systeme und Softwareprojekte"}</h2>
          <div className="flex flex-wrap items-end gap-2">
            <Labeled name="Suche"><input className={field} type="search" placeholder="Name oder CVE" value={query} onChange={event => setQuery(event.target.value)} /></Labeled>
            <Labeled name="Gruppe"><select className={field} value={group} onChange={event => setGroup(event.target.value)}>
              <option value="">Alle Gruppen</option>
              {unassignedServices.length > 0 && <option value={unassignedFilter}>Nicht zugeordnet</option>}
              {groups.map(node => <option key={node.id} value={node.id}>{node.name}</option>)}
            </select></Labeled>
            <Labeled name="Umgebung"><select className={field} value={selectedEnvironment} onChange={event => setEnvironment(event.target.value)}>
              <option value="">Alle Umgebungen</option>{environments.map(value => <option key={value} value={value}>{value}</option>)}
            </select></Labeled>
            <Labeled name="Schweregrad"><select className={field} value={severity} onChange={event => setSeverity(event.target.value as Severity | "")}>
              <option value="">Alle</option>{severities.map(level => <option key={level} value={level}>{severityLabels[level]}</option>)}
            </select></Labeled>
            <Labeled name="Scanstatus"><select className={field} value={scanStatus} onChange={event => setScanStatus(event.target.value)}>
              <option value="">Alle</option><option value="complete">Vollständig</option><option value="partial">Teilweise</option><option value="missing">Nicht gescannt</option>
            </select></Labeled>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-sm">
            <thead className="bg-canvas text-muted"><tr>
              <th className="px-4 py-3 font-medium">System / Projekt</th><th className="px-3 py-3 font-medium">Gruppe</th>
              <th className="px-3 py-3 font-medium">Dienste</th><th className="px-3 py-3 font-medium">CVEs / Scanstatus</th>
            </tr></thead>
            <tbody className="divide-y divide-line">
              {inventory.map(({ node, services, owner, summary }) => <tr key={node.id}>
                <td className="px-4 py-3 align-top"><Link href={infraPath({ tab: "tree", nodeId: node.id, view: node.kind === "system" ? "tree" : "packages" })}
                  className={`${textLink} break-all font-mono`}>{node.name}</Link>
                  <p className="mt-1 text-xs text-muted">{node.kind === "system" ? node.environment : node.kind === "project" ? "Softwareprojekt" : "Dienst · Kein System"}</p></td>
                <td className="px-3 py-3 align-top">{owner || <>
                  <span className="text-muted">Nicht zugeordnet</span>
                  {editable && <Link href={infraPath({ tab: "tree", nodeId: node.id, view: "manage" })} className={`${textLink} block text-xs`}>System zuordnen</Link>}
                </>}</td>
                <td className="px-3 py-3 align-top"><ul className="space-y-1">
                  {services.map(service => <li key={service.id}><Link href={infraPath({ tab: "tree", nodeId: service.id, view: "packages" })}
                    className={`${textLink} break-all font-mono text-xs`}>{service.name}</Link></li>)}
                </ul>{!services.length && "—"}</td>
                <td className="space-y-2 px-3 py-3 align-top"><CveBadges cves={summary.cves} scanned={summary.scanned}
                  hrefFor={severity => infraPath({ tab: "tree", nodeId: node.id, view: "vulnerabilities", severity })} />
                  <ScanCoverage scanned={summary.scanned} total={summary.total} /></td>
              </tr>)}
            </tbody>
          </table>
        </div>
        {!inventory.length && <div className="p-5 text-sm text-muted">
          {entries.length ? "Keine Systeme oder Projekte entsprechen diesen Filtern." : "Es sind noch keine Systeme oder Projekte erfasst."}
          {!entries.length && editable && <Link className={`${textLink} ml-2`} href={infraPath({ tab: "tree", view: "manage" })}>Gruppen und Einträge anlegen</Link>}
        </div>}
      </section>
      <aside className={`${panel} grid gap-3 p-4`}>
        <h2 className="font-semibold">Zuletzt importiert</h2>
        {!data.imports.length && <p className="text-sm text-muted">Es gibt noch keine SBOM-Importe.</p>}
        {data.imports.slice(0, 3).map(scan => <div key={scan.id} className="grid gap-1 border-b border-line pb-3 last:border-0">
          <Link className={`${textLink} break-all font-mono text-xs`} href={infraPath({ tab: "import", importId: scan.id })}>{scan.filename}</Link>
          <div className="flex flex-wrap items-center gap-2"><ScanBadge scan={scan} /><span className="text-xs text-muted">{stamp(scan.createdAt)}</span></div>
        </div>)}
        <Link href={infraPath({ tab: "import" })} className={`${textLink} flex items-center gap-1 text-sm`}>Zum SBOM-Import <ArrowRight size={14} aria-hidden="true" /></Link>
      </aside>
    </div>
  </section>;
}

function Imports({ data, active, tree, details, editable, selection }: {
  data: Infrastructure; active?: InfraNode; tree: Hierarchy; details?: ImportDetails; editable: boolean; selection: Selection;
}) {
  return <section className="grid gap-5">
    {editable && <UploadForm key={active?.id ?? "upload"} nodes={data.nodes} defaultTarget={active?.id} />}
    {details && <section className="grid gap-3">
      <div className={`${panel} flex flex-wrap items-center justify-between gap-3 p-4`}>
        <div>
          <h2 className="break-all font-mono font-semibold">{details.filename}</h2>
          <p className="text-sm text-muted">{details.format} · {details.packageCount} Pakete · {details.fileCount} Dateipfade {details.artifact && `· ${details.artifact}`}</p>
          <p className="break-all font-mono text-xs text-muted" title="SHA-256 der importierten Datei">SHA-256 {details.digest}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScanBadge scan={details} />{editable && details.state !== "scanning" && details.state !== "queued" && <RescanForm id={details.id} />}
        </div>
      </div>
      <PackageWorkspace
        key={details.id}
        details={details}
        initialSelectedId={selection.component}
        rootName={tree.byId.get(details.nodeId)?.name ?? (details.artifact || details.filename)}
        initialDisplay={selection.display}
        initialTreeMode={selection.treeMode}
      />
    </section>}
    <section className={panel}>
      <div className="flex items-center justify-between gap-2 border-b border-line px-4 py-3">
        <h2 className="font-semibold">Importverlauf</h2>
        <span className="text-sm text-muted">Letzte {data.imports.length} Importe</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[560px] text-left text-sm">
          <thead className="bg-canvas text-muted"><tr>
            <th className="px-4 py-3 font-medium">Datei / Format</th><th className="px-3 py-3 font-medium">Zuordnung</th>
            <th className="px-3 py-3 font-medium">Importiert</th><th className="px-3 py-3 font-medium">Scanstatus</th>
            <th className="px-3 py-3 font-medium">Aktion</th>
          </tr></thead>
          <tbody className="divide-y divide-line">{data.imports.map(report => {
            const node = tree.byId.get(report.nodeId);
            return <tr key={report.id} className={details?.id === report.id ? "bg-mint" : ""}>
              <td className="px-4 py-3 align-top"><Link href={infraPath({ tab: "import", importId: report.id })}
                className={`${textLink} break-all font-mono`}>{report.filename}</Link><p className="mt-1 text-xs text-muted">{report.format}</p></td>
              <td className="px-3 py-3 align-top">{node ? <Link className={textLink} href={infraPath({ tab: "tree", nodeId: node.id })}>{node.name}</Link> : "—"}</td>
              <td className="px-3 py-3 align-top">{stamp(report.createdAt)}</td>
              <td className="px-3 py-3 align-top"><ScanBadge scan={report} />{report.message && <p className="mt-1 max-w-xs text-xs text-muted">{report.message}</p>}</td>
              <td className="px-3 py-3 align-top">
                {editable && (report.state === "failed" || report.state === "interrupted") ? <RescanForm id={report.id} label="Erneut versuchen" /> :
                  <Link href={infraPath({ tab: "import", importId: report.id })} className={textLink}>Details</Link>}
              </td>
            </tr>;
          })}</tbody>
        </table>
      </div>
      {!data.imports.length && <p className="p-5 text-sm text-muted">Es wurden noch keine Dateien importiert.</p>}
    </section>
  </section>;
}

export function InfrastructureView({ data, selection, details, scopeFindings, detailsError, editable }: {
  data: Infrastructure; selection: Selection; details?: ImportDetails; scopeFindings?: ScopeFinding[]; detailsError?: string; editable: boolean;
}) {
  const router = useRouter();
  const tree = useMemo(() => hierarchy(data.nodes), [data.nodes]);
  const scans = useMemo(() => new Map(data.latest.map(scan => [scan.nodeId, scan])), [data.latest]);
  const active = selection.nodeId ? tree.byId.get(selection.nodeId) : undefined;
  const isPending = (state?: string) => state === "scanning" || state === "queued";
  const scanning = isPending(details?.state) || data.latest.some(scan => isPending(scan.state))
    || data.imports.some(scan => isPending(scan.state));
  useEffect(() => {
    if (!editable || !scanning) return;
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") router.refresh();
    }, 3500);
    return () => window.clearInterval(interval);
  }, [router, editable, scanning]);
  const packages = selection.tab === "tree" && selection.view === "packages" && active && active.kind !== "group";
  const vulnerabilities = selection.tab === "tree" && selection.view === "vulnerabilities";
  const impact = selection.tab === "tree" && selection.view === "impact";
  const activeSummary = active ? scanSummary([active, ...tree.descend(active.id)], scans)
    : vulnerabilities ? scanSummary(data.nodes, scans) : undefined;
  return <div className="grid gap-5">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-3xl font-semibold tracking-tight">{packages ? active.name : vulnerabilities ? (active ? active.name : "Infrastruktur") : impact ? "Ausfallanalyse" : selection.tab === "import" ? "SBOM-Import" : selection.tab === "tree" ? "Service Tree" : "Infrastruktur"}</h1>
          {vulnerabilities && active?.environment && <span className="rounded bg-mint px-2 py-0.5 text-xs font-medium text-brand-strong">{active.environment}</span>}
        </div>
        {packages && activeSummary && <div className="mt-2"><CveBadges cves={activeSummary.cves} scanned={activeSummary.scanned}
          hrefFor={severity => infraPath({ tab: "tree", nodeId: active.id, view: "vulnerabilities", severity })} /></div>}
        {vulnerabilities && activeSummary && <p className="mt-1 text-sm text-muted">
          {activeSummary.scannedServices} von {activeSummary.services} Diensten gescannt · Letzter Scan {stamp(activeSummary.lastScan)}
        </p>}
      </div>
      {selection.tab === "overview" && <div className="flex flex-wrap gap-2">
        <Link className={button} href={infraPath({ tab: "tree" })}><Network size={16} aria-hidden="true" />Service Tree öffnen</Link>
        {editable && <Link className={primary} href={infraPath({ tab: "import" })}><Upload size={16} aria-hidden="true" />SBOM hochladen</Link>}
      </div>}
      {vulnerabilities && <Link className={button} href={active ? infraPath({ tab: "tree", nodeId: active.id }) : infraPath({ tab: "overview" })}>
        <ArrowLeft size={16} aria-hidden="true" />{active ? "Zurück zum Service Tree" : "Zurück zur Übersicht"}
      </Link>}
    </div>
    <nav aria-label="Infrastrukturbereich" className="flex flex-wrap gap-5 border-b border-line">
      {([["overview", "Übersicht"], ["tree", "Service Tree"], ["import", "SBOM-Import"]] as const).map(([key, title]) =>
        <Link key={key} href={infraPath({ tab: key })} aria-current={selection.tab === key ? "page" : undefined}
          className={`border-b-2 px-1 pb-2 text-sm font-medium ${selection.tab === key ? "border-brand text-brand-strong" : "border-transparent text-muted hover:text-ink"}`}>{title}</Link>)}
    </nav>
    {detailsError && <p role="alert" className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-900">{detailsError}</p>}
    {selection.tab === "overview" ? <Overview data={data} tree={tree} scans={scans} environment={selection.environment} editable={editable} /> :
      selection.tab === "import" ? <Imports data={data} tree={tree} active={active} details={details} editable={editable} selection={selection} /> :
        vulnerabilities ? <>
          <nav aria-label="Aktuelle Ebene" className="flex flex-wrap items-center gap-2 text-sm">
            {active ? <>
              <Link className={textLink} href={infraPath({ tab: "tree" })}>Gruppen</Link>
              {tree.ancestry(active).map(node => <span key={node.id} className="flex gap-2"><span className="text-muted">/</span>
                <Link className={textLink} href={infraPath({ tab: "tree", nodeId: node.id })}>{node.name}</Link></span>)}
            </> : <Link className={textLink} href={infraPath({ tab: "overview" })}>Übersicht</Link>}
            <span className="text-muted">/</span><span>Schwachstellen</span>
          </nav>
          <VulnerabilitiesWorkspace
            key={`${active?.id ?? "all"}:${selection.severity ?? ""}`}
            findings={scopeFindings ?? []}
            initialSeverity={selection.severity ?? ""}
            active={active}
            tree={tree}
            scans={scans}
          />
        </> :
          packages ? <>
            <nav aria-label="Aktuelle Ebene" className="flex flex-wrap items-center gap-2 text-sm">
              <Link className={textLink} href={infraPath({ tab: "tree" })}>Gruppen</Link>
              {tree.ancestry(active).map(node => <span key={node.id} className="flex gap-2"><span className="text-muted">/</span>
                <Link className={textLink} href={infraPath({ tab: "tree", nodeId: node.id })}>{node.name}</Link></span>)}
            </nav>
            {details ? (
              <PackageWorkspace
                key={details.id}
                details={details}
                initialSelectedId={selection.component}
                rootName={active.name}
                initialDisplay={selection.display}
                initialTreeMode={selection.treeMode}
              />
            ) : <section className={`${panel} p-4`}>
              <p className="mb-3 text-sm text-muted">{detailsError ? "Komponenten sind gerade nicht verfügbar." : "Für dieses Ziel wurde noch kein SBOM importiert."}</p>
              {editable && <Link className={primary} href={infraPath({ tab: "import", nodeId: active.id })}>SBOM hochladen</Link>}
            </section>}
          </> : <TreeWorkspace key={`${selection.view}:${active?.id ?? ""}`} data={data} selection={selection} active={active} tree={tree} scans={scans} editable={editable} />}
  </div>;
}
