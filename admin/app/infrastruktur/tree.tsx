"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowRight, ChevronRight, Folder, Link2, Network, Package, Plus, Server, Workflow, Zap } from "lucide-react";
import { LinkForm, NodeForm, RemoveLink, RescanForm } from "./forms";
import {
  type Affected, type InfraLink, type InfraNode, type Infrastructure, type NodeKind, type Severity,
  hierarchy, impactLabels, isRuntimeNode, nodeLabels, outage, relationshipLabels, scanSummary, severityLabels, severities,
} from "./model";
import {
  button, CveBadges, field, infraPath, Labeled, nodePath, panel, primary, ScanBadge, ScanCoverage, type Selection, stamp, textLink,
} from "./ui";

const icons = { group: Folder, system: Server, service: Workflow, project: Package };
type TreeData = ReturnType<typeof hierarchy>;
type Scans = Map<string, Infrastructure["latest"][number]>;

function openNode(node: InfraNode, view: Selection["view"] = "tree") {
  return infraPath({ tab: "tree", nodeId: node.id, view });
}

function scopeFor(node: InfraNode, tree: TreeData) {
  return [node, ...tree.descend(node.id)];
}

function TreeNav({ tree, active }: { tree: TreeData; active?: InfraNode }) {
  const ancestry = new Set(active ? tree.ancestry(active).map(node => node.id) : []);
  const roots = tree.children.get(null) ?? [];
  const groups = roots.filter(node => node.kind === "group");
  const unassigned = roots.filter(node => node.kind !== "group");
  function renderList(nodes: InfraNode[], nestedList: boolean) {
    return <ul className={nestedList ? "ml-3 border-l border-line pl-2" : ""}>
      {nodes.map(node => {
        const Icon = icons[node.kind];
        const nested = tree.children.has(node.id);
        const label = <Link href={openNode(node)} aria-current={active?.id === node.id ? "page" : undefined}
          className={`inline-flex min-w-0 items-center gap-1.5 rounded px-1.5 py-1 text-sm break-all hover:text-brand-strong ${active?.id === node.id ? "bg-mint font-semibold" : ""}`}>
          <Icon size={15} className="shrink-0 text-brand-strong" aria-hidden="true" />{node.name}
        </Link>;
        return <li key={node.id} className="min-w-0 py-0.5">
          {nested ? <details open={ancestry.has(node.id)}>
            <summary className="cursor-pointer rounded text-muted">{label}</summary>{renderList(tree.children.get(node.id) ?? [], true)}
          </details> : <div className="pl-3">{label}</div>}
        </li>;
      })}
    </ul>;
  }
  return <aside className={`${panel} min-w-0 p-3`} aria-label="Infrastrukturhierarchie">
    <h2 className="mb-2 px-1 text-sm font-semibold">Hierarchie</h2>
    <Link href={infraPath({ tab: "tree" })} className={`${textLink} mb-2 inline-block px-1 text-sm`}>Alle Gruppen</Link>
    {renderList(groups, false)}
    {unassigned.length > 0 && <div className="mt-3 border-t border-line pt-2">
      <p className="mb-1 px-1 text-xs font-semibold text-muted">Nicht zugeordnet</p>
      {renderList(unassigned, false)}
    </div>}
  </aside>;
}

function NodeCard({ node, tree, scans }: { node: InfraNode; tree: TreeData; scans: Scans }) {
  const Icon = icons[node.kind];
  const summary = scanSummary(scopeFor(node, tree), scans);
  const children = tree.children.get(node.id) ?? [];
  const packageTarget = node.kind === "service" || node.kind === "project";
  const next = node.kind === "group" ? "Gruppe öffnen" : node.kind === "system" ? "Dienste öffnen" : "Pakete öffnen";
  return <article className={`${panel} flex h-full min-w-0 flex-col gap-2 p-3`}>
    <Link className={`${textLink} flex min-w-0 items-start gap-2 text-sm break-all`} href={openNode(node)}>
      <Icon size={17} className="mt-0.5 shrink-0" aria-hidden="true" />
      <span className={node.kind === "group" ? "" : "font-mono"}>{node.name}</span>
    </Link>
    <p className="text-xs text-muted">
      {node.kind === "group" ? `${children.filter(child => child.kind === "system").length} Systeme · ${children.filter(child => child.kind === "project").length} Projekte` :
        node.kind === "system" ? `${children.length} Dienste · ${node.environment}` :
        node.kind === "service" && !node.parentId ? "Dienst · Kein System" : nodeLabels[node.kind]}
    </p>
    {summary.scanned > 0 && <CveBadges cves={summary.cves} scanned={summary.scanned} />}
    {packageTarget ? <ScanBadge scan={scans.get(node.id)} /> : <ScanCoverage scanned={summary.scanned} total={summary.total} />}
    <Link className={`${button} mt-auto self-start`} href={openNode(node, packageTarget ? "packages" : "tree")}>
      {next}<ChevronRight size={14} aria-hidden="true" />
    </Link>
  </article>;
}

function Connections({ links, tree, limitScope, onEdit }: {
  links: InfraLink[]; tree: TreeData; limitScope: Set<string>; onEdit?: (link: InfraLink) => void;
}) {
  const relevant = links.filter(link => limitScope.has(link.sourceId) || limitScope.has(link.targetId));
  if (!relevant.length) return <p className="text-sm text-muted">Für diese Ebene sind keine Verbindungen hinterlegt.</p>;
  return <ul className="grid gap-2">
    {relevant.map(link => {
      const source = tree.byId.get(link.sourceId);
      const target = tree.byId.get(link.targetId);
      if (!source || !target) return null;
      const sourceOwner = tree.ancestry(source)[0];
      const targetOwner = tree.ancestry(target)[0];
      const sourceGroup = sourceOwner.kind === "group" ? sourceOwner.id : null;
      const targetGroup = targetOwner.kind === "group" ? targetOwner.id : null;
      return <li key={link.id} className="rounded-md border border-line bg-white p-2.5">
        <div className="grid items-center gap-2 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
          <Link className={`${textLink} break-all font-mono text-sm`} href={openNode(source)}>{source.name}</Link>
          <span className="flex items-center gap-1 text-xs text-muted">{relationshipLabels[link.relationship]} <ArrowRight size={15} aria-hidden="true" /></span>
          <div className="min-w-0"><Link className={`${textLink} break-all font-mono text-sm`} href={openNode(target)}>{target.name}</Link>
            {sourceGroup !== targetGroup && <p className="text-xs text-muted">{targetOwner.kind === "group" ? targetOwner.name : "Nicht zugeordnet"}</p>}</div>
        </div>
        <div className="mt-2 flex flex-wrap items-baseline gap-2 text-xs text-muted">
          <span>{impactLabels[link.impact]}</span>
          {onEdit && <button className={`${textLink} text-xs`} type="button" onClick={() => onEdit(link)}>Bearbeiten</button>}
        </div>
      </li>;
    })}
  </ul>;
}

function Simulation({ data, tree, source, scans }: { data: Infrastructure; tree: TreeData; source?: InfraNode; scans: Scans }) {
  const router = useRouter();
  const report = useMemo(() => source ? outage(source, data.nodes, data.links) : [], [data, source]);
  const byParent = new Map<string, Affected[]>();
  for (const step of report) {
    const siblings = byParent.get(step.from) ?? [];
    siblings.push(step);
    byParent.set(step.from, siblings);
  }
  const visible: Affected[] = [];
  if (source) {
    const queue = [...(byParent.get(source.id) ?? [])].reverse();
    const seen = new Set<string>();
    while (queue.length) {
      const step = queue.pop()!;
      if (seen.has(step.id)) continue;
      seen.add(step.id);
      visible.push(step);
      const children = byParent.get(step.id) ?? [];
      for (let index = children.length - 1; index >= 0; index--) queue.push(children[index]);
    }
  }
  const known = report.filter(step => !step.possible);
  const direct = known.filter(step => step.depth === 1).length;
  const affected = report.flatMap(step => {
    const node = tree.byId.get(step.id);
    return node ? [node] : [];
  });
  const groupCount = new Set(affected.flatMap(node => {
    const root = tree.ancestry(node)[0];
    return root.kind === "group" ? [root.id] : [];
  })).size;
  const summary = scanSummary(source ? [source, ...affected] : affected, scans);
  return <div className="grid gap-4">
    <form className={`${panel} flex flex-wrap items-end gap-3 p-4`} onSubmit={event => {
      event.preventDefault();
      const nodeId = new FormData(event.currentTarget).get("node");
      if (typeof nodeId === "string" && nodeId) router.push(infraPath({ tab: "tree", view: "impact", nodeId }));
    }}>
      <Labeled name="Ausfall simulieren">
        <select name="node" className={field} required defaultValue={source?.id ?? ""} key={source?.id}>
          <option value="">System oder Dienst wählen</option>
          {data.nodes.filter(isRuntimeNode).map(node => <option key={node.id} value={node.id}>{nodePath(node, tree.byId)}</option>)}
        </select>
      </Labeled>
      <button className={primary}>Simulation anzeigen</button>
      {source && <Link className={button} href={openNode(source)}>Simulation beenden</Link>}
    </form>
    {source && <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_260px]">
      <section className={`${panel} min-w-0 p-4`}>
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-semibold">Auswirkungsbaum</h2>
          <span className="text-xs text-muted">{direct} direkt · {known.length - direct} indirekt · {report.length - known.length} möglich · {groupCount} Gruppen</span>
        </div>
        <div className="inline-flex max-w-full items-center gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-900">
          <Zap size={17} className="shrink-0" aria-hidden="true" /><strong className="break-all font-mono">{source.name}</strong> Simulierter Ausfall
        </div>
        <ul className="mt-2">
          {visible.map(step => {
            const node = tree.byId.get(step.id);
            if (!node) return null;
            const root = tree.ancestry(node)[0];
            return <li className="infra-impact-row flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 py-2"
              key={step.id} style={{ marginInlineStart: Math.min(step.depth - 1, 6) * 16 }}>
              <span className="text-muted" aria-hidden="true">└─→</span>
              <Link className={`${textLink} break-all font-mono text-sm`} href={openNode(node)}>{node.name}</Link>
              <span className={`rounded px-2 py-1 text-xs font-medium ${step.possible ? "bg-amber-100 text-amber-950" : "bg-indigo-100 text-indigo-900"}`}>
                {step.possible ? "Möglicherweise betroffen" : step.depth === 1 ? "Direkt betroffen" : "Indirekt betroffen"}
              </span>
              <span className="break-words text-xs text-muted">{step.reason} · {root.kind === "group" ? root.name : "Nicht zugeordnet"}
                {step.depth > 1 && ` · über ${tree.byId.get(step.from)?.name ?? source.name}`}
              </span>
            </li>;
          })}
        </ul>
        {!report.length && <p className="mt-4 text-sm text-muted">Für die gepflegten Verbindungen ergeben sich keine betroffenen Aufrufpfade.</p>}
      </section>
      <aside className={`${panel} grid gap-2 p-4`}>
        <h3 className="font-semibold">CVEs im betroffenen Bereich</h3>
        <CveBadges cves={summary.cves} scanned={summary.scanned} />
        <ScanCoverage scanned={summary.scanned} total={summary.total} />
        <p className="mt-2 text-sm text-muted">Die Simulation bewertet die hinterlegten Aufrufpfade und ihre Redundanz.</p>
      </aside>
    </div>}
  </div>;
}

function GroupManagement({ data, tree, active, editable }: {
  data: Infrastructure; tree: TreeData; active?: InfraNode; editable: boolean;
}) {
  const router = useRouter();
  const [kind, setKind] = useState<NodeKind>(active?.kind === "group" ? "system" : active?.kind === "system" ? "service" : "group");
  return <div className="grid gap-4">
    <div className={`${panel} p-4`}>
      <h2 className="mb-3 font-semibold">Gruppen und Einträge verwalten</h2>
      <form className="flex flex-wrap items-end gap-2" onSubmit={event => {
        event.preventDefault();
        const nodeId = new FormData(event.currentTarget).get("node");
        router.push(infraPath({ tab: "tree", view: "manage", nodeId: typeof nodeId === "string" ? nodeId : undefined }));
      }}>
        <Labeled name="Eintrag auswählen">
          <select className={field} name="node" defaultValue={active?.id ?? ""} key={active?.id}>
            <option value="">Eintrag wählen</option>
            {data.nodes.map(node => <option key={node.id} value={node.id}>{nodeLabels[node.kind]} · {nodePath(node, tree.byId)}</option>)}
          </select>
        </Labeled>
        <button className={button}>Anzeigen</button>
      </form>
    </div>
    {editable && <div className="grid items-start gap-4 md:grid-cols-2">
      {active && <NodeForm key={active.id} kind={active.kind} nodes={data.nodes} node={active} />}
      <div className="grid gap-3">
        <Labeled name="Neuen Eintrag anlegen"><select className={field} value={kind} onChange={event => setKind(event.target.value as NodeKind)}>
          {Object.entries(nodeLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select></Labeled>
        <NodeForm key={kind} kind={kind} nodes={data.nodes}
          defaultParent={(active?.kind === "group" && (kind === "system" || kind === "project"))
            || (active?.kind === "system" && kind === "service") ? active.id : undefined} />
      </div>
    </div>}
  </div>;
}

export function TreeWorkspace({ data, selection, active, tree, scans, editable }: {
  data: Infrastructure; selection: Selection; active?: InfraNode; tree: TreeData; scans: Scans; editable: boolean;
}) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [editing, setEditing] = useState<InfraLink | "new">();
  const editedLink = editing && editing !== "new" ? data.links.find(link => link.id === editing.id) : undefined;
  const breadcrumb = active ? tree.ancestry(active) : [];
  const rawCandidates = tree.children.get(active?.id ?? null) ?? [];
  const candidates = active ? rawCandidates : [
    ...rawCandidates.filter(node => node.kind === "group"),
    ...rawCandidates.filter(node => node.kind !== "group"),
  ];
  const visible = candidates.filter(node => {
    const summary = scanSummary(scopeFor(node, tree), scans);
    const q = query.trim().toLocaleLowerCase();
    return (!q || node.name.toLocaleLowerCase().includes(q) || summary.cves.some(cve => cve.id.toLocaleLowerCase().includes(q))) &&
      (!severity || summary.cves.some(cve => cve.severity === severity));
  });
  const activeScan = active ? scans.get(active.id) : undefined;
  const scope = active ? scopeFor(active, tree) : data.nodes;
  const summary = scanSummary(scope, scans);
  const scopeIds = new Set(active?.kind === "service" ? [active.id] : visible.map(node => node.id));
  if (active?.kind === "system") scopeIds.add(active.id);
  const singleNodeLinks = active ? data.links.filter(link => link.sourceId === active.id || link.targetId === active.id) : [];
  const selectedKind = active?.kind;
  const runtime = active && isRuntimeNode(active);
  return <section className="grid gap-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <nav aria-label="Aktuelle Ebene" className="flex flex-wrap items-center gap-2 text-sm">
        <Link className={textLink} href={infraPath({ tab: "tree" })}>Gruppen</Link>
        {breadcrumb.map(node => <span className="flex items-center gap-1" key={node.id}>
          <ChevronRight className="text-muted" size={14} aria-hidden="true" /><Link className={textLink} href={openNode(node)}>{node.name}</Link>
        </span>)}
      </nav>
      <div className="flex flex-wrap gap-2">
        <Link className={selection.view === "tree" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id })}>Baum</Link>
        {selectedKind !== "project" && <Link className={selection.view === "impact" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id, view: "impact" })}>Ausfallanalyse</Link>}
        {editable && <Link className={selection.view === "manage" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id, view: "manage" })}>Gruppen verwalten</Link>}
      </div>
    </div>
    {selection.view === "impact" ? <Simulation data={data} tree={tree} source={runtime ? active : undefined} scans={scans} /> :
      selection.view === "manage" ? <GroupManagement data={data} tree={tree} active={active} editable={editable} /> : <>
        <div className={`${panel} flex flex-wrap items-end gap-3 p-3`}>
          <Labeled name="Baum filtern"><input className={field} type="search" placeholder="Name oder CVE" value={query} onChange={event => setQuery(event.target.value)} /></Labeled>
          <Labeled name="Schweregrad"><select className={field} value={severity} onChange={event => setSeverity(event.target.value as Severity | "")}>
            <option value="">Alle Schweregrade</option>
            {severities.map(level => <option key={level} value={level}>{severityLabels[level]}</option>)}
          </select></Labeled>
          {editable && <div className="ml-auto flex flex-wrap gap-2">
            {selectedKind !== "service" && selectedKind !== "project" && <Link className={button} href={infraPath({ tab: "tree", nodeId: active?.id, view: "manage" })}>
              <Plus size={16} aria-hidden="true" />{selectedKind === "system" ? "Dienst anlegen" : selectedKind === "group" ? "System anlegen" : "Gruppe anlegen"}
            </Link>}
            {selectedKind !== "project" && data.nodes.filter(isRuntimeNode).length > 1 && <button type="button" className={button} onClick={() => setEditing("new")}>
              <Link2 size={16} aria-hidden="true" />Verbindung hinzufügen
            </button>}
          </div>}
        </div>
        <div className="grid items-start gap-4 lg:grid-cols-[minmax(155px,190px)_minmax(0,1fr)] xl:grid-cols-[minmax(155px,190px)_minmax(0,1fr)_250px]">
          <TreeNav tree={tree} active={active} />
          <section aria-label="Topologie" className={`${panel} infra-topology min-w-0 p-4`}>
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 font-semibold"><Network size={18} className="text-brand-strong" aria-hidden="true" />Topologie</h2>
              <CveBadges cves={summary.cves} scanned={summary.scanned} />
            </div>
            <div className="grid justify-items-center text-center">
              <div className="max-w-full rounded-md bg-forest px-4 py-2 break-all text-white">
                <strong className={active && active.kind !== "group" ? "font-mono" : ""}>{active?.name ?? "Infrastruktur"}</strong>
              </div>
            </div>
            {visible.length > 0 && <ul className="infra-branches mt-1 flex flex-wrap justify-center gap-x-3 gap-y-2">
              {visible.map(node => <li className="infra-branch w-full min-w-0 max-w-[194px]" key={node.id}>
                <NodeCard node={node} tree={tree} scans={scans} />
              </li>)}
            </ul>}
            {!visible.length && selectedKind !== "service" && selectedKind !== "project" && <p className="my-4 text-center text-sm text-muted">
              {candidates.length ? "Keine Treffer für diese Filter." : active ? "Auf dieser Ebene sind keine Einträge vorhanden." : "Lege eine Gruppe an, um Systeme und Projekte zuzuordnen."}
            </p>}
            {active && selectedKind !== "project" && <div className="mt-5 border-t border-line pt-4">
              <h3 className="mb-2 font-semibold">Gerichtete Verbindungen</h3>
              <Connections links={data.links} tree={tree} limitScope={scopeIds} onEdit={editable ? setEditing : undefined} />
            </div>}
          </section>
          <aside className="grid min-w-0 gap-4 lg:col-start-2 xl:col-start-auto">
            {(editing === "new" || editedLink) && <LinkForm key={editedLink?.id ?? "new"} link={editedLink}
              nodes={data.nodes} sourceId={runtime ? active.id : undefined} onClose={() => setEditing(undefined)} />}
            {editable && editedLink && <div className={`${panel} p-3`}><RemoveLink id={editedLink.id} /></div>}
            <section className={`${panel} grid gap-3 p-4`}>
              <h2 className="break-all font-semibold">{active?.name ?? "Infrastruktur"}</h2>
              <ScanCoverage scanned={summary.scanned} total={summary.total} />
              {activeScan && <div className="grid gap-2">
                <ScanBadge scan={activeScan} />
                <span className="text-xs text-muted">{activeScan.finishedAt ? stamp(activeScan.finishedAt) : activeScan.message}</span>
                {editable && (activeScan.state === "failed" || activeScan.state === "interrupted") && <RescanForm id={activeScan.id} label="Scan erneut versuchen" />}
              </div>}
              {active && <>
                <CveBadges cves={summary.cves} scanned={summary.scanned} />
                {active.kind !== "group" && <>
                  <Link className={primary} href={openNode(active, "packages")}>Pakete öffnen</Link>
                  {runtime && <Link className={button} href={openNode(active, "impact")}>Ausfall simulieren</Link>}
                  {editable && <Link className={button} href={infraPath({ tab: "import", nodeId: active.id })}>SBOM hochladen</Link>}
                  {runtime && <p className="text-xs text-muted">{singleNodeLinks.length} Verbindungen an diesem Eintrag</p>}
                </>}
                {editable && <Link className={button} href={openNode(active, "manage")}>
                  {active.kind === "system" ? "Gruppe ändern" : active.kind === "service" && !active.parentId ? "System zuordnen" : `${nodeLabels[active.kind]} bearbeiten`}
                </Link>}
              </>}
            </section>
          </aside>
        </div>
      </>}
  </section>;
}
