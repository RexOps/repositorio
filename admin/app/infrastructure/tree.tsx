"use client";

import { useTranslations } from "next-intl";
import { useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ChevronRight, Folder, Link2, Network, Package, Plus, Server, Workflow, Zap } from "lucide-react";
import { LinkForm, NodeForm, RemoveLink, RescanForm } from "./forms";
import { ImpactMap, impactStatusTone, statusOf, type ImpactStatus } from "./impact-map";
import { nodeDestination, Topology, type LinkDraft } from "./topology";
import {
  type Affected, type InfraLink, type InfraNode, type Infrastructure, type NodeKind, type Severity,
  hierarchy, isRuntimeNode, nodeKinds, outage, scanSummary, severities,
} from "./model";
import {
  button, CveBadges, field, infraPath, Labeled, nodePath, panel, primary, ScanBadge, ScanCoverage, SeverityBadge, type Selection, textLink, useStamp,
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

function TreeNav({ tree, active, scenario }: {
  tree: TreeData; active?: InfraNode; scenario?: { statuses: Map<string, ImpactStatus>; onSelect: (id: string) => void };
}) {
  const t = useTranslations("infrastructure.tree");
  const tImpactMap = useTranslations("infrastructure.impactMap");
  const tCommon = useTranslations("common");
  const ancestry = new Set(active ? tree.ancestry(active).map(node => node.id) : []);
  if (scenario) {
    for (const id of scenario.statuses.keys()) {
      const node = tree.byId.get(id);
      if (node) tree.ancestry(node).forEach(entry => ancestry.add(entry.id));
    }
  }
  const roots = (tree.children.get(null) ?? []).filter(node => !scenario || ancestry.has(node.id));
  const groups = roots.filter(node => node.kind === "group");
  const unassigned = roots.filter(node => node.kind !== "group");
  function renderList(nodes: InfraNode[], nestedList: boolean) {
    return <ul className={nestedList ? "ml-3 border-l border-line pl-2" : ""}>
      {nodes.map(node => {
        const Icon = icons[node.kind];
        const children = (tree.children.get(node.id) ?? []).filter(child => !scenario || ancestry.has(child.id));
        const status = scenario?.statuses.get(node.id);
        const tone = status ? impactStatusTone[status] : undefined;
        const current = active?.id === node.id;
        const classes = `inline-flex min-w-0 items-center gap-1.5 rounded px-1.5 py-1 text-left text-sm break-all ${current ? tone?.badge ?? "bg-mint" : ""} ${current ? "font-semibold" : ""}`;
        const content = <><Icon size={15} className="shrink-0 text-brand-strong" aria-hidden="true" />{node.name}</>;
        const label = scenario ? status ? <button type="button" className={`${classes} hover:bg-mint`} aria-pressed={current}
          title={tImpactMap(`status.${status}`)} onClick={() => scenario.onSelect(node.id)}>
          {content}<span className={`ml-auto size-2 shrink-0 rounded-full ${tone?.dot}`} aria-hidden="true" />
        </button> : <span className={classes}>{content}</span> :
          <Link href={openNode(node)} aria-current={current ? "page" : undefined} className={`${classes} hover:text-brand-strong`}>{content}</Link>;
        return <li key={node.id} className="min-w-0 py-0.5">
          {children.length > 0 ? <details className="infra-hierarchy" open={ancestry.has(node.id)}>
            <summary className="flex cursor-pointer list-none items-center gap-0.5 rounded text-muted">
              <ChevronRight className="shrink-0" size={13} aria-hidden="true" />{label}
            </summary>{renderList(children, true)}
          </details> : <div className="pl-3">{label}</div>}
        </li>;
      })}
    </ul>;
  }
  return <aside className={`${panel} min-w-0 p-3 lg:col-span-2 xl:col-span-1`} aria-label={t("hierarchyAriaLabel")}>
    <h2 className="mb-2 px-1 text-sm font-semibold">{t("hierarchy")}</h2>
    {!scenario && <Link href={infraPath({ tab: "tree" })} className={`${textLink} mb-2 inline-block px-1 text-sm`}>{t("allGroups")}</Link>}
    {renderList(groups, false)}
    {unassigned.length > 0 && <div className="mt-3 border-t border-line pt-2">
      <p className="mb-1 px-1 text-xs font-semibold text-muted">{tCommon("unassigned")}</p>
      {renderList(unassigned, false)}
    </div>}
  </aside>;
}

function Connections({ links, tree, selected, onEdit }: {
  links: InfraLink[]; tree: TreeData; selected: InfraNode; onEdit?: (id: string) => void;
}) {
  const t = useTranslations("infrastructure.tree");
  const tRel = useTranslations("infrastructure.relationshipLabels");
  const tImpact = useTranslations("infrastructure.impactLabels");
  const relevant = new Set(scopeFor(selected, tree).map(node => node.id));
  const connections = links.filter(link => relevant.has(link.sourceId) || relevant.has(link.targetId));
  if (!connections.length) return <p className="text-xs text-muted">{t("noConnections")}</p>;
  return <ul className="grid gap-2">
    {connections.map(link => {
      const source = tree.byId.get(link.sourceId);
      const target = tree.byId.get(link.targetId);
      if (!source || !target) return null;
      const label = <>
        <span className="block break-words font-mono text-xs">{source.name} → {target.name}</span>
        <span className="block text-xs text-muted">{tRel(link.relationship)} · {tImpact(link.impact)}</span>
      </>;
      return <li key={link.id}>
        {onEdit ? <button className="w-full rounded-md border border-line p-2 text-left hover:bg-mint" type="button" onClick={() => onEdit(link.id)}>
          {label}
        </button> : <div className="rounded-md border border-line p-2">{label}</div>}
      </li>;
    })}
  </ul>;
}

function impactPath(id: string, steps: Map<string, Affected>) {
  const path = [id];
  const seen = new Set(path);
  for (let step = steps.get(id); step && !seen.has(step.from); step = steps.get(step.from)) {
    path.push(step.from);
    seen.add(step.from);
  }
  return path.reverse();
}

function Simulation({ data, tree, source, scans }: { data: Infrastructure; tree: TreeData; source?: InfraNode; scans: Scans }) {
  const t = useTranslations("infrastructure.tree");
  const tSev = useTranslations("infrastructure.severityLabels");
  const tReasons = useTranslations("infrastructure.outageReasons");
  const tForms = useTranslations("infrastructure.forms");
  const tOverview = useTranslations("infrastructure.overview");
  const tCommon = useTranslations("common");
  const router = useRouter();
  const [picked, setPicked] = useState<string>();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const report = useMemo(() => source ? outage(source, data.nodes, data.links) : [], [data.nodes, data.links, source]);
  const steps = new Map(report.map(step => [step.id, step]));
  const search = query.trim().toLocaleLowerCase();
  const visibleIds = new Set<string>();
  const unassigned = tCommon("unassigned");
  if (search || severity) {
    for (const step of report) {
      const node = tree.byId.get(step.id);
      if (!node) continue;
      const cves = scans.get(node.id)?.cves ?? [];
      if (search && ![nodePath(node, tree.byId, unassigned), ...cves.map(cve => cve.id)].some(value => value.toLocaleLowerCase().includes(search))) continue;
      if (severity && !cves.some(cve => cve.severity === severity)) continue;
      for (const id of impactPath(step.id, steps)) visibleIds.add(id);
    }
  }
  const visible = search || severity ? report.filter(step => visibleIds.has(step.id)) : report;
  const known = report.filter(step => !step.possible);
  const direct = known.filter(step => step.depth === 1).length;
  const affected = report.flatMap(step => {
    const node = tree.byId.get(step.id);
    return node ? [node] : [];
  });
  const groupCount = new Set(affected.flatMap(node => {
    const group = tree.ancestry(node)[0];
    return group.kind === "group" ? [group.id] : [];
  })).size;
  const summary = scanSummary(source ? [source, ...affected] : affected, scans);
  const cves = [...summary.cves].sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) || a.id.localeCompare(b.id));
  const deepest = visible.reduce<Affected | undefined>((best, step) => {
    if (!best || (best.possible && !step.possible) || (best.possible === step.possible && step.depth > best.depth)) return step;
    return best;
  }, undefined);
  const selectedId = picked && (picked === source?.id || visible.some(step => step.id === picked)) ? picked : deepest?.id ?? source?.id;
  const selected = selectedId ? tree.byId.get(selectedId) : undefined;
  const selectedStep = selectedId ? steps.get(selectedId) : undefined;
  const path = selectedId ? impactPath(selectedId, steps) : [];
  const cveRows = (items: typeof cves) => items.map(cve => <li key={cve.id} className="flex flex-wrap items-center justify-between gap-1.5">
    <SeverityBadge severity={cve.severity} /><span className="break-all font-mono text-xs">{cve.id}</span>
  </li>);

  return <div className="grid gap-4">
    <form className={`${panel} flex flex-wrap items-end gap-3 p-3`} onSubmit={event => {
      event.preventDefault();
      const nodeId = new FormData(event.currentTarget).get("node");
      if (typeof nodeId === "string" && nodeId) router.push(infraPath({ tab: "tree", view: "impact", nodeId }));
    }}>
      <span className="inline-flex min-h-9 items-center gap-2 self-end rounded-md bg-red-50 px-3 text-sm font-medium text-red-900">
        <Zap size={15} aria-hidden="true" />{t("simulationBadge")}
      </span>
      <Labeled name={t("simulateOutage")}>
        <select name="node" className={`${field} w-full max-w-[25rem]`} required defaultValue={source?.id ?? ""} key={source?.id}>
          <option value="">{tForms("chooseSystemOrService")}</option>
          {data.nodes.filter(isRuntimeNode).map(node => <option key={node.id} value={node.id}>{nodePath(node, tree.byId, unassigned)}</option>)}
        </select>
      </Labeled>
      <button className={primary}>{t("showSimulation")}</button>
      {source && <>
        <span className="self-end rounded-md bg-mint px-3 py-2 text-sm text-brand-strong" aria-label={t("affectedNodesAriaLabel")}>
          {t("affectedSummary", { direct, indirect: known.length - direct, possible: report.length - known.length, groups: groupCount })}
        </span>
        <Link className={`${button} ml-auto`} href={openNode(source)}>{t("endSimulation")}</Link>
      </>}
    </form>
    {source && selectedId && <>
      <div className="flex flex-wrap justify-end gap-3">
        <Labeled name={t("filterImpactMap")}><input className={field} type="search" placeholder={tOverview("searchPlaceholder")} value={query} onChange={event => setQuery(event.target.value)} /></Labeled>
        <Labeled name={t("severity")}><select className={field} value={severity} onChange={event => setSeverity(event.target.value as Severity | "")}>
          <option value="">{t("allSeverities")}</option>
          {severities.map(level => <option key={level} value={level}>{tSev(level)}</option>)}
        </select></Labeled>
      </div>
      <div className="grid items-start gap-3 lg:grid-cols-[minmax(0,1fr)_240px] xl:grid-cols-[155px_minmax(0,1fr)_250px] 2xl:grid-cols-[190px_minmax(0,1fr)_285px]">
        <TreeNav tree={tree} active={selected} scenario={{ statuses: new Map([[source.id, "source"], ...visible.map(step => [step.id, statusOf(step)] as const)]), onSelect: setPicked }} />
        <section className={`${panel} min-w-0 overflow-hidden`} aria-label={t("impactTreeAriaLabel")}>
          <header className="grid gap-2 border-b border-line p-4">
            <h2 className="text-sm font-semibold">{t("impactTreeHeading")}</h2>
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
              <span className="inline-flex items-center gap-1.5"><span className="infra-impact-key" aria-hidden="true" />{t("confirmedPath")}</span>
              <span className="inline-flex items-center gap-1.5"><span className="infra-impact-key infra-impact-key-possible" aria-hidden="true" />{t("possiblePath")}</span>
            </div>
          </header>
          <ImpactMap key={visible.map(step => step.id).join(",")} source={source} report={visible} tree={tree}
            selectedId={selectedId} path={picked === selectedId ? path : []} onSelect={setPicked} />
          {!visible.length && <p className="border-t border-line px-4 py-3 text-sm text-muted">
            {report.length ? t("noFilterMatches") : t("noFurtherAffected")}
          </p>}
        </section>
        <aside aria-label={t("impactInspectorAriaLabel")} className={`${panel} grid min-w-0 gap-4 p-4`}>
          <h2 className="text-sm font-semibold">{t("inspector")}</h2>
          <Labeled name={t("impactTreeEntry")}>
            <select className={`${field} w-full`} value={selectedId} onChange={event => setPicked(event.target.value)}>
              <option value={source.id}>{t("outageSourceOption", { name: source.name })}</option>
              {visible.map(step => {
                const node = tree.byId.get(step.id);
                return node && <option key={node.id} value={node.id}>{nodePath(node, tree.byId, unassigned)}</option>;
              })}
            </select>
          </Labeled>
          <div className="grid gap-2 rounded-md border border-line bg-mint p-3">
            <h3 className="text-sm font-semibold">{t("modeledImpactPath")}</h3>
            <p className="rounded border border-line bg-white p-2 font-mono text-xs wrap-anywhere" data-testid="outage-path">
              {path.map(id => tree.byId.get(id)?.name ?? id).join(" → ")}
            </p>
            {selectedStep && <p className="text-xs text-muted">{tReasons(selectedStep.reason)}</p>}
            {selected && <Link className={`${textLink} text-xs`} href={openNode(selected)}>{t("openInServiceTree")}</Link>}
          </div>
          <div className="grid gap-2 border-t border-line pt-3">
            <h3 className="flex flex-wrap justify-between gap-1 text-sm font-semibold">{t("cveStatusInScope")}
              <span className="font-normal text-muted">{t("cveCount", { count: cves.length })}</span>
            </h3>
            {cves.length ? <ul className="grid gap-2">{cveRows(cves.slice(0, 6))}</ul> : <CveBadges cves={cves} scanned={summary.scanned} />}
            {cves.length > 6 && <details className="text-xs">
              <summary className="cursor-pointer text-brand-strong">{t("showMoreCves")}</summary>
              <ul className="mt-2 grid gap-2">{cveRows(cves.slice(6))}</ul>
            </details>}
            <ScanCoverage scanned={summary.scanned} total={summary.total} />
          </div>
        </aside>
      </div>
    </>}
  </div>;
}

function GroupManagement({ data, tree, active, editable }: {
  data: Infrastructure; tree: TreeData; active?: InfraNode; editable: boolean;
}) {
  const t = useTranslations("infrastructure.tree");
  const tNode = useTranslations("infrastructure.nodeLabels");
  const tCommon = useTranslations("common");
  const router = useRouter();
  const [kind, setKind] = useState<NodeKind>(active?.kind === "group" ? "system" : active?.kind === "system" ? "service" : "group");
  const unassigned = tCommon("unassigned");
  return <div className="grid gap-4">
    <div className={`${panel} p-4`}>
      <h2 className="mb-3 font-semibold">{t("manageHeading")}</h2>
      <form className="flex flex-wrap items-end gap-2" onSubmit={event => {
        event.preventDefault();
        const nodeId = new FormData(event.currentTarget).get("node");
        router.push(infraPath({ tab: "tree", view: "manage", nodeId: typeof nodeId === "string" ? nodeId : undefined }));
      }}>
        <Labeled name={t("selectEntry")}>
          <select className={field} name="node" defaultValue={active?.id ?? ""} key={active?.id}>
            <option value="">{t("chooseEntry")}</option>
            {data.nodes.map(node => <option key={node.id} value={node.id}>{tNode(node.kind)} · {nodePath(node, tree.byId, unassigned)}</option>)}
          </select>
        </Labeled>
        <button className={button}>{t("show")}</button>
      </form>
    </div>
    {editable && <div className="grid items-start gap-4 md:grid-cols-2">
      {active && <NodeForm key={active.id} kind={active.kind} nodes={data.nodes} node={active} />}
      <div className="grid gap-3">
        <Labeled name={t("createNewEntry")}><select className={field} value={kind} onChange={event => setKind(event.target.value as NodeKind)}>
          {nodeKinds.map(value => <option key={value} value={value}>{tNode(value)}</option>)}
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
  const t = useTranslations("infrastructure.tree");
  const tNav = useTranslations("infrastructure.nav");
  const tTitles = useTranslations("infrastructure.titles");
  const tNode = useTranslations("infrastructure.nodeLabels");
  const tSev = useTranslations("infrastructure.severityLabels");
  const tOverview = useTranslations("infrastructure.overview");
  const tCommon = useTranslations("common");
  const stamp = useStamp();

  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [selectedId, setSelectedId] = useState<string>();
  const [editNode, setEditNode] = useState(false);
  const [newKind, setNewKind] = useState<NodeKind>();
  const [draft, setDraft] = useState<LinkDraft>();
  const [pinnedIds, setPinnedIds] = useState<string[]>([]);
  const selected = (selectedId ? tree.byId.get(selectedId) : undefined) ?? active;
  const editedLink = draft?.id ? data.links.find(link => link.id === draft.id) : undefined;
  const children = tree.children.get(active?.id ?? null) ?? [];
  const candidates = active ? children : [...children.filter(node => node.kind === "group"), ...children.filter(node => node.kind !== "group")];
  const visible = candidates.filter(node => {
    const summary = scanSummary(scopeFor(node, tree), scans);
    const q = query.trim().toLocaleLowerCase();
    return (!q || node.name.toLocaleLowerCase().includes(q) || summary.cves.some(cve => cve.id.toLocaleLowerCase().includes(q))) &&
      (!severity || summary.cves.some(cve => cve.severity === severity));
  });
  const selectedScan = selected ? scans.get(selected.id) : undefined;
  const scopeSummary = scanSummary(active ? scopeFor(active, tree) : data.nodes, scans);
  const summary = selected ? scanSummary(scopeFor(selected, tree), scans) : scopeSummary;
  const runtime = active && isRuntimeNode(active);
  const newKinds: NodeKind[] = active?.kind === "system" ? ["service"] :
    active?.kind === "group" ? ["system", "project"] : active ? [] : ["group", "service"];

  function selectNode(id: string) {
    setSelectedId(id);
    setEditNode(false);
    setNewKind(undefined);
    setDraft(undefined);
  }
  function selectEdge(next: LinkDraft) {
    setEditNode(false);
    setNewKind(undefined);
    setDraft(next);
  }
  const action = selected?.kind === "group" ? t("openGroup") : selected?.kind === "system" ? t("openServices") : t("openPackages");
  const editing = editable && (draft || newKind || editNode);
  const shownIds = new Set([active?.id, ...candidates.map(node => node.id), ...pinnedIds]);
  const otherNodes = editable ? data.nodes.filter(node => isRuntimeNode(node) && !shownIds.has(node.id)) : [];
  const unassigned = tCommon("unassigned");

  return <section className="grid gap-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <nav aria-label={tNav("currentLevel")} className="flex flex-wrap items-center gap-2 text-sm">
        <Link className={textLink} href={infraPath({ tab: "tree" })}>{tNav("groups")}</Link>
        {(active ? tree.ancestry(active) : []).map(node => <span className="flex items-center gap-1" key={node.id}>
          <ChevronRight className="text-muted" size={14} aria-hidden="true" /><Link className={textLink} href={openNode(node)}>{node.name}</Link>
        </span>)}
      </nav>
      <div className="flex flex-wrap gap-2">
        <Link className={selection.view === "tree" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id })}>{t("mapButton")}</Link>
        {active?.kind !== "project" && <Link className={selection.view === "impact" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id, view: "impact" })}>{t("impactAnalysisButton")}</Link>}
        {editable && <Link className={selection.view === "manage" ? primary : button} href={infraPath({ tab: "tree", nodeId: active?.id, view: "manage" })}>{t("manageGroupsButton")}</Link>}
      </div>
    </div>
    {selection.view === "impact" ? <Simulation data={data} tree={tree} source={runtime ? active : undefined} scans={scans} /> :
      selection.view === "manage" ? <GroupManagement data={data} tree={tree} active={active} editable={editable} /> : <>
        <div className={`${panel} flex flex-wrap items-end gap-3 p-3`}>
          <Labeled name={t("filterMap")}><input className={field} type="search" placeholder={tOverview("searchPlaceholder")} value={query} onChange={event => setQuery(event.target.value)} /></Labeled>
          <Labeled name={t("severity")}><select className={field} value={severity} onChange={event => setSeverity(event.target.value as Severity | "")}>
            <option value="">{t("allSeverities")}</option>
            {severities.map(level => <option key={level} value={level}>{tSev(level)}</option>)}
          </select></Labeled>
          {editable && <div className="ml-auto flex flex-wrap gap-2">
            {newKinds.map((kind, index) => <button key={kind} type="button" className={index === 0 ? primary : button} onClick={() => {
              setDraft(undefined); setEditNode(false); setNewKind(kind);
            }}>
              <Plus size={16} aria-hidden="true" />{t("createNodeButton", { kind: tNode(kind) })}
            </button>)}
            {data.nodes.filter(isRuntimeNode).length > 1 && <button type="button" className={button} onClick={() =>
              selectEdge({ sourceId: selected && isRuntimeNode(selected) ? selected.id : undefined })}>
              <Link2 size={16} aria-hidden="true" />{t("addConnectionButton")}
            </button>}
          </div>}
        </div>
        <div className="grid items-start gap-3 lg:grid-cols-[minmax(0,1fr)_240px] xl:grid-cols-[155px_minmax(0,1fr)_250px] 2xl:grid-cols-[190px_minmax(0,1fr)_285px]">
          <TreeNav tree={tree} active={selected} />
          <section aria-label={t("topology")} className={`${panel} min-w-0 overflow-hidden`}>
            <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2.5">
              <h2 className="flex items-center gap-2 text-sm font-semibold"><Network size={17} className="text-brand-strong" aria-hidden="true" />{t("topology")}</h2>
              <CveBadges cves={scopeSummary.cves} scanned={scopeSummary.scanned}
                hrefFor={severity => infraPath({ tab: "tree", nodeId: active?.id, view: "vulnerabilities", severity })} />
              {otherNodes.length > 0 && <select aria-label={t("pinNodeAriaLabel")}
                className="max-w-full rounded border border-line bg-white px-2 py-1 text-xs" value=""
                onChange={event => { if (event.target.value) setPinnedIds([...pinnedIds, event.target.value]); }}>
                <option value="">{t("pinNodePlaceholder")}</option>
                {otherNodes.map(node => <option key={node.id} value={node.id}>{nodePath(node, tree.byId, unassigned)}</option>)}
              </select>}
              {pinnedIds.length > 0 && <button type="button" className={`${textLink} text-xs`} onClick={() => setPinnedIds([])}>
                {t("resetPinned")}
              </button>}
            </header>
            <Topology candidates={candidates} visible={visible} scope={active} tree={tree} links={data.links} scans={scans}
              editable={editable} selectedId={selected?.id} draft={draft} pinnedIds={pinnedIds} onSelect={selectNode}
              onEditLink={id => { if (editable) selectEdge({ id }); }} onDraft={selectEdge} />
            {editable && <p className="border-t border-line px-4 py-2 text-xs text-muted">{t("mapHelp")}</p>}
          </section>
          <aside aria-label={t("inspector")} className={`grid min-w-0 gap-3 ${editing ? "max-lg:fixed max-lg:inset-x-3 max-lg:bottom-3 max-lg:z-20 max-lg:max-h-[65dvh] max-lg:overflow-y-auto max-lg:rounded-lg max-lg:bg-white max-lg:shadow-xl" : ""}`}>
            {editable && draft ? <>
              <LinkForm key={`${draft.id ?? "new"}:${draft.sourceId ?? ""}:${draft.targetId ?? ""}`} link={editedLink}
                nodes={data.nodes} sourceId={draft.sourceId} targetId={draft.targetId} onClose={() => setDraft(undefined)} />
              {editedLink && <div className={`${panel} p-3`}><RemoveLink id={editedLink.id} onRemoved={() => setDraft(undefined)} /></div>}
            </> : editable && (newKind || (editNode && selected)) ? <>
              {newKind ? <NodeForm key={newKind} kind={newKind} nodes={data.nodes} defaultParent={active?.id} /> :
                selected && <NodeForm key={selected.id} kind={selected.kind} nodes={data.nodes} node={selected} />}
              <button type="button" className={button} onClick={() => { setNewKind(undefined); setEditNode(false); }}>{t("showInspector")}</button>
            </> : <section className={`${panel} grid gap-3 p-4`}>
              <p className="text-xs font-medium text-muted">{t("inspector")}</p>
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="break-all font-semibold">{selected?.name ?? tTitles("infrastructure")}</h2>
                {selected && <span className="rounded bg-mint px-2 py-1 text-xs text-brand-strong">{tNode(selected.kind)}</span>}
              </div>
              {selected?.environment && <p className="text-xs text-muted">{selected.environment}</p>}
              <CveBadges cves={summary.cves} scanned={summary.scanned}
                hrefFor={severity => infraPath({ tab: "tree", nodeId: selected?.id, view: "vulnerabilities", severity })} />
              <ScanCoverage scanned={summary.scanned} total={summary.total} />
              {selectedScan && <div className="grid gap-2">
                <ScanBadge scan={selectedScan} />
                <span className="text-xs text-muted">{selectedScan.finishedAt ? stamp(selectedScan.finishedAt) : selectedScan.message}</span>
                {editable && (selectedScan.state === "failed" || selectedScan.state === "interrupted") && <RescanForm id={selectedScan.id} label={t("rescanRetry")} />}
              </div>}
              {selected && <>
                {selected.kind !== "project" && <div className="grid gap-2 border-t border-line pt-3">
                  <h3 className="text-xs font-semibold">{t("connections")}</h3>
                  <Connections links={data.links} tree={tree} selected={selected} onEdit={editable ? id => selectEdge({ id }) : undefined} />
                </div>}
                {selected.id !== active?.id || selected.kind === "service" || selected.kind === "project"
                  ? <Link className={primary} href={nodeDestination(selected)}>{action}</Link> : null}
                {selected.kind === "system" && selected.id === active?.id && <Link className={button} href={openNode(selected, "packages")}>{t("openPackages")}</Link>}
                {summary.scanned > 0 && <Link className={button} href={infraPath({ tab: "tree", nodeId: selected.id, view: "vulnerabilities" })}>{t("openVulnerabilities")}</Link>}
                {isRuntimeNode(selected) && <Link className={button} href={openNode(selected, "impact")}>{t("simulateOutageButton")}</Link>}
                {editable && <>
                  <button type="button" className={button} onClick={() => setEditNode(true)}>{t("editNodeButton", { kind: tNode(selected.kind) })}</button>
                  {selected.kind !== "group" && <Link className={button} href={infraPath({ tab: "import", nodeId: selected.id })}>{t("uploadSbomButton")}</Link>}
                </>}
              </>}
            </section>}
          </aside>
        </div>
      </>}
  </section>;
}
