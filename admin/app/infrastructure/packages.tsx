"use client";

import { useFormatter, useTranslations } from "next-intl";
import { useMemo, useState } from "react";
import { ChevronRight, FileCode, Filter, GitFork, LocateFixed, Package, Search } from "lucide-react";
import { componentIndex, severities, type ComponentRelationship, type Finding, type ImportDetails, type Severity } from "./model";
import { PackageTreeMap } from "./package-tree-map";
import {
  allReverseExpandableIds,
  ancestorIds,
  buildDependencyTree,
  buildDependentsTree,
  cvePathExpandedIds,
  defaultExpandedIds,
  defaultReverseExpandedIds,
  layoutPackageTree,
  preparePackageTree,
  TREE_BATCH_SIZE,
} from "./package-tree-model";
import {
  button,
  CveBadges,
  field,
  Labeled,
  type PackageDisplay,
  type PackageTreeMode,
  panel,
  ScanBadge,
  SeverityBadge,
  textLink,
  useStamp,
} from "./ui";

const PAGE_SIZE = 50;

function FindingRows({ findings }: { findings: Finding[] }) {
  const t = useTranslations("infrastructure.packages");
  if (!findings.length) return <p className="text-sm text-muted">{t("noAssignedFindings")}</p>;
  return (
    <ul className="divide-y divide-line">
      {findings.map((item, index) => (
        <li className="grid gap-1 py-2" key={`${item.id}:${index}`}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm">{item.id}</span>
            <SeverityBadge severity={item.severity} />
          </div>
          {(item.package || item.version) && (
            <span className="break-all font-mono text-xs text-muted">
              {item.package} {item.version}
            </span>
          )}
          {item.title && <span className="text-sm">{item.title}</span>}
          {item.fixedVersion && (
            <span className="break-all text-sm">
              {t("fixedVersionLabel")} <span className="font-mono">{item.fixedVersion}</span>
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function syncPackageUrl(nextDisplay: PackageDisplay, nextTreeMode: PackageTreeMode, nextComponent?: string) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  if (nextDisplay === "tree") url.searchParams.set("display", "tree");
  else url.searchParams.delete("display");
  if (nextDisplay === "tree" && nextTreeMode === "dependents") url.searchParams.set("treeMode", "dependents");
  else url.searchParams.delete("treeMode");
  if (nextComponent) url.searchParams.set("component", nextComponent);
  else url.searchParams.delete("component");
  window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
}

export function PackageWorkspace({
  details,
  initialSelectedId,
  rootName,
  initialDisplay = "table",
  initialTreeMode = "dependencies",
}: {
  details: ImportDetails;
  initialSelectedId?: string;
  rootName?: string;
  initialDisplay?: PackageDisplay;
  initialTreeMode?: PackageTreeMode;
}) {
  const t = useTranslations("infrastructure.packages");
  const tSev = useTranslations("infrastructure.severityLabels");
  const tCompRel = useTranslations("infrastructure.componentRelationshipLabels");
  const tCommon = useTranslations("common");
  const format = useFormatter();
  const stamp = useStamp();

  const { inventory, findings } = details;
  const index = useMemo(() => componentIndex(inventory), [inventory]);
  const prepared = useMemo(
    () =>
      preparePackageTree(inventory, findings, {
        rootName,
        artifact: details.artifact,
        filename: details.filename,
      }),
    [inventory, findings, rootName, details.artifact, details.filename],
  );
  const initialPage = useMemo(() => {
    if (!initialSelectedId) return 0;
    const allPackages = index.ordered.filter(item => item.kind !== "file");
    const pos = allPackages.findIndex(item => item.id === initialSelectedId);
    return pos >= 0 ? Math.floor(pos / PAGE_SIZE) : 0;
  }, [index, initialSelectedId]);

  const [tab, setTab] = useState<"packages" | "files" | "findings">("packages");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [onlyWithCves, setOnlyWithCves] = useState(false);
  const [display, setDisplay] = useState<PackageDisplay>(initialDisplay);
  const [treeMode, setTreeMode] = useState<PackageTreeMode>(initialTreeMode);
  const [selectedId, setSelectedId] = useState<string | undefined>(initialSelectedId);
  const [focusId, setFocusId] = useState<string | undefined>(initialSelectedId);
  const [depExpandedIds, setDepExpandedIds] = useState<Set<string>>(() => {
    const ids = defaultExpandedIds(prepared);
    if (initialSelectedId) {
      for (const ancId of ancestorIds(prepared, initialSelectedId)) ids.add(ancId);
    }
    return ids;
  });
  const [revExpandedIds, setRevExpandedIds] = useState<Set<string>>(() =>
    initialTreeMode === "dependents" && initialSelectedId
      ? defaultReverseExpandedIds(prepared, initialSelectedId)
      : new Set(),
  );
  const [batchLimits, setBatchLimits] = useState<Map<string, number>>(() => new Map());
  const [centerRequest, setCenterRequest] = useState<{ nodeId?: string; seq: number }>(() =>
    initialDisplay === "tree" && initialSelectedId ? { nodeId: initialSelectedId, seq: 1 } : { seq: 0 },
  );
  const [page, setPage] = useState(initialPage);

  const byComponent = useMemo(() => {
    const result = new Map<string, Finding[]>();
    for (const finding of findings) {
      if (!finding.componentId) continue;
      const items = result.get(finding.componentId) ?? [];
      items.push(finding);
      result.set(finding.componentId, items);
    }
    return result;
  }, [findings]);

  const paths = useMemo(() => {
    const result = new Map<string, Set<string>>();
    for (const item of inventory.components) {
      for (const path of item.paths) {
        const ids = result.get(path) ?? new Set<string>();
        if (item.kind !== "file") ids.add(item.id);
        result.set(path, ids);
      }
    }
    return [...result].sort(([a], [b]) => a.localeCompare(b));
  }, [inventory]);

  const q = query.trim().toLocaleLowerCase();
  const packages = index.ordered.filter(
    item =>
      item.kind !== "file" &&
      `${item.name} ${item.version} ${item.group} ${item.purl}`.toLocaleLowerCase().includes(q) &&
      (!onlyWithCves || (byComponent.get(item.id)?.length ?? 0) > 0) &&
      (!severity || byComponent.get(item.id)?.some(finding => finding.severity === severity)),
  );
  const filteredPaths = paths.filter(([path]) => path.toLocaleLowerCase().includes(q));
  const filteredFindings = findings.filter(
    item =>
      (!severity || item.severity === severity) &&
      `${item.id} ${item.package} ${item.title}`.toLocaleLowerCase().includes(q),
  );

  const length = tab === "packages" ? packages.length : tab === "files" ? filteredPaths.length : filteredFindings.length;
  const last = Math.max(0, Math.ceil(length / PAGE_SIZE) - 1);
  const activePage = Math.min(page, last);
  const start = activePage * PAGE_SIZE;

  const fallbackPkg = packages[start] ?? index.ordered.find(item => item.kind !== "file");
  const selected = (selectedId && index.byId.get(selectedId)) || fallbackPkg;
  const effectiveFocusId = (focusId && index.byId.has(focusId) ? focusId : selected?.id) ?? fallbackPkg?.id;
  const focusComp = effectiveFocusId ? index.byId.get(effectiveFocusId) : undefined;
  const pending = details.state === "queued" || details.state === "scanning";
  const hasAnyCves = byComponent.size > 0;

  const pinnedIds = useMemo(() => {
    if (!selected?.id) return undefined;
    const set = new Set<string>([selected.id]);
    for (const anc of ancestorIds(prepared, selected.id)) set.add(anc);
    return set;
  }, [prepared, selected?.id]);

  const treeGraph = useMemo(() => {
    if (tab !== "packages" || display !== "tree") {
      return {
        positioned: [],
        edges: [],
        originSummary: undefined,
        allReverseExpanded: false,
      };
    }
    if (treeMode === "dependents" && effectiveFocusId) {
      const built = buildDependentsTree(prepared, effectiveFocusId, {
        expandedIds: revExpandedIds,
        batchLimits,
        filters: { query, severity, onlyWithCves },
      });
      const expandable = allReverseExpandableIds(prepared, effectiveFocusId);
      const allExpanded = expandable.size > 0 && [...expandable].every(id => revExpandedIds.has(id));
      return {
        positioned: layoutPackageTree(built.nodes, built.edges, "dependents"),
        edges: built.edges,
        originSummary: built.summary,
        allReverseExpanded: allExpanded,
      };
    }
    const built = buildDependencyTree(prepared, {
      expandedIds: depExpandedIds,
      filters: { query, severity, onlyWithCves },
      batchLimits,
      pinnedIds,
    });
    return {
      positioned: layoutPackageTree(built.nodes, built.edges, "dependencies"),
      edges: built.edges,
      originSummary: undefined,
      allReverseExpanded: false,
    };
  }, [
    tab,
    display,
    treeMode,
    effectiveFocusId,
    prepared,
    revExpandedIds,
    depExpandedIds,
    batchLimits,
    query,
    severity,
    onlyWithCves,
    pinnedIds,
  ]);

  const switchTab = (next: typeof tab) => {
    setTab(next);
    setQuery("");
    setSeverity("");
    setOnlyWithCves(false);
    setPage(0);
  };

  const selectPackage = (id: string) => {
    setSelectedId(id);
    syncPackageUrl(display, treeMode, id);
  };

  const switchDisplay = (next: PackageDisplay) => {
    setDisplay(next);
    if (next === "tree" && treeMode === "dependents" && effectiveFocusId) {
      setRevExpandedIds(prev => (prev.size ? prev : defaultReverseExpandedIds(prepared, effectiveFocusId)));
    }
    syncPackageUrl(next, treeMode, selected?.id);
  };

  const switchTreeMode = (next: PackageTreeMode) => {
    setTreeMode(next);
    if (next === "dependents") {
      const target = selected?.id ?? effectiveFocusId;
      if (target) {
        setFocusId(target);
        setSelectedId(target);
        setRevExpandedIds(defaultReverseExpandedIds(prepared, target));
        setCenterRequest(prev => ({ nodeId: target, seq: prev.seq + 1 }));
        syncPackageUrl("tree", "dependents", target);
        return;
      }
    } else {
      setCenterRequest(prev => ({ nodeId: selected?.id, seq: prev.seq + 1 }));
    }
    syncPackageUrl("tree", next, selected?.id);
  };

  const openDependentsForPackage = (id: string) => {
    setDisplay("tree");
    setTreeMode("dependents");
    setFocusId(id);
    setSelectedId(id);
    setRevExpandedIds(defaultReverseExpandedIds(prepared, id));
    setCenterRequest(prev => ({ nodeId: id, seq: prev.seq + 1 }));
    syncPackageUrl("tree", "dependents", id);
  };

  const locateInDependencyTree = (id: string) => {
    const comp = index.byId.get(id);
    const compFindings = byComponent.get(id) ?? [];
    const matchesCurrentFilters =
      (!q || `${comp?.name ?? ""} ${comp?.version ?? ""} ${comp?.group ?? ""} ${comp?.purl ?? ""}`.toLocaleLowerCase().includes(q)) &&
      (!onlyWithCves || compFindings.length > 0) &&
      (!severity || compFindings.some(item => item.severity === severity));

    if (!matchesCurrentFilters) {
      setQuery("");
      setSeverity("");
      setOnlyWithCves(false);
    }

    setDisplay("tree");
    setTreeMode("dependencies");
    setSelectedId(id);
    setDepExpandedIds(prev => {
      const next = new Set(prev);
      next.add(prepared.rootId);
      for (const ancId of ancestorIds(prepared, id)) next.add(ancId);
      return next;
    });
    setCenterRequest(prev => ({ nodeId: id, seq: prev.seq + 1 }));
    syncPackageUrl("tree", "dependencies", id);
  };

  const toggleExpand = (id: string) => {
    if (treeMode === "dependents") {
      setRevExpandedIds(prev => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    } else {
      setDepExpandedIds(prev => {
        const next = new Set(prev);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      });
    }
  };

  const loadMoreChildren = (parentId: string) => {
    const key = treeMode === "dependents" ? parentId.replace(/^rev:/, "") : parentId;
    setBatchLimits(prev => {
      const next = new Map(prev);
      next.set(key, (next.get(key) ?? TREE_BATCH_SIZE) + TREE_BATCH_SIZE);
      return next;
    });
  };

  const inspectorFindings = selected ? byComponent.get(selected.id) ?? [] : [];
  const segmentedGroup = "inline-flex items-center rounded-md border border-line bg-canvas p-0.5 text-xs";
  const segmentedBtn = (activeBtn: boolean) =>
    `rounded px-2.5 py-1.5 font-medium transition-colors ${
      activeBtn ? "bg-brand-strong text-white" : "text-muted hover:text-ink"
    }`;

  return (
    <section className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(260px,320px)]">
      <div className={panel}>
        <div className="border-b border-line px-4 pt-3">
          <div className="flex flex-wrap gap-4" aria-label={t("sbomDetailsAriaLabel")}>
            {(
              [
                ["packages", t("tabPackages", { count: format.number(details.packageCount) })],
                ["files", t("tabFiles", { count: format.number(paths.length) })],
                ["findings", t("tabFindings", { count: format.number(findings.length) })],
              ] as const
            ).map(([id, name]) => (
              <button
                type="button"
                key={id}
                onClick={() => switchTab(id)}
                aria-pressed={tab === id}
                className={`border-b-2 pb-2 text-sm font-medium ${
                  tab === id ? "border-brand text-brand-strong" : "border-transparent text-muted"
                }`}
              >
                {name}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
          <Labeled name={tab === "files" ? t("searchFiles") : tab === "findings" ? t("searchFindings") : t("searchPackages")}>
            <span className="relative">
              <Search size={16} className="absolute left-3 top-3 text-muted" aria-hidden="true" />
              <input
                className={`${field} w-full pl-9`}
                type="search"
                value={query}
                onChange={event => {
                  setQuery(event.target.value);
                  setPage(0);
                }}
              />
            </span>
          </Labeled>
          {tab !== "files" && (
            <Labeled name={t("severity")}>
              <select
                className={field}
                value={severity}
                onChange={event => {
                  setSeverity(event.target.value as Severity | "");
                  setPage(0);
                }}
              >
                <option value="">{t("allSeverities")}</option>
                {severities.map(level => (
                  <option key={level} value={level}>
                    {tSev(level)}
                  </option>
                ))}
              </select>
            </Labeled>
          )}
          {tab === "packages" && (
            <>
              <button
                type="button"
                aria-pressed={onlyWithCves}
                onClick={() => {
                  setOnlyWithCves(prev => !prev);
                  setPage(0);
                }}
                className={`inline-flex min-h-10 items-center gap-1.5 rounded-md border px-3 py-2 text-sm font-medium ${
                  onlyWithCves
                    ? "border-brand bg-mint text-brand-strong"
                    : "border-line bg-white text-ink hover:bg-mint/50"
                }`}
              >
                <Filter size={15} aria-hidden="true" />
                {t("onlyWithCves")}
              </button>
              <div className="ml-auto flex flex-wrap items-center gap-2">
                <div className={segmentedGroup} role="group" aria-label={t("displayModeAriaLabel")}>
                  <button
                    type="button"
                    aria-pressed={display === "table"}
                    onClick={() => switchDisplay("table")}
                    className={segmentedBtn(display === "table")}
                  >
                    {t("table")}
                  </button>
                  <button
                    type="button"
                    aria-pressed={display === "tree"}
                    onClick={() => switchDisplay("tree")}
                    className={segmentedBtn(display === "tree")}
                  >
                    {t("tree")}
                  </button>
                </div>
                {display === "tree" && (
                  <div className={segmentedGroup} role="group" aria-label={t("treeDirectionAriaLabel")}>
                    <button
                      type="button"
                      aria-pressed={treeMode === "dependencies"}
                      onClick={() => switchTreeMode("dependencies")}
                      className={segmentedBtn(treeMode === "dependencies")}
                    >
                      {t("dependencies")}
                    </button>
                    <button
                      type="button"
                      aria-pressed={treeMode === "dependents"}
                      onClick={() => switchTreeMode("dependents")}
                      className={segmentedBtn(treeMode === "dependents")}
                    >
                      {t("dependents")}
                    </button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {tab === "packages" && display === "table" && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[400px] text-left text-sm">
              <thead className="bg-canvas text-muted">
                <tr>
                  <th className="px-4 py-3 font-medium">{t("colComponent")}</th>
                  <th className="px-3 py-3 font-medium">{t("colVersion")}</th>
                  <th className="px-3 py-3 font-medium">{t("colRelationship")}</th>
                  <th className="px-3 py-3 font-medium">{t("colCves")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {packages.slice(start, start + PAGE_SIZE).map(item => {
                  const depth = index.depth.get(item.id);
                  const relationship: ComponentRelationship =
                    depth === 0
                      ? "root"
                      : depth === 1
                      ? "direct"
                      : depth !== undefined
                      ? "transitive"
                      : index.incoming.has(item.id) || index.outgoing.has(item.id)
                      ? "linked"
                      : "unknown";
                  return (
                    <tr key={item.id} className={selected?.id === item.id ? "bg-mint" : ""}>
                      <td className="px-4 py-3">
                        <button
                          type="button"
                          className={`flex items-center gap-1 text-left font-mono break-all ${textLink}`}
                          onClick={() => selectPackage(item.id)}
                          style={{ marginInlineStart: Math.max(0, Math.min(5, (depth ?? 1) - 1)) * 14 }}
                        >
                          {depth !== undefined && depth > 0 && (
                            <ChevronRight className="shrink-0 text-muted" size={14} aria-hidden="true" />
                          )}
                          {item.name}
                        </button>
                      </td>
                      <td className="px-3 py-3 font-mono">{item.version || "—"}</td>
                      <td className="px-3 py-3">{tCompRel(relationship)}</td>
                      <td className="px-3 py-3">
                        <CveBadges cves={byComponent.get(item.id) ?? []} scanned={details.state === "scanned" ? 1 : 0} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {tab === "packages" && display === "tree" && (
          <PackageTreeMap
            treeMode={treeMode}
            positioned={treeGraph.positioned}
            edges={treeGraph.edges}
            selectedId={selected?.id}
            scanned={details.state === "scanned"}
            hasCves={hasAnyCves}
            focusNode={
              focusComp ? { id: focusComp.id, name: focusComp.name, version: focusComp.version } : undefined
            }
            originSummary={treeGraph.originSummary}
            allReverseExpanded={treeGraph.allReverseExpanded}
            centerRequest={centerRequest}
            onSelect={selectPackage}
            onToggleExpand={toggleExpand}
            onLoadMore={loadMoreChildren}
            onCollapseAll={() => setDepExpandedIds(new Set([prepared.rootId]))}
            onExpandCvePaths={() => setDepExpandedIds(cvePathExpandedIds(prepared))}
            onToggleReverseAll={() => {
              if (!effectiveFocusId) return;
              if (treeGraph.allReverseExpanded) {
                setRevExpandedIds(new Set([effectiveFocusId]));
              } else {
                setRevExpandedIds(allReverseExpandableIds(prepared, effectiveFocusId));
              }
            }}
            onExitFocus={() => switchTreeMode("dependencies")}
          />
        )}

        {tab === "files" && (
          <ul className="divide-y divide-line">
            {filteredPaths.slice(start, start + PAGE_SIZE).map(([path, ids]) => (
              <li key={path} className="flex flex-wrap items-start gap-2 p-4">
                <FileCode size={18} className="shrink-0 text-brand-strong" aria-hidden="true" />
                <span className="min-w-0 flex-1 break-all font-mono text-sm">{path}</span>
                {!!ids.size && (
                  <div className="grid gap-1">
                    <div className="flex flex-wrap gap-2 text-sm">
                      {[...ids].map(id => (
                        <button
                          key={id}
                          className={textLink}
                          onClick={() => {
                            switchTab("packages");
                            selectPackage(id);
                          }}
                        >
                          {index.byId.get(id)?.name}
                        </button>
                      ))}
                    </div>
                    <span className="text-xs text-muted">{t("cvesOfAssignedPackages")}</span>
                    <CveBadges
                      cves={[...ids].flatMap(id => byComponent.get(id) ?? [])}
                      scanned={details.state === "scanned" ? 1 : 0}
                    />
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}

        {tab === "findings" && length > 0 && (
          <div className="px-4">
            <FindingRows findings={filteredFindings.slice(start, start + PAGE_SIZE)} />
            {filteredFindings.some(item => !item.componentId) && (
              <p className="py-3 text-sm text-muted">
                {t("unassignedFindingsHint")}
              </p>
            )}
          </div>
        )}

        {(tab !== "packages" || display === "table") && !length && (
          <p className="p-5 text-sm text-muted">
            {tab === "files" && !paths.length
              ? t("noPathsInSbom")
              : tab === "findings" && pending
              ? t("sbomScanning")
              : tCommon("noneFound")}
          </p>
        )}

        {(tab !== "packages" || display === "table") && last > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line p-4 text-sm">
            <span>
              {tCommon("rangeOf", {
                start: format.number(start + 1),
                end: format.number(Math.min(start + PAGE_SIZE, length)),
                total: format.number(length),
              })}
            </span>
            <div className="flex gap-2">
              <button type="button" className={button} disabled={!activePage} onClick={() => setPage(activePage - 1)}>
                {tCommon("previous")}
              </button>
              <button
                type="button"
                className={button}
                disabled={activePage >= last}
                onClick={() => setPage(activePage + 1)}
              >
                {tCommon("next")}
              </button>
            </div>
          </div>
        )}
      </div>

      <aside className={`${panel} min-w-0 p-4`} aria-label={t("inspectorAriaLabel")}>
        <div className="flex flex-wrap items-center gap-2">
          <Package size={18} className="text-brand-strong" aria-hidden="true" />
          <h3 className="break-all font-semibold">
            {tab === "packages" && selected ? selected.name : t("sbomDetailsTitle")}
          </h3>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <ScanBadge scan={details} />
          {details.finishedAt && <span className="text-xs text-muted">{stamp(details.finishedAt)}</span>}
        </div>
        {details.message && <p className="mt-2 text-sm text-red-800">{details.message}</p>}
        {tab === "packages" && selected ? (
          <div className="mt-4 grid gap-4">
            {(selected.version || selected.purl) && (
              <p className="break-all font-mono text-xs text-muted">
                {selected.version} {selected.purl}
              </p>
            )}

            {display === "tree" && treeMode === "dependents" && treeGraph.originSummary ? (
              <div className="grid gap-2">
                <h4 className="text-sm font-semibold">
                  {t("originPaths", {
                    count: treeGraph.originSummary.totalFound,
                    truncated: treeGraph.originSummary.truncated ? "+" : "",
                  })}
                </h4>
                {treeGraph.originSummary.paths.length > 0 ? (
                  <ul className="grid max-h-60 gap-2 overflow-y-auto">
                    {treeGraph.originSummary.paths.map((originPath, idx) => (
                      <li
                        key={`${originPath.ids.join(">")}:${idx}`}
                        className="rounded-md border border-line bg-mint/45 p-2 font-mono text-xs break-all"
                      >
                        {originPath.names.join(" → ")}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted">{t("noCallersInSbom")}</p>
                )}
                {treeGraph.originSummary.truncated && (
                  <p className="text-xs text-muted">
                    {t("showingFirstPaths", { count: treeGraph.originSummary.paths.length })}
                  </p>
                )}
                {effectiveFocusId && (
                  <button
                    type="button"
                    className={`${button} w-full`}
                    onClick={() => locateInDependencyTree(effectiveFocusId)}
                  >
                    <LocateFixed size={15} aria-hidden="true" />
                    {t("locateInTree")}
                  </button>
                )}
              </div>
            ) : (
              <>
                {index.outgoing.get(selected.id)?.length ? (
                  <div>
                    <h4 className="mb-1 text-sm font-semibold">{t("requires")}</h4>
                    <ul className="max-h-44 overflow-y-auto text-sm">
                      {index.outgoing.get(selected.id)!.map(id => (
                        <li key={id}>
                          <button
                            type="button"
                            className={`${textLink} break-all text-left font-mono`}
                            onClick={() => selectPackage(id)}
                          >
                            {index.byId.get(id)?.name}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {index.incoming.get(selected.id)?.length ? (
                  <div className="grid gap-2">
                    <h4 className="text-sm font-semibold">{t("requiredBy")}</h4>
                    <ul className="max-h-44 overflow-y-auto text-sm">
                      {index.incoming.get(selected.id)!.map(id => (
                        <li key={id}>
                          <button
                            type="button"
                            className={`${textLink} break-all text-left font-mono`}
                            onClick={() => selectPackage(id)}
                          >
                            {index.byId.get(id)?.name}
                          </button>
                        </li>
                      ))}
                    </ul>
                    <button
                      type="button"
                      className={`${button} w-full`}
                      onClick={() => openDependentsForPackage(selected.id)}
                    >
                      <GitFork size={15} aria-hidden="true" />
                      {t("showRequiredByTree")}
                    </button>
                  </div>
                ) : null}
              </>
            )}

            {selected.paths.length > 0 && (
              <div>
                <h4 className="mb-1 text-sm font-semibold">{t("fileEvidence")}</h4>
                <ul className="max-h-44 overflow-y-auto">
                  {selected.paths.map(path => (
                    <li key={path} className="break-all font-mono text-xs">
                      {path}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            <div>
              <div className="mb-1 flex items-center justify-between gap-2">
                <h4 className="text-sm font-semibold">{t("vulnerabilityFindings")}</h4>
                {inspectorFindings.length > 0 && (
                  <span className="text-xs text-muted">
                    {t("findingCount", { count: inspectorFindings.length })}
                  </span>
                )}
              </div>
              {details.state === "scanned" ? (
                <FindingRows findings={inspectorFindings} />
              ) : (
                <p className="text-sm text-muted">{t("noCompletedScan")}</p>
              )}
            </div>
          </div>
        ) : (
          <p className="mt-3 break-all font-mono text-sm text-muted">{details.filename}</p>
        )}
      </aside>
    </section>
  );
}
