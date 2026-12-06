"use client";

import { useId, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, Check, ExternalLink, Package, Search, ShieldAlert } from "lucide-react";
import {
  componentRelationshipLabels,
  filterScopeFindings,
  groupAffectedPackages,
  groupVulnerabilities,
  hierarchy,
  nodeLabels,
  purlEcosystem,
  scanSummary,
  severities,
  severityCounts,
  severityLabels,
  type AffectedPackageGroup,
  type FixFilter,
  type InfraNode,
  type Infrastructure,
  type ScopeFinding,
  type Severity,
  type VulnerabilityGroup,
  type VulnerabilitySource,
} from "./model";
import { button, field, infraPath, panel, SeverityBadge, severityStyle, textLink } from "./ui";

const PAGE_SIZE = 50;

type Hierarchy = ReturnType<typeof hierarchy>;
type Scans = Map<string, Infrastructure["latest"][number]>;

function formatFixSummary(fixedVersions: string[]) {
  if (!fixedVersions.length) return <span className="text-xs text-muted">Kein Fix</span>;
  if (fixedVersions.length === 1) {
    return <span className="inline-block rounded bg-mint px-2 py-0.5 font-mono text-xs font-medium text-brand-strong">{fixedVersions[0]}</span>;
  }
  return <span className="inline-block rounded bg-mint px-2 py-0.5 text-xs font-medium text-brand-strong">{fixedVersions.length} Fixes</span>;
}

function VulnerabilityInspector({
  group,
  tree,
}: {
  group: VulnerabilityGroup;
  tree: Hierarchy;
}) {
  return <div className="grid gap-4">
    <div>
      <div className="flex items-start gap-2">
        <ShieldAlert size={18} className="mt-0.5 shrink-0 text-red-700" aria-hidden="true" />
        <h2 className="break-all font-mono text-base font-semibold">{group.id}</h2>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={group.severity} />
        <span className="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-xs text-muted">{group.source}</span>
        <a
          href={`https://osv.dev/vulnerability/${encodeURIComponent(group.id)}`}
          target="_blank"
          rel="noreferrer"
          className={`${textLink} ml-auto inline-flex items-center gap-1 text-xs`}
        >
          Im OSV-Katalog öffnen <ExternalLink size={12} aria-hidden="true" />
        </a>
      </div>
    </div>
    {group.title && <div className="border-t border-line pt-3">
      <h3 className="text-xs font-medium text-muted">Zusammenfassung</h3>
      <p className="mt-1 text-sm">{group.title}</p>
    </div>}
    <div className="border-t border-line pt-3">
      <h3 className="mb-2 text-sm font-semibold">Betroffene Pakete ({group.occurrences.length})</h3>
      <ul className="grid max-h-[540px] gap-2.5 overflow-y-auto pr-0.5">
        {group.occurrences.map((occ, index) => {
          const node = tree.byId.get(occ.nodeId);
          const eco = purlEcosystem(occ.purl);
          const nodeKindLabel = node ? nodeLabels[node.kind] : "Ziel";
          return <li key={`${occ.importId}:${occ.componentId ?? occ.package}:${index}`} className="grid gap-1.5 rounded-md border border-line p-3 text-sm">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <span className="break-all font-mono text-xs font-semibold">{occ.package || "Unbekanntes Paket"}</span>
              {eco && <span className="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px] text-muted">{eco}</span>}
            </div>
            <p className="text-xs text-muted">
              {nodeKindLabel}: <span className="font-mono text-ink">{node?.name ?? occ.nodeId}</span>
            </p>
            <p className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted">Installiert:</span>
              <span className="font-mono">{occ.version || "—"}</span>
              <span className="text-muted">→</span>
              {occ.fixedVersion ? (
                <span className="rounded bg-mint px-1.5 py-0.5 font-mono font-medium text-brand-strong">Fix: {occ.fixedVersion}</span>
              ) : (
                <span className="text-muted">Kein Fix verfügbar</span>
              )}
            </p>
            {occ.paths.length > 0 && <p className="break-all font-mono text-xs text-muted">
              Dateinachweis: {occ.paths.slice(0, 2).join(", ")}{occ.paths.length > 2 ? ` (+${occ.paths.length - 2})` : ""}
            </p>}
            <p className="text-xs text-muted">Beziehung: <span className="text-ink">{componentRelationshipLabels[occ.relationship]}</span></p>
            <Link
              href={infraPath({ tab: "tree", nodeId: occ.nodeId, view: "packages", component: occ.componentId ?? undefined, display: "tree" })}
              className={`${textLink} mt-0.5 inline-flex items-center gap-1 text-xs`}
            >
              Im Paketbaum öffnen <ArrowRight size={12} aria-hidden="true" />
            </Link>
          </li>;
        })}
      </ul>
    </div>
  </div>;
}

function PackageInspector({
  pkg,
  tree,
}: {
  pkg: AffectedPackageGroup;
  tree: Hierarchy;
}) {
  const nodeLinks = useMemo(() => {
    const seen = new Map<string, { nodeId: string; componentId?: string }>();
    for (const item of pkg.findings) {
      if (!seen.has(item.nodeId)) {
        seen.set(item.nodeId, { nodeId: item.nodeId, componentId: item.componentId ?? undefined });
      }
    }
    return [...seen.values()];
  }, [pkg.findings]);

  return <div className="grid gap-4">
    <div>
      <div className="flex items-start gap-2">
        <Package size={18} className="mt-0.5 shrink-0 text-brand-strong" aria-hidden="true" />
        <h2 className="break-all font-mono text-base font-semibold">{pkg.package || "Unbekanntes Paket"}</h2>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={pkg.severity} />
        {pkg.version && <span className="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-xs">{pkg.version}</span>}
        {pkg.ecosystem && <span className="rounded border border-line bg-canvas px-2 py-0.5 font-mono text-xs text-muted">{pkg.ecosystem}</span>}
      </div>
    </div>
    <div className="border-t border-line pt-3">
      <h3 className="mb-2 text-sm font-semibold">Betroffene Dienste ({nodeLinks.length})</h3>
      <ul className="grid gap-1.5">
        {nodeLinks.map(({ nodeId, componentId }) => {
          const node = tree.byId.get(nodeId);
          return <li key={nodeId} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 text-xs">
            <span className="break-all font-mono font-medium">{node?.name ?? nodeId}</span>
            <Link
              href={infraPath({ tab: "tree", nodeId, view: "packages", component: componentId, display: "tree" })}
              className={`${textLink} inline-flex items-center gap-1`}
            >
              Im Paketbaum öffnen <ArrowRight size={12} aria-hidden="true" />
            </Link>
          </li>;
        })}
      </ul>
    </div>
    <div className="border-t border-line pt-3">
      <h3 className="mb-2 text-sm font-semibold">Gefundene Schwachstellen ({pkg.vulnerabilities.length})</h3>
      <ul className="grid max-h-[420px] gap-2 overflow-y-auto pr-0.5">
        {pkg.vulnerabilities.map(vuln => <li key={vuln.id} className="grid gap-1 rounded-md border border-line p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-semibold">{vuln.id}</span>
            <SeverityBadge severity={vuln.severity} />
          </div>
          {vuln.title && <p className="text-muted">{vuln.title}</p>}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
            {vuln.fixedVersion ? (
              <span className="rounded bg-mint px-1.5 py-0.5 font-mono font-medium text-brand-strong">Fix: {vuln.fixedVersion}</span>
            ) : (
              <span className="text-muted">Kein Fix verfügbar</span>
            )}
            <a
              href={`https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`}
              target="_blank"
              rel="noreferrer"
              className={`${textLink} inline-flex items-center gap-1`}
            >
              OSV <ExternalLink size={11} aria-hidden="true" />
            </a>
          </div>
        </li>)}
      </ul>
    </div>
  </div>;
}

export function VulnerabilitiesWorkspace({
  findings,
  initialSeverity = "",
  active,
  tree,
  scans,
}: {
  findings: ScopeFinding[];
  initialSeverity?: Severity | "";
  active?: InfraNode;
  tree: Hierarchy;
  scans: Scans;
}) {
  const [mode, setMode] = useState<"vulnerabilities" | "packages">("vulnerabilities");
  const [severity, setSeverity] = useState<Severity | "">(initialSeverity);
  const [query, setQuery] = useState("");
  const [fixStatus, setFixStatus] = useState<FixFilter>("");
  const [ecosystem, setEcosystem] = useState("");
  const [source, setSource] = useState<VulnerabilitySource | "">("");
  const [selectedVulnId, setSelectedVulnId] = useState<string>();
  const [selectedPkgKey, setSelectedPkgKey] = useState<string>();
  const [page, setPage] = useState(0);

  const searchId = useId();
  const fixId = useId();
  const ecoId = useId();
  const sourceId = useId();
  const captionId = useId();

  const nodeNames = useMemo(() => new Map([...tree.byId.entries()].map(([id, node]) => [id, node.name])), [tree.byId]);
  const allVulnGroups = useMemo(() => groupVulnerabilities(findings), [findings]);
  const allPkgGroups = useMemo(() => groupAffectedPackages(findings), [findings]);
  const sevCounts = useMemo(() => severityCounts(allVulnGroups), [allVulnGroups]);

  const { ecosystems, hasUnknownEco } = useMemo(() => {
    const set = new Set<string>();
    let unknown = false;
    for (const item of findings) {
      const eco = purlEcosystem(item.purl);
      if (eco) set.add(eco);
      else unknown = true;
    }
    return { ecosystems: [...set].sort((a, b) => a.localeCompare(b)), hasUnknownEco: unknown };
  }, [findings]);

  const filteredFindings = useMemo(
    () => filterScopeFindings(findings, { query, severity, fixStatus, ecosystem, source }, nodeNames),
    [findings, query, severity, fixStatus, ecosystem, source, nodeNames],
  );
  const vulnGroups = useMemo(() => groupVulnerabilities(filteredFindings), [filteredFindings]);
  const pkgGroups = useMemo(() => groupAffectedPackages(filteredFindings), [filteredFindings]);

  const scopeNodes = useMemo(
    () => active ? [active, ...tree.descend(active.id)] : [...tree.byId.values()],
    [active, tree],
  );
  const summary = useMemo(() => scanSummary(scopeNodes, scans), [scopeNodes, scans]);

  const length = mode === "vulnerabilities" ? vulnGroups.length : pkgGroups.length;
  const last = Math.max(0, Math.ceil(length / PAGE_SIZE) - 1);
  const activePage = Math.min(page, last);
  const start = activePage * PAGE_SIZE;

  const pageVulns = vulnGroups.slice(start, start + PAGE_SIZE);
  const pagePkgs = pkgGroups.slice(start, start + PAGE_SIZE);

  const selectedVuln = (selectedVulnId ? vulnGroups.find(item => item.id === selectedVulnId) : undefined) ?? pageVulns[0];
  const selectedPkg = (selectedPkgKey ? pkgGroups.find(item => item.key === selectedPkgKey) : undefined) ?? pagePkgs[0];

  const hasFilters = Boolean(severity || query.trim() || fixStatus || ecosystem || source);
  const resetFilters = () => {
    setSeverity("");
    setQuery("");
    setFixStatus("");
    setEcosystem("");
    setSource("");
    setPage(0);
  };

  return <section className="grid gap-4">
    <div className={`${panel} flex flex-wrap items-center gap-2.5 p-4`}>
      <span className="mr-1 text-sm font-semibold">Schweregrad filtern</span>
      <button
        type="button"
        aria-pressed={severity === ""}
        onClick={() => { setSeverity(""); setPage(0); }}
        className={`inline-flex min-h-8 items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium transition-colors ${
          severity === "" ? "border-brand bg-mint text-brand-strong ring-2 ring-brand/30" : "border-line bg-white text-ink hover:bg-canvas"
        }`}
      >
        {severity === "" && <Check size={13} aria-hidden="true" />}
        Alle ({allVulnGroups.length})
      </button>
      {severities.map(level => {
        const count = sevCounts.get(level) ?? 0;
        if (!count && severity !== level) return null;
        const activePill = severity === level;
        return <button
          key={level}
          type="button"
          aria-pressed={activePill}
          onClick={() => { setSeverity(activePill ? "" : level); setPage(0); }}
          className={`inline-flex min-h-8 items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-shadow ${severityStyle[level]} ${
            activePill ? "ring-2 ring-brand" : "hover:opacity-90"
          }`}
        >
          {level === "CRITICAL" && <ShieldAlert size={13} aria-hidden="true" />}
          <span>{count} {severityLabels[level]}</span>
          {activePill && <Check size={13} aria-hidden="true" />}
        </button>;
      })}
      {hasFilters && <button type="button" onClick={resetFilters} className={`${textLink} ml-auto text-xs`}>
        Filter zurücksetzen
      </button>}
    </div>

    <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(300px,380px)]">
      <div className={`${panel} min-w-0`}>
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <div role="group" aria-label="Ansichtsmodus" className="inline-flex flex-wrap rounded-md border border-line bg-canvas p-0.5">
            <button
              type="button"
              aria-pressed={mode === "vulnerabilities"}
              onClick={() => { setMode("vulnerabilities"); setPage(0); }}
              className={`rounded px-3 py-1.5 text-xs font-medium ${mode === "vulnerabilities" ? "bg-mint text-brand-strong" : "text-muted hover:text-ink"}`}
            >
              Nach CVE / OSV ({vulnGroups.length})
            </button>
            <button
              type="button"
              aria-pressed={mode === "packages"}
              onClick={() => { setMode("packages"); setPage(0); }}
              className={`rounded px-3 py-1.5 text-xs font-medium ${mode === "packages" ? "bg-mint text-brand-strong" : "text-muted hover:text-ink"}`}
            >
              Nach betroffenem Paket ({pkgGroups.length})
            </button>
          </div>
          <span aria-live="polite" className="text-xs text-muted tabular-nums">
            {mode === "vulnerabilities"
              ? `${vulnGroups.length} von ${allVulnGroups.length} Schwachstellen`
              : `${pkgGroups.length} von ${allPkgGroups.length} Paketen`}
          </span>
        </div>

        <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
          <div className="grid min-w-[210px] flex-1 gap-1.5 text-sm font-medium">
            <label htmlFor={searchId}>Suche</label>
            <span className="relative">
              <Search size={16} className="pointer-events-none absolute left-3 top-3 text-muted" aria-hidden="true" />
              <input
                id={searchId}
                className={`${field} w-full pl-9`}
                type="search"
                placeholder="CVE/OSV-ID, Paket oder Titel…"
                value={query}
                onChange={event => { setQuery(event.target.value); setPage(0); }}
              />
            </span>
          </div>
          <div className="grid gap-1.5 text-sm font-medium">
            <label htmlFor={fixId}>Fix-Status</label>
            <select id={fixId} className={field} value={fixStatus} onChange={event => { setFixStatus(event.target.value as FixFilter); setPage(0); }}>
              <option value="">Alle</option>
              <option value="fixed">Fix verfügbar</option>
              <option value="unfixed">Kein Fix verfügbar</option>
            </select>
          </div>
          <div className="grid gap-1.5 text-sm font-medium">
            <label htmlFor={ecoId}>Ökosystem</label>
            <select id={ecoId} className={field} value={ecosystem} onChange={event => { setEcosystem(event.target.value); setPage(0); }}>
              <option value="">Alle Ökosysteme</option>
              {ecosystems.map(value => <option key={value} value={value}>{value}</option>)}
              {hasUnknownEco && <option value="__unknown__">Unbekannt</option>}
            </select>
          </div>
          <div className="grid gap-1.5 text-sm font-medium">
            <label htmlFor={sourceId}>Quelle / ID-Typ</label>
            <select id={sourceId} className={field} value={source} onChange={event => { setSource(event.target.value as VulnerabilitySource | ""); setPage(0); }}>
              <option value="">Alle Typen</option>
              <option value="CVE">CVE</option>
              <option value="OSV">OSV / GHSA</option>
            </select>
          </div>
        </div>

        {length > 0 ? (
          <div tabIndex={0} role="region" aria-labelledby={captionId} className="overflow-x-auto">
            {mode === "vulnerabilities" ? (
              <table className="w-full min-w-[640px] text-left text-sm">
                <caption id={captionId} className="sr-only">Gefundene CVEs und OSVs im ausgewählten Bereich</caption>
                <thead className="bg-canvas text-xs text-muted">
                  <tr>
                    <th scope="col" className="px-4 py-3 font-medium">Schwachstelle</th>
                    <th scope="col" className="px-3 py-3 font-medium">Schweregrad</th>
                    <th scope="col" className="px-3 py-3 font-medium">Betroffene Pakete</th>
                    <th scope="col" className="px-3 py-3 font-medium">Dienste</th>
                    <th scope="col" className="px-3 py-3 font-medium">Fix-Version</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {pageVulns.map(group => {
                    const selected = selectedVuln?.id === group.id;
                    const primaryPkg = group.packages[0];
                    const extraPkgs = group.packages.length - 1;
                    const services = group.nodeIds.map(id => tree.byId.get(id)?.name ?? id);
                    return <tr key={group.id} className={selected ? "bg-mint" : "hover:bg-canvas/60"}>
                      <td className="px-4 py-3 align-top">
                        <button type="button" onClick={() => setSelectedVulnId(group.id)} className={`${textLink} block text-left font-mono break-all`}>
                          {group.id}
                        </button>
                        {group.title && <p className="mt-0.5 line-clamp-1 max-w-xs text-xs text-muted" title={group.title}>{group.title}</p>}
                      </td>
                      <td className="px-3 py-3 align-top"><SeverityBadge severity={group.severity} /></td>
                      <td className="px-3 py-3 align-top">
                        {primaryPkg && <span className="block break-all font-mono text-xs">
                          {primaryPkg.package}{primaryPkg.version ? ` ${primaryPkg.version}` : ""}
                        </span>}
                        {extraPkgs > 0 && <span className="text-xs text-muted">+{extraPkgs} {extraPkgs === 1 ? "weiteres" : "weitere"}</span>}
                      </td>
                      <td className="px-3 py-3 align-top font-mono text-xs text-muted">
                        {services.slice(0, 2).join(", ")}{services.length > 2 ? ` (+${services.length - 2})` : ""}
                      </td>
                      <td className="px-3 py-3 align-top">{formatFixSummary(group.fixedVersions)}</td>
                    </tr>;
                  })}
                </tbody>
              </table>
            ) : (
              <table className="w-full min-w-[600px] text-left text-sm">
                <caption id={captionId} className="sr-only">Betroffene Pakete nach Schwachstellen</caption>
                <thead className="bg-canvas text-xs text-muted">
                  <tr>
                    <th scope="col" className="px-4 py-3 font-medium">Paket</th>
                    <th scope="col" className="px-3 py-3 font-medium">Schwachstellen</th>
                    <th scope="col" className="px-3 py-3 font-medium">Dienste</th>
                    <th scope="col" className="px-3 py-3 font-medium">Fix-Version</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {pagePkgs.map(pkg => {
                    const selected = selectedPkg?.key === pkg.key;
                    const services = pkg.nodeIds.map(id => tree.byId.get(id)?.name ?? id);
                    return <tr key={pkg.key} className={selected ? "bg-mint" : "hover:bg-canvas/60"}>
                      <td className="px-4 py-3 align-top">
                        <button type="button" onClick={() => setSelectedPkgKey(pkg.key)} className={`${textLink} block text-left font-mono break-all`}>
                          {pkg.package || "Unbekanntes Paket"}
                        </button>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted">
                          {pkg.version && <span className="font-mono">{pkg.version}</span>}
                          {pkg.ecosystem && <span className="rounded border border-line bg-canvas px-1.5 py-0.5 font-mono text-[11px]">{pkg.ecosystem}</span>}
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <SeverityBadge severity={pkg.severity} />
                          <span className="text-xs text-muted">{pkg.vulnerabilities.length} {pkg.vulnerabilities.length === 1 ? "Befund" : "Befunde"}</span>
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top font-mono text-xs text-muted">
                        {services.slice(0, 2).join(", ")}{services.length > 2 ? ` (+${services.length - 2})` : ""}
                      </td>
                      <td className="px-3 py-3 align-top">{formatFixSummary(pkg.fixedVersions)}</td>
                    </tr>;
                  })}
                </tbody>
              </table>
            )}
          </div>
        ) : (
          <p className="p-5 text-sm text-muted">
            {findings.length
              ? "Keine Schwachstellen entsprechen diesen Filtern."
              : summary.scanned === 0
              ? "Für diesen Bereich wurde noch kein SBOM gescannt."
              : "Für diesen Bereich wurden keine Schwachstellen gefunden."}
          </p>
        )}

        {last > 0 && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line p-4 text-sm">
          <span>{start + 1}–{Math.min(start + PAGE_SIZE, length)} von {length}</span>
          <div className="flex gap-2">
            <button type="button" className={button} disabled={!activePage} onClick={() => setPage(activePage - 1)}>Zurück</button>
            <button type="button" className={button} disabled={activePage >= last} onClick={() => setPage(activePage + 1)}>Weiter</button>
          </div>
        </div>}
      </div>

      <aside aria-label="Schwachstellen-Details" className={`${panel} min-w-0 p-4`}>
        {mode === "vulnerabilities" && selectedVuln ? (
          <VulnerabilityInspector group={selectedVuln} tree={tree} />
        ) : mode === "packages" && selectedPkg ? (
          <PackageInspector pkg={selectedPkg} tree={tree} />
        ) : (
          <div className="grid gap-2 text-sm text-muted">
            <h2 className="font-semibold text-ink">Schwachstellen-Details</h2>
            <p>Wähle links einen Eintrag aus, um betroffene Pakete, Dienste und Fix-Versionen anzuzeigen.</p>
          </div>
        )}
      </aside>
    </div>
  </section>;
}
