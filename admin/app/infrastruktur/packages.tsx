"use client";

import { useMemo, useState } from "react";
import { ChevronRight, FileCode, Package, Search } from "lucide-react";
import { componentIndex, type Finding, type ImportDetails, type Severity, severityLabels, severities } from "./model";
import { button, CveBadges, field, Labeled, panel, ScanBadge, SeverityBadge, stamp, textLink } from "./ui";

const PAGE_SIZE = 50;

function FindingRows({ findings }: { findings: Finding[] }) {
  if (!findings.length) return <p className="text-sm text-muted">Keine zugeordneten Befunde.</p>;
  return <ul className="divide-y divide-line">
    {findings.map((item, index) => <li className="grid gap-1 py-2" key={`${item.id}:${index}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm">{item.id}</span><SeverityBadge severity={item.severity} />
      </div>
      {(item.package || item.version) && <span className="break-all font-mono text-xs text-muted">{item.package} {item.version}</span>}
      {item.title && <span className="text-sm">{item.title}</span>}
      {item.fixedVersion && <span className="break-all text-sm">Fix-Version <span className="font-mono">{item.fixedVersion}</span></span>}
    </li>)}
  </ul>;
}

export function PackageWorkspace({ details }: { details: ImportDetails }) {
  const { inventory, findings } = details;
  const [tab, setTab] = useState<"packages" | "files" | "findings">("packages");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [selectedId, setSelectedId] = useState<string>();
  const [page, setPage] = useState(0);
  const index = useMemo(() => componentIndex(inventory), [inventory]);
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
  const packages = index.ordered.filter(item => item.kind !== "file" &&
    `${item.name} ${item.version} ${item.group} ${item.purl}`.toLocaleLowerCase().includes(q) &&
    (!severity || byComponent.get(item.id)?.some(finding => finding.severity === severity)));
  const filteredPaths = paths.filter(([path]) => path.toLocaleLowerCase().includes(q));
  const filteredFindings = findings.filter(item => (!severity || item.severity === severity) &&
    `${item.id} ${item.package} ${item.title}`.toLocaleLowerCase().includes(q));
  const length = tab === "packages" ? packages.length : tab === "files" ? filteredPaths.length : filteredFindings.length;
  const last = Math.max(0, Math.ceil(length / PAGE_SIZE) - 1);
  const activePage = Math.min(page, last);
  const start = activePage * PAGE_SIZE;
  const selected = (selectedId && index.byId.get(selectedId)) || packages[start];
  const pending = details.state === "queued" || details.state === "scanning";
  const switchTab = (next: typeof tab) => { setTab(next); setQuery(""); setSeverity(""); setPage(0); };
  return <section className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(240px,300px)]">
    <div className={panel}>
      <div className="border-b border-line px-4 pt-3">
        <div className="flex flex-wrap gap-4" aria-label="SBOM-Details">
          {([["packages", `Pakete (${details.packageCount})`], ["files", `Dateien (${paths.length})`], ["findings", `Befunde (${findings.length})`]] as const).map(([id, name]) =>
            <button type="button" key={id} onClick={() => switchTab(id)} aria-pressed={tab === id}
              className={`border-b-2 pb-2 text-sm font-medium ${tab === id ? "border-brand text-brand-strong" : "border-transparent text-muted"}`}>{name}</button>)}
        </div>
      </div>
      <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
        <Labeled name={tab === "files" ? "Datei suchen" : tab === "findings" ? "Befund suchen" : "Paket suchen"}>
          <span className="relative"><Search size={16} className="absolute left-3 top-3 text-muted" aria-hidden="true" />
            <input className={`${field} w-full pl-9`} type="search" value={query} onChange={event => { setQuery(event.target.value); setPage(0); }} /></span>
        </Labeled>
        {tab !== "files" && <Labeled name="Schweregrad"><select className={field} value={severity}
          onChange={event => { setSeverity(event.target.value as Severity | ""); setPage(0); }}>
          <option value="">Alle Schweregrade</option>
          {severities.map(level => <option key={level} value={level}>{severityLabels[level]}</option>)}
        </select></Labeled>}
      </div>
      {tab === "packages" && <div className="overflow-x-auto">
        <table className="w-full min-w-[400px] text-left text-sm">
          <thead className="bg-canvas text-muted"><tr>
            <th className="px-4 py-3 font-medium">Komponente</th><th className="px-3 py-3 font-medium">Version</th>
            <th className="px-3 py-3 font-medium">Beziehung</th><th className="px-3 py-3 font-medium">CVEs</th>
          </tr></thead>
          <tbody className="divide-y divide-line">
            {packages.slice(start, start + PAGE_SIZE).map(item => {
              const depth = index.depth.get(item.id);
              const relationship = depth === 0 ? "Wurzel" : depth === 1 ? "Direkt" : depth !== undefined ? "Transitiv"
                : index.incoming.has(item.id) || index.outgoing.has(item.id) ? "Verknüpft" : "Beziehung unbekannt";
              return <tr key={item.id} className={selected?.id === item.id ? "bg-mint" : ""}>
                <td className="px-4 py-3">
                  <button type="button" className={`flex items-center gap-1 text-left font-mono break-all ${textLink}`}
                    onClick={() => setSelectedId(item.id)} style={{ marginInlineStart: Math.max(0, Math.min(5, (depth ?? 1) - 1)) * 14 }}>
                    {depth !== undefined && depth > 0 && <ChevronRight className="shrink-0 text-muted" size={14} aria-hidden="true" />}
                    {item.name}
                  </button>
                </td>
                <td className="px-3 py-3 font-mono">{item.version || "—"}</td><td className="px-3 py-3">{relationship}</td>
                <td className="px-3 py-3"><CveBadges cves={byComponent.get(item.id) ?? []} scanned={details.state === "scanned" ? 1 : 0} /></td>
              </tr>;
            })}
          </tbody>
        </table>
      </div>}
      {tab === "files" && <ul className="divide-y divide-line">
        {filteredPaths.slice(start, start + PAGE_SIZE).map(([path, ids]) => <li key={path} className="flex flex-wrap items-start gap-2 p-4">
          <FileCode size={18} className="shrink-0 text-brand-strong" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-all font-mono text-sm">{path}</span>
          {!!ids.size && <div className="grid gap-1">
            <div className="flex flex-wrap gap-2 text-sm">
              {[...ids].map(id => <button key={id} className={textLink} onClick={() => { switchTab("packages"); setSelectedId(id); }}>{index.byId.get(id)?.name}</button>)}
            </div>
            <span className="text-xs text-muted">CVEs der zugeordneten Pakete</span>
            <CveBadges cves={[...ids].flatMap(id => byComponent.get(id) ?? [])} scanned={details.state === "scanned" ? 1 : 0} />
          </div>}
        </li>)}
      </ul>}
      {tab === "findings" && length > 0 && <div className="px-4"><FindingRows findings={filteredFindings.slice(start, start + PAGE_SIZE)} />
        {filteredFindings.some(item => !item.componentId) && <p className="py-3 text-sm text-muted">Befunde ohne eindeutige Paketzuordnung bleiben in dieser Liste sichtbar.</p>}
      </div>}
      {!length && <p className="p-5 text-sm text-muted">
        {tab === "files" && !paths.length ? "Dieses SBOM enthält keine Dateipfade." :
          tab === "findings" && pending ? "Trivy scannt das SBOM." : "Keine Treffer."}
      </p>}
      {last > 0 && <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line p-4 text-sm">
        <span>{start + 1}–{Math.min(start + PAGE_SIZE, length)} von {length}</span>
        <div className="flex gap-2">
          <button type="button" className={button} disabled={!activePage} onClick={() => setPage(activePage - 1)}>Zurück</button>
          <button type="button" className={button} disabled={activePage >= last} onClick={() => setPage(activePage + 1)}>Weiter</button>
        </div>
      </div>}
    </div>
    <aside className={`${panel} min-w-0 p-4`}>
      <div className="flex flex-wrap items-center gap-2"><Package size={18} className="text-brand-strong" aria-hidden="true" />
        <h3 className="break-all font-semibold">{tab === "packages" && selected ? selected.name : "SBOM-Details"}</h3>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <ScanBadge scan={details} />{details.finishedAt && <span className="text-xs text-muted">{stamp(details.finishedAt)}</span>}
      </div>
      {details.message && <p className="mt-2 text-sm text-red-800">{details.message}</p>}
      {tab === "packages" && selected ? <div className="mt-4 grid gap-4">
        {(selected.version || selected.purl) && <p className="break-all font-mono text-xs text-muted">{selected.version} {selected.purl}</p>}
        {([
          ["Benötigt", index.outgoing.get(selected.id)],
          ["Wird benötigt von", index.incoming.get(selected.id)],
        ] as const).map(([label, ids]) => ids?.length ? <div key={label}>
          <h4 className="mb-1 text-sm font-semibold">{label}</h4>
          <ul className="max-h-44 overflow-y-auto text-sm">{ids.map(id => <li key={id}>
            <button type="button" className={`${textLink} break-all text-left font-mono`} onClick={() => setSelectedId(id)}>{index.byId.get(id)?.name}</button>
          </li>)}</ul>
        </div> : null)}
        {selected.paths.length > 0 && <div>
          <h4 className="mb-1 text-sm font-semibold">Dateinachweise</h4>
          <ul className="max-h-44 overflow-y-auto">{selected.paths.map(path => <li key={path} className="break-all font-mono text-xs">{path}</li>)}</ul>
        </div>}
        <div>
          <h4 className="mb-1 text-sm font-semibold">Trivy-Befunde</h4>
          {details.state === "scanned" ? <FindingRows findings={byComponent.get(selected.id) ?? []} /> : <p className="text-sm text-muted">Kein abgeschlossener Scan.</p>}
        </div>
      </div> : <p className="mt-3 break-all font-mono text-sm text-muted">{details.filename}</p>}
    </aside>
  </section>;
}
