"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { ActionForm, AutoRefresh, Field, inputClass } from "./management-controls";
import type { CatalogAdvisory, SecurityCatalog } from "./management";

const card = "rounded-lg border border-line bg-white";
const button = "w-fit rounded-md bg-brand px-3 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70";
const textLink = "text-brand-strong hover:underline";
const archiveLabels = {
  queued: "Eingeplant", running: "Download und Import laufen", succeeded: "Importiert",
  failed: "Fehlgeschlagen", interrupted: "Unterbrochen", cancelling: "Wird beendet", cancelled: "Abgebrochen",
};
const versionLabels: Record<string, string> = {
  introduced: "Betroffen ab", fixed: "Behoben in", last_affected: "Zuletzt betroffen", limit: "Grenze",
};

function catalogPath(input: Record<string, string>) {
  const query = new URLSearchParams(Object.entries(input).filter(([, value]) => value));
  return query.size ? `/sicherheit?${query}` : "/sicherheit";
}

export function SecurityTabs({ mirrors }: { mirrors: boolean }) {
  return <>
    <h1 className="mb-4 text-3xl font-semibold tracking-tight">CVE / OSV</h1>
    <nav aria-label="Sicherheitsbereich" className="mb-5 flex flex-wrap gap-5 border-b border-line">
      {([[false, "/sicherheit", "OSV-Katalog"], [true, "/sicherheit?view=mirrors", "Mirror-Paketprüfung"]] as const)
        .map(([mirror, href, label]) => <Link key={href} href={href} aria-current={mirror === mirrors ? "page" : undefined}
          className={`border-b-2 px-1 pb-2 text-sm font-medium ${mirror === mirrors ? "border-brand text-brand-strong" : "border-transparent text-muted hover:text-ink"}`}>{label}</Link>)}
    </nav>
  </>;
}

function PackageSearch({ data, input }: { data: SecurityCatalog; input: Record<string, string> }) {
  const router = useRouter();
  const [ecosystem, setEcosystem] = useState(input.ecosystem || data.catalogs[0]?.ecosystem || "");
  const [release, setRelease] = useState(input.release ?? "");
  const releases = data.catalogs.find(row => row.ecosystem === ecosystem)?.releases ?? [];
  return <form className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,2fr)_auto] md:items-end" onSubmit={event => {
    event.preventDefault();
    const name = new FormData(event.currentTarget).get("package");
    if (typeof name === "string" && name.trim()) router.push(catalogPath({ ecosystem, release, package: name.trim() }));
  }}>
    <Field label="Ökosystem">
      <select className={inputClass} value={ecosystem} onChange={event => { setEcosystem(event.target.value); setRelease(""); }} required>
        <option value="" disabled>Ökosystem wählen</option>
        {data.catalogs.map(row => <option key={row.ecosystem}>{row.ecosystem}</option>)}
      </select>
    </Field>
    <Field label="Release">
      <select className={inputClass} value={release} disabled={releases.length < 2} onChange={event => setRelease(event.target.value)}>
        <option value="">Alle Releases</option>
        {releases.map(value => <option key={value}>{value}</option>)}
      </select>
    </Field>
    <Field label="Paketname">
      <input className={inputClass} type="search" defaultValue={input.package} name="package" required maxLength={512}
        placeholder="z. B. org.apache.logging.log4j:log4j-core" />
    </Field>
    <button className={button}>Suchen</button>
  </form>;
}

function AdvisoryEntry({ entry }: { entry: CatalogAdvisory }) {
  return <li className="grid gap-2 px-5 py-4">
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <a className={`${textLink} break-all font-mono text-sm font-semibold`} href={`https://osv.dev/vulnerability/${encodeURIComponent(entry.id)}`}>{entry.id}</a>
      <span className="text-sm text-muted">{entry.release}</span>
      {entry.aliases?.length ? <span className="break-all font-mono text-xs text-muted">{entry.aliases.join(", ")}</span> : null}
    </div>
    {entry.synopsis && <p className="line-clamp-3 whitespace-pre-line break-words text-sm">{entry.synopsis}</p>}
    {entry.ranges.map((range, index) => <p key={index} className="break-all font-mono text-xs">
      <span className="font-sans text-muted">{range.type} </span>
      {range.events.flatMap(event => Object.entries(event).map(([key, value]) => `${versionLabels[key] ?? key} ${value}`)).join(" · ")}
    </p>)}
    {entry.versions.length > 0 && <details className="text-sm">
      <summary className="cursor-pointer text-brand-strong">Gemeldete Versionen ({entry.versions.length})</summary>
      <p className="mt-1 break-all font-mono text-xs">{entry.versions.join(", ")}</p>
    </details>}
    {entry.severity?.map(({type, score}, i) => <p key={i} className="break-all font-mono text-xs text-muted">{type} {score}</p>)}
  </li>;
}

export function CatalogView({ data, input, editable }: { data: SecurityCatalog; input: Record<string, string>; editable: boolean }) {
  const { catalogs, ecosystems, jobs, report } = data;
  const byEcosystem = new Map(catalogs.map(row => [row.ecosystem, row]));
  const byJob = new Map(jobs.map(job => [job.ecosystem, job]));
  const active = (state?: string) => state === "queued" || state === "running";
  const available = ecosystems.filter(value => !byEcosystem.has(value) && !byJob.has(value));
  const sources = [...new Set([...catalogs.map(row => row.ecosystem), ...jobs.map(job => job.ecosystem)])].sort();
  const pagePath = (page: number) => catalogPath({ ecosystem: input.ecosystem, package: input.package, release: input.release, page: String(page) });

  return <div className="grid gap-5">
    <AutoRefresh active={editable && jobs.some(job => active(job.state))} />
    <section className={`${card} p-5`}>
      <h2 className="mb-2 font-semibold">Advisories suchen</h2>
      <p className="mb-3 text-sm text-muted">Suche nach dem Paketnamen im lokalen OSV-Katalog. Betroffene Versionsbereiche und Fixes stammen aus den OSV-Advisories.</p>
      {catalogs.length ? <PackageSearch data={data} input={input} key={`${input.ecosystem}:${input.release}:${input.package}`} /> :
        <p className="text-sm text-muted">Importiere ein Ökosystem, um darin zu suchen.</p>}
    </section>
    {report && <section className={card}>
      <h2 className="border-b border-line px-5 py-4 font-semibold break-all">{report.package} <span className="text-sm font-normal text-muted">{input.release || input.ecosystem}</span></h2>
      {report.entries.length ? <ul className="divide-y divide-line">
        {report.entries.map((entry, index) => <AdvisoryEntry key={`${entry.release}-${entry.id}-${index}`} entry={entry} />)}
      </ul> : <p className="p-5 text-sm text-muted">Im importierten Katalog wurden für diese Suche keine Advisories gefunden.</p>}
      {(report.hasMore || report.page > 1) && <nav aria-label="Suchergebnisse" className="flex items-center gap-4 border-t border-line px-5 py-3 text-sm">
        {report.page > 1 && <Link className={textLink} href={pagePath(report.page - 1)}>Zurück</Link>}
        <span className="text-muted">Seite {report.page}</span>
        {report.hasMore && <Link className={textLink} href={pagePath(report.page + 1)}>Weiter</Link>}
      </nav>}
    </section>}
    <section className={card}>
      <div className="border-b border-line p-5">
        <h2 className="mb-2 font-semibold">OSV-Quellen</h2>
        <p className="mb-4 text-sm text-muted">Lade Advisories für Distributionen und Paketökosysteme wie Maven, Go oder npm direkt von OSV herunter. Ein Mirror ist dafür nicht erforderlich.</p>
        {editable && available.length > 0 && <div className="max-w-sm">
          <ActionForm action="osvCatalog" label="OSV-Daten herunterladen">
            <Field label="Ökosystem">
              <select className={inputClass} name="ecosystem" required defaultValue="">
                <option value="" disabled>Ökosystem wählen</option>
                {available.map(value => <option key={value}>{value}</option>)}
              </select>
            </Field>
          </ActionForm>
        </div>}
      </div>
      {sources.length ? <ul className="divide-y divide-line">
        {sources.map(value => {
          const catalog = byEcosystem.get(value);
          const job = byJob.get(value);
          return <li key={value} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
            <div>
              {catalog ? <Link className={`${textLink} font-medium`} href={catalogPath({ ecosystem: value })}>{value}</Link> :
                <p className="font-medium">{value}</p>}
              {catalog && <p className="mt-1 text-xs text-muted">{catalog.packageCount} Pakete · {new Date(catalog.importedAt).toLocaleString("de-DE", { timeZone: "Europe/Berlin" })}</p>}
              {job && <p className={`mt-1 text-xs ${job.state === "failed" ? "text-red-800" : "text-muted"}`}>
                {archiveLabels[job.state]}{job.message && ` · ${job.message}`}
              </p>}
            </div>
            {editable && !active(job?.state) && <ActionForm action="osvCatalog" fields={{ ecosystem: value }}
              label={catalog ? "Aktualisieren" : "Erneut versuchen"} />}
          </li>;
        })}
      </ul> : <p className="p-5 text-sm text-muted">Es wurden noch keine OSV-Quellen importiert.</p>}
    </section>
  </div>;
}
