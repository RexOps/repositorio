"use client";

import {
  AlertCircle, ArrowDown, ArrowUp, BarChart3, CheckCircle2, ChevronDown,
  ChevronRight, Container, Folder, Layers3, RefreshCw, Search, Shield,
} from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { LogoutButton } from "./login-form";
import { formatName, type Repository } from "./repositories";

const navigation = [
  { label: "Repositories", icon: Folder },
  { label: "Mirror & Snapshots", icon: Layers3 },
  { label: "Statistiken", icon: BarChart3 },
  { label: "Container-Registry", icon: Container },
  { label: "CVE / OSV", icon: Shield },
];

const selectClass = "h-10 w-full appearance-none rounded-md border border-line bg-white py-2 pl-3 pr-9 text-sm text-ink";
const surface = "rounded-lg border border-line bg-white";
const number = new Intl.NumberFormat("de-DE");

function Sidebar() {
  return (
    <aside className="bg-forest px-4 py-5 text-white lg:sticky lg:top-0 lg:h-screen">
      <a href="/admin" className="mb-6 flex w-fit items-center gap-3 rounded-sm px-1 lg:mb-8">
        <span className="grid size-10 place-items-center rounded-lg bg-brand">
          <Layers3 size={22} aria-hidden="true" />
        </span>
        <span>
          <span className="block text-lg leading-tight font-semibold tracking-tight">Repositorio</span>
          <span className="text-xs text-[#b8cdb8]">Administration</span>
        </span>
      </a>
      <nav aria-label="Administration" className="flex flex-wrap gap-1 lg:flex-col">
        {navigation.map(({ label, icon: Icon }, index) => {
          const item = "flex items-center gap-2.5 rounded-md px-2.5 py-2.5 text-sm";
          return index === 0 ? (
            <a key={label} href="/admin" aria-current="page" className={`${item} bg-[#24432a] font-medium`}>
              <Icon size={17} aria-hidden="true" /> {label}
            </a>
          ) : (
            <span key={label} aria-disabled="true" title="In Vorbereitung" className={`${item} text-[#b0c1b1]`}>
              <Icon size={17} aria-hidden="true" /> {label}
            </span>
          );
        })}
      </nav>
    </aside>
  );
}

function RepositoryStatus({ ready }: { ready: boolean }) {
  const Icon = ready ? CheckCircle2 : AlertCircle;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap ${ready ? "bg-mint text-[#245b2b]" : "bg-[#f6ede0] text-[#754a20]"}`}>
      <Icon aria-hidden="true" size={14} /> {ready ? "Vorhanden" : "Fehlt"}
    </span>
  );
}

function Detail({ repository }: { repository: Repository }) {
  const metadata = [
    ["Paketformat", formatName(repository.format)],
    ["Art", repository.kind === "mirror" ? "Mirror" : "Lokal"],
    ["Architektur", repository.architecture],
    ["Distribution", repository.distribution],
    ["Komponente", repository.component],
  ].filter(([, value]) => value);

  return (
    <section aria-labelledby="detail-title" className={`${surface} min-w-0 p-6`}>
      <h2 id="detail-title" className="text-base font-semibold">Repository-Details</h2>
      <p className="mt-1 font-mono text-sm break-all text-brand-strong">{repository.name}</p>
      <dl className="mt-5 grid grid-cols-2 gap-4 border-y border-line py-5 text-sm">
        {metadata.map(([label, value]) => (
          <div className="min-w-0" key={label}>
            <dt className="mb-1 text-xs text-muted">{label}</dt>
            <dd className="font-medium break-words">{value}</dd>
          </div>
        ))}
        {repository.sourceHost && (
          <div className="col-span-2">
            <dt className="mb-1 text-xs text-muted">Quellserver</dt>
            <dd className="font-medium wrap-anywhere">{repository.sourceHost}</dd>
          </div>
        )}
        <div className="col-span-2">
          <dt className="mb-1.5 text-xs text-muted">Lokaler Stand (head)</dt>
          <dd><RepositoryStatus ready={repository.ready} /></dd>
        </div>
      </dl>
      <h3 className="mt-5 text-sm font-semibold">Snapshots ({number.format(repository.snapshots.length)})</h3>
      {repository.snapshots.length > 0 ? (
        <ul className="mt-3 flex max-h-52 flex-wrap gap-2 overflow-y-auto" aria-label="Snapshot-Tags">
          {repository.snapshots.map((tag) => (
            <li key={tag} className="max-w-full rounded border border-line bg-canvas px-2 py-1 font-mono text-xs break-all">{tag}</li>
          ))}
        </ul>
      ) : <p className="mt-2 text-sm text-muted">Keine lokalen Snapshots vorhanden.</p>}
    </section>
  );
}

export function RepositoryOverview({ mode, repositories, username, error }: {
  mode: "demo" | "live" | "unavailable";
  repositories: Repository[];
  username?: string;
  error?: string;
}) {
  const router = useRouter();
  const [refreshing, startTransition] = useTransition();
  const [query, setQuery] = useState("");
  const [format, setFormat] = useState("");
  const [status, setStatus] = useState("");
  const [reverse, setReverse] = useState(false);
  const [selectedName, setSelectedName] = useState("");

  const readyCount = repositories.filter((repository) => repository.ready).length;
  const snapshotCount = repositories.reduce((total, repository) => total + repository.snapshots.length, 0);
  const formats = Array.from(new Set(repositories.map((repository) => repository.format))).sort();
  const term = query.trim().toLocaleLowerCase("de");
  const filtered = repositories.filter((repository) =>
    (!format || repository.format === format) &&
    (!status || repository.ready === (status === "ready")) &&
    [repository.name, repository.sourceHost, repository.architecture].some(
      (field) => field?.toLocaleLowerCase("de").includes(term),
    ),
  ).sort((a, b) => a.name.localeCompare(b.name, "de") * (reverse ? -1 : 1));
  const selected = filtered.find((repository) => repository.name === selectedName) ?? filtered[0];
  const SortIcon = reverse ? ArrowDown : ArrowUp;

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[224px_minmax(0,1fr)]">
      <Sidebar />
      <div className="min-w-0">
        <header className="flex min-h-15 flex-wrap items-center justify-between gap-3 border-b border-line bg-white px-5 py-3 lg:px-8">
          <div className="flex items-center gap-2 text-sm text-muted">
            <span>Repositorio</span><ChevronRight size={14} aria-hidden="true" /><span className="font-medium text-ink">Repositories</span>
          </div>
          {mode === "demo" && <span className="rounded-full bg-mint px-3 py-1 text-xs font-medium text-brand-strong">Beispieldaten</span>}
          {username && (
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-sm break-all text-muted">{username}</span>
              <LogoutButton />
            </div>
          )}
        </header>
        <main className="mx-auto max-w-[1600px] px-5 py-7 lg:px-8 lg:py-8">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
            <h1 className="text-[28px] leading-tight font-bold tracking-tight">Repositories</h1>
            {mode !== "demo" && (
              <button type="button" disabled={refreshing} onClick={() => startTransition(() => router.refresh())}
                className="inline-flex items-center gap-2 rounded-md bg-brand px-3.5 py-2.5 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70">
                <RefreshCw size={16} aria-hidden="true" className={refreshing ? "motion-safe:animate-spin" : ""} />
                {refreshing ? "Wird aktualisiert …" : "Aktualisieren"}
              </button>
            )}
          </div>

          {error ? (
            <section role="alert" className={`${surface} p-6`}>
              <h2 className="flex items-center gap-2 font-semibold"><AlertCircle size={18} aria-hidden="true" /> Repository-Übersicht nicht verfügbar</h2>
              <p className="mt-2 text-sm text-muted">{error}</p>
            </section>
          ) : (
            <>
              <dl className={`${surface} mb-6 grid grid-cols-2 gap-4 px-5 py-4 sm:grid-cols-4`}>
                {([
                  ["Repositories", repositories.length],
                  ["Lokal vorhanden", readyCount],
                  ["Ohne lokalen Stand", repositories.length - readyCount],
                  ["Snapshots", snapshotCount],
                ] as const).map(([label, count]) => (
                  <div key={label} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                    <dt className="text-sm text-muted">{label}</dt>
                    <dd className="font-mono text-base font-semibold tabular-nums">{number.format(count)}</dd>
                  </div>
                ))}
              </dl>

              <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_300px]">
                <section aria-label="Repository-Liste" className={`${surface} min-w-0 overflow-hidden`}>
                  <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-[minmax(0,1fr)_auto_auto]">
                    <label className="relative min-w-0">
                      <span className="sr-only">Repository suchen</span>
                      <Search aria-hidden="true" size={17} className="pointer-events-none absolute top-3 left-3 text-muted" />
                      <input type="search" value={query} onChange={(event) => setQuery(event.target.value)}
                        placeholder="Repository suchen …" className="h-10 w-full rounded-md border border-line pr-3 pl-9 text-sm placeholder:text-muted" />
                    </label>
                    <label className="relative">
                      <span className="sr-only">Paketformat</span>
                      <select value={format} onChange={(event) => setFormat(event.target.value)} className={selectClass}>
                        <option value="">Alle Formate</option>
                        {formats.filter(Boolean).map((value) => <option value={value} key={value}>{formatName(value)}</option>)}
                      </select>
                      <ChevronDown aria-hidden="true" size={16} className="pointer-events-none absolute top-3 right-3 text-muted" />
                    </label>
                    <label className="relative">
                      <span className="sr-only">Lokaler Stand</span>
                      <select value={status} onChange={(event) => setStatus(event.target.value)} className={selectClass}>
                        <option value="">Alle Status</option>
                        <option value="ready">Vorhanden</option>
                        <option value="missing">Fehlt</option>
                      </select>
                      <ChevronDown aria-hidden="true" size={16} className="pointer-events-none absolute top-3 right-3 text-muted" />
                    </label>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[36rem] border-collapse text-sm">
                      <caption className="sr-only">Konfigurierte Paket-Repositories</caption>
                      <thead className="bg-[#fafafa] text-left text-xs text-muted">
                        <tr>
                          <th scope="col" aria-sort={reverse ? "descending" : "ascending"} className="px-4 py-3 font-medium">
                            <button type="button" onClick={() => setReverse(!reverse)} className="inline-flex items-center gap-1.5 rounded-sm hover:text-brand-strong">
                              Name <SortIcon size={13} aria-hidden="true" />
                            </button>
                          </th>
                          <th scope="col" className="px-3 py-3 font-medium">Paketformat</th>
                          <th scope="col" className="px-3 py-3 font-medium">Architektur</th>
                          <th scope="col" className="px-3 py-3 font-medium whitespace-nowrap">Lokaler Stand</th>
                          <th scope="col" className="px-4 py-3 text-right font-medium">Snapshots</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filtered.map((repository) => (
                          <tr key={repository.name} className={`border-t border-line ${selected?.name === repository.name ? "bg-mint" : "hover:bg-canvas"}`}>
                            <td className="max-w-[19rem] px-4 py-3">
                              <button type="button" aria-pressed={selected?.name === repository.name} onClick={() => setSelectedName(repository.name)}
                                className="rounded-sm text-left font-mono text-[13px] break-all font-medium hover:text-brand-strong">
                                {repository.name}
                              </button>
                            </td>
                            <td className="px-3 py-3"><span className="rounded border border-line bg-white px-2 py-0.5 text-xs font-medium whitespace-nowrap">{formatName(repository.format)}</span></td>
                            <td className="px-3 py-3 font-mono text-xs text-muted">{repository.architecture ?? "–"}</td>
                            <td className="px-3 py-3"><RepositoryStatus ready={repository.ready} /></td>
                            <td className="px-4 py-3 text-right font-mono text-xs tabular-nums">{number.format(repository.snapshots.length)}</td>
                          </tr>
                        ))}
                        {filtered.length === 0 && (
                          <tr><td colSpan={5} className="px-4 py-9 text-center text-muted">
                            {repositories.length ? "Keine passenden Repositories gefunden." : "Keine Paket-Repositories konfiguriert."}
                          </td></tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                  <p aria-live="polite" className="border-t border-line px-4 py-3 text-xs text-muted">
                    {number.format(filtered.length)} von {number.format(repositories.length)} Repositories
                  </p>
                </section>
                {selected && <Detail repository={selected} />}
              </div>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
