"use client";

import {
  AlertCircle, ArrowDown, ArrowUp, CheckCircle2, ChevronDown, RefreshCw, Search,
} from "lucide-react";
import { useFormatter, useLocale, useTranslations } from "next-intl";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { formatName, type Repository } from "./repositories";

const selectClass = "h-10 w-full appearance-none rounded-md border border-line bg-white py-2 pl-3 pr-9 text-sm text-ink";
const surface = "rounded-lg border border-line bg-white";

function RepositoryStatus({ ready }: { ready: boolean }) {
  const t = useTranslations("repositories");
  const Icon = ready ? CheckCircle2 : AlertCircle;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap ${ready ? "bg-mint text-[#245b2b]" : "bg-[#f6ede0] text-[#754a20]"}`}>
      <Icon aria-hidden="true" size={14} /> {ready ? t("statusReady") : t("statusMissing")}
    </span>
  );
}

function Detail({ repository }: { repository: Repository }) {
  const t = useTranslations("repositories");
  const tCommon = useTranslations("common");
  const format = useFormatter();

  const metadata = [
    [t("columns.format"), formatName(repository.format, tCommon("unknown"))],
    [t("kind"), repository.kind === "mirror" ? t("kindMirror") : t("kindLocal")],
    [t("columns.architecture"), repository.architecture],
    [t("distribution"), repository.distribution],
    [t("component"), repository.component],
  ].filter(([, value]) => value);

  return (
    <section aria-labelledby="detail-title" className={`${surface} min-w-0 p-6`}>
      <h2 id="detail-title" className="text-base font-semibold">{t("detailTitle")}</h2>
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
            <dt className="mb-1 text-xs text-muted">{t("sourceHost")}</dt>
            <dd className="font-medium wrap-anywhere">{repository.sourceHost}</dd>
          </div>
        )}
        <div className="col-span-2">
          <dt className="mb-1.5 text-xs text-muted">{t("localStateHead")}</dt>
          <dd><RepositoryStatus ready={repository.ready} /></dd>
        </div>
      </dl>
      <h3 className="mt-5 text-sm font-semibold">{t("snapshotsHeading", { count: format.number(repository.snapshots.length) })}</h3>
      {repository.snapshots.length > 0 ? (
        <ul className="mt-3 flex max-h-52 flex-wrap gap-2 overflow-y-auto" aria-label={t("snapshotTagsAriaLabel")}>
          {repository.snapshots.map((tag) => (
            <li key={tag} className="max-w-full rounded border border-line bg-canvas px-2 py-1 font-mono text-xs break-all">{tag}</li>
          ))}
        </ul>
      ) : <p className="mt-2 text-sm text-muted">{t("noSnapshots")}</p>}
      <Link href={{ pathname: "/mirror", query: { repository: repository.name } }}
        className="mt-5 inline-block rounded-md border border-line px-3 py-2 text-sm font-medium text-brand-strong hover:bg-canvas">{t("manageRepository")}</Link>
    </section>
  );
}

export function RepositoryOverview({ mode, repositories, error }: {
  mode: "demo" | "live" | "unavailable";
  repositories: Repository[];
  error?: string;
}) {
  const t = useTranslations("repositories");
  const tCommon = useTranslations("common");
  const format = useFormatter();
  const locale = useLocale();
  const router = useRouter();
  const [refreshing, startTransition] = useTransition();
  const [query, setQuery] = useState("");
  const [repoFormat, setRepoFormat] = useState("");
  const [status, setStatus] = useState("");
  const [reverse, setReverse] = useState(false);
  const [selectedName, setSelectedName] = useState("");

  const readyCount = repositories.filter((repository) => repository.ready).length;
  const snapshotCount = repositories.reduce((total, repository) => total + repository.snapshots.length, 0);
  const formats = Array.from(new Set(repositories.map((repository) => repository.format))).sort();
  const term = query.trim().toLocaleLowerCase(locale);
  const filtered = repositories.filter((repository) =>
    (!repoFormat || repository.format === repoFormat) &&
    (!status || repository.ready === (status === "ready")) &&
    [repository.name, repository.sourceHost, repository.architecture].some(
      (field) => field?.toLocaleLowerCase(locale).includes(term),
    ),
  ).sort((a, b) => a.name.localeCompare(b.name, locale) * (reverse ? -1 : 1));
  const selected = filtered.find((repository) => repository.name === selectedName) ?? filtered[0];
  const SortIcon = reverse ? ArrowDown : ArrowUp;

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-[28px] leading-tight font-bold tracking-tight">{t("title")}</h1>
        {mode !== "demo" && (
          <button type="button" disabled={refreshing} onClick={() => startTransition(() => router.refresh())}
            className="inline-flex items-center gap-2 rounded-md bg-brand px-3.5 py-2.5 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70">
            <RefreshCw size={16} aria-hidden="true" className={refreshing ? "motion-safe:animate-spin" : ""} />
            {refreshing ? t("refreshing") : t("refresh")}
          </button>
        )}
      </div>

      {error ? (
        <section role="alert" className={`${surface} p-6`}>
          <h2 className="flex items-center gap-2 font-semibold"><AlertCircle size={18} aria-hidden="true" /> {t("unavailableTitle")}</h2>
          <p className="mt-2 text-sm text-muted">{error}</p>
        </section>
      ) : (
        <>
          <dl className={`${surface} mb-6 grid grid-cols-2 gap-4 px-5 py-4 sm:grid-cols-4`}>
            {([
              [t("stats.repositories"), repositories.length],
              [t("stats.ready"), readyCount],
              [t("stats.missing"), repositories.length - readyCount],
              [t("stats.snapshots"), snapshotCount],
            ] as const).map(([label, count]) => (
              <div key={label} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <dt className="text-sm text-muted">{label}</dt>
                <dd className="font-mono text-base font-semibold tabular-nums">{format.number(count)}</dd>
              </div>
            ))}
          </dl>

          <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_300px]">
            <section aria-label={t("listAriaLabel")} className={`${surface} min-w-0 overflow-hidden`}>
              <div className="grid gap-3 border-b border-line p-4 sm:grid-cols-[minmax(0,1fr)_auto_auto]">
                <label className="relative min-w-0">
                  <span className="sr-only">{t("searchLabel")}</span>
                  <Search aria-hidden="true" size={17} className="pointer-events-none absolute top-3 left-3 text-muted" />
                  <input type="search" value={query} onChange={(event) => setQuery(event.target.value)}
                    placeholder={t("searchPlaceholder")} className="h-10 w-full rounded-md border border-line pr-3 pl-9 text-sm placeholder:text-muted" />
                </label>
                <label className="relative">
                  <span className="sr-only">{t("formatLabel")}</span>
                  <select value={repoFormat} onChange={(event) => setRepoFormat(event.target.value)} className={selectClass}>
                    <option value="">{t("allFormats")}</option>
                    {formats.filter(Boolean).map((value) => <option value={value} key={value}>{formatName(value, tCommon("unknown"))}</option>)}
                  </select>
                  <ChevronDown aria-hidden="true" size={16} className="pointer-events-none absolute top-3 right-3 text-muted" />
                </label>
                <label className="relative">
                  <span className="sr-only">{t("statusLabel")}</span>
                  <select value={status} onChange={(event) => setStatus(event.target.value)} className={selectClass}>
                    <option value="">{t("allStatuses")}</option>
                    <option value="ready">{t("statusReady")}</option>
                    <option value="missing">{t("statusMissing")}</option>
                  </select>
                  <ChevronDown aria-hidden="true" size={16} className="pointer-events-none absolute top-3 right-3 text-muted" />
                </label>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full min-w-[36rem] border-collapse text-sm">
                  <caption className="sr-only">{t("tableCaption")}</caption>
                  <thead className="bg-[#fafafa] text-left text-xs text-muted">
                    <tr>
                      <th scope="col" aria-sort={reverse ? "descending" : "ascending"} className="px-4 py-3 font-medium">
                        <button type="button" onClick={() => setReverse(!reverse)} className="inline-flex items-center gap-1.5 rounded-sm hover:text-brand-strong">
                          {t("columns.name")} <SortIcon size={13} aria-hidden="true" />
                        </button>
                      </th>
                      <th scope="col" className="px-3 py-3 font-medium">{t("columns.format")}</th>
                      <th scope="col" className="px-3 py-3 font-medium">{t("columns.architecture")}</th>
                      <th scope="col" className="px-3 py-3 font-medium whitespace-nowrap">{t("columns.localState")}</th>
                      <th scope="col" className="px-4 py-3 text-right font-medium">{t("columns.snapshots")}</th>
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
                        <td className="px-3 py-3"><span className="rounded border border-line bg-white px-2 py-0.5 text-xs font-medium whitespace-nowrap">{formatName(repository.format, tCommon("unknown"))}</span></td>
                        <td className="px-3 py-3 font-mono text-xs text-muted">{repository.architecture ?? "–"}</td>
                        <td className="px-3 py-3"><RepositoryStatus ready={repository.ready} /></td>
                        <td className="px-4 py-3 text-right font-mono text-xs tabular-nums">{format.number(repository.snapshots.length)}</td>
                      </tr>
                    ))}
                    {filtered.length === 0 && (
                      <tr><td colSpan={5} className="px-4 py-9 text-center text-muted">
                        {repositories.length ? t("noMatches") : t("noneConfigured")}
                      </td></tr>
                    )}
                  </tbody>
                </table>
              </div>
              <p aria-live="polite" className="border-t border-line px-4 py-3 text-xs text-muted">
                {t("countOf", { filtered: format.number(filtered.length), total: format.number(repositories.length) })}
              </p>
            </section>
            {selected && <Detail repository={selected} />}
          </div>
        </>
      )}
    </>
  );
}
