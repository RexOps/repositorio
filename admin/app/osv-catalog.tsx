"use client";

import { useFormatter, useTranslations } from "next-intl";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { ActionForm, AutoRefresh, Field, inputClass } from "./management-controls";
import type { CatalogAdvisory, SecurityCatalog } from "./management";

const card = "rounded-lg border border-line bg-white";
const button = "w-fit rounded-md bg-brand px-3 py-2 text-sm font-medium text-white hover:bg-brand-strong disabled:opacity-70";
const textLink = "text-brand-strong hover:underline";

const versionEventKeys = new Set(["introduced", "fixed", "last_affected", "limit"]);

function catalogPath(input: Record<string, string>) {
  const query = new URLSearchParams(Object.entries(input).filter(([, value]) => value));
  return query.size ? `/security?${query}` : "/security";
}

export function SecurityTabs({ mirrors }: { mirrors: boolean }) {
  const t = useTranslations("security");
  return <>
    <h1 className="mb-4 text-3xl font-semibold tracking-tight">{t("title")}</h1>
    <nav aria-label={t("tabsAriaLabel")} className="mb-5 flex flex-wrap gap-5 border-b border-line">
      {([[false, "/security", t("tabs.catalog")], [true, "/security?view=mirrors", t("tabs.mirrors")]] as const)
        .map(([mirror, href, label]) => <Link key={href} href={href} aria-current={mirror === mirrors ? "page" : undefined}
          className={`border-b-2 px-1 pb-2 text-sm font-medium ${mirror === mirrors ? "border-brand text-brand-strong" : "border-transparent text-muted hover:text-ink"}`}>{label}</Link>)}
    </nav>
  </>;
}

function PackageSearch({ data, input }: { data: SecurityCatalog; input: Record<string, string> }) {
  const t = useTranslations("security.catalog");
  const router = useRouter();
  const [ecosystem, setEcosystem] = useState(input.ecosystem || data.catalogs[0]?.ecosystem || "");
  const [release, setRelease] = useState(input.release ?? "");
  const releases = data.catalogs.find(row => row.ecosystem === ecosystem)?.releases ?? [];
  return <form className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,2fr)_auto] md:items-end" onSubmit={event => {
    event.preventDefault();
    const name = new FormData(event.currentTarget).get("package");
    if (typeof name === "string" && name.trim()) router.push(catalogPath({ ecosystem, release, package: name.trim() }));
  }}>
    <Field label={t("ecosystem")}>
      <select className={inputClass} value={ecosystem} onChange={event => { setEcosystem(event.target.value); setRelease(""); }} required>
        <option value="" disabled>{t("chooseEcosystem")}</option>
        {data.catalogs.map(row => <option key={row.ecosystem}>{row.ecosystem}</option>)}
      </select>
    </Field>
    <Field label={t("release")}>
      <select className={inputClass} value={release} disabled={releases.length < 2} onChange={event => setRelease(event.target.value)}>
        <option value="">{t("allReleases")}</option>
        {releases.map(value => <option key={value}>{value}</option>)}
      </select>
    </Field>
    <Field label={t("packageName")}>
      <input className={inputClass} type="search" defaultValue={input.package} name="package" required maxLength={512}
        placeholder={t("packagePlaceholder")} />
    </Field>
    <button className={button}>{t("searchButton")}</button>
  </form>;
}

function AdvisoryEntry({ entry }: { entry: CatalogAdvisory }) {
  const t = useTranslations("security.catalog");
  const format = useFormatter();
  return <li className="grid gap-2 px-5 py-4">
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <a className={`${textLink} break-all font-mono text-sm font-semibold`} href={`https://osv.dev/vulnerability/${encodeURIComponent(entry.id)}`}>{entry.id}</a>
      <span className="text-sm text-muted">{entry.release}</span>
      {entry.aliases?.length ? <span className="break-all font-mono text-xs text-muted">{entry.aliases.join(", ")}</span> : null}
    </div>
    {entry.synopsis && <p className="line-clamp-3 whitespace-pre-line break-words text-sm">{entry.synopsis}</p>}
    {entry.ranges.map((range, index) => <p key={index} className="break-all font-mono text-xs">
      <span className="font-sans text-muted">{range.type} </span>
      {range.events.flatMap(event => Object.entries(event).map(([key, value]) => {
        const label = versionEventKeys.has(key)
          ? t(`versionEvents.${key as "introduced" | "fixed" | "last_affected" | "limit"}`)
          : key;
        return `${label} ${value}`;
      })).join(" · ")}
    </p>)}
    {entry.versions.length > 0 && <details className="text-sm">
      <summary className="cursor-pointer text-brand-strong">{t("reportedVersions", { count: format.number(entry.versions.length) })}</summary>
      <p className="mt-1 break-all font-mono text-xs">{entry.versions.join(", ")}</p>
    </details>}
    {entry.severity?.map(({ type, score }, i) => <p key={i} className="break-all font-mono text-xs text-muted">{type} {score}</p>)}
  </li>;
}

export function CatalogView({ data, input, editable }: { data: SecurityCatalog; input: Record<string, string>; editable: boolean }) {
  const t = useTranslations("security.catalog");
  const tCommon = useTranslations("common");
  const format = useFormatter();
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
      <h2 className="mb-2 font-semibold">{t("searchHeading")}</h2>
      <p className="mb-3 text-sm text-muted">{t("searchHint")}</p>
      {catalogs.length ? <PackageSearch data={data} input={input} key={`${input.ecosystem}:${input.release}:${input.package}`} /> :
        <p className="text-sm text-muted">{t("importHint")}</p>}
    </section>
    {report && <section className={card}>
      <h2 className="border-b border-line px-5 py-4 font-semibold break-all">{report.package} <span className="text-sm font-normal text-muted">{input.release || input.ecosystem}</span></h2>
      {report.entries.length ? <ul className="divide-y divide-line">
        {report.entries.map((entry, index) => <AdvisoryEntry key={`${entry.release}-${entry.id}-${index}`} entry={entry} />)}
      </ul> : <p className="p-5 text-sm text-muted">{t("noResults")}</p>}
      {(report.hasMore || report.page > 1) && <nav aria-label={t("resultsAriaLabel")} className="flex items-center gap-4 border-t border-line px-5 py-3 text-sm">
        {report.page > 1 && <Link className={textLink} href={pagePath(report.page - 1)}>{tCommon("previous")}</Link>}
        <span className="text-muted">{tCommon("page", { page: report.page })}</span>
        {report.hasMore && <Link className={textLink} href={pagePath(report.page + 1)}>{tCommon("next")}</Link>}
      </nav>}
    </section>}
    <section className={card}>
      <div className="border-b border-line p-5">
        <h2 className="mb-2 font-semibold">{t("sourcesHeading")}</h2>
        <p className="mb-4 text-sm text-muted">{t("sourcesHint")}</p>
        {editable && available.length > 0 && <div className="max-w-sm">
          <ActionForm action="osvCatalog" label={t("downloadButton")}>
            <Field label={t("ecosystem")}>
              <select className={inputClass} name="ecosystem" required defaultValue="">
                <option value="" disabled>{t("chooseEcosystem")}</option>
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
          const importedStamp = catalog
            ? tCommon("utcTimestamp", {
                timestamp: format.dateTime(new Date(catalog.importedAt), { dateStyle: "short", timeStyle: "short", timeZone: "UTC" }),
              })
            : null;
          return <li key={value} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
            <div>
              {catalog ? <Link className={`${textLink} font-medium`} href={catalogPath({ ecosystem: value })}>{value}</Link> :
                <p className="font-medium">{value}</p>}
              {catalog && importedStamp && (
                <p className="mt-1 text-xs text-muted">{t("packageCount", { count: catalog.packageCount })} · {importedStamp}</p>
              )}
              {job && <p className={`mt-1 text-xs ${job.state === "failed" ? "text-red-800" : "text-muted"}`}>
                {t(`archiveStates.${job.state}`)}{job.message && ` · ${job.message}`}
              </p>}
            </div>
            {editable && !active(job?.state) && <ActionForm action="osvCatalog" fields={{ ecosystem: value }}
              label={catalog ? t("refresh") : t("retry")} />}
          </li>;
        })}
      </ul> : <p className="p-5 text-sm text-muted">{t("noSources")}</p>}
    </section>
  </div>;
}
