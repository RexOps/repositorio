import { AlertCircle, Database, Folder, LoaderCircle, Plus, Shield } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { ActionForm, AutoRefresh, CopyValue, Field, inputClass, MirrorDownloadFields, MirrorFields, PackageCheck, SourceFields } from "./management-controls";
import type { Activity, MirrorOperation, Operation, Registry, Security } from "./management";
import { formatName, type Repository } from "./repositories";

const card = "min-w-0 rounded-lg border border-line bg-white";
const cell = "border-b border-line px-4 py-3";
const head = "bg-[#fafafa] text-left text-xs font-medium text-muted";
const number = new Intl.NumberFormat("de-DE");
const time = new Intl.DateTimeFormat("de-DE", { dateStyle: "short", timeStyle: "short", timeZone: "UTC" });
const statusNames: Record<Operation["state"], string> = {
  queued: "Wartet", running: "Läuft", cancelling: "Wird abgebrochen", cancelled: "Abgebrochen",
  succeeded: "Erfolgreich", failed: "Fehlgeschlagen", interrupted: "Unterbrochen",
};
const operationNames: Record<Operation["kind"], string> = {
  mirror: "Synchronisieren", snapshot: "Snapshot erstellen", delete_snapshot: "Snapshot entfernen",
  delete_mirror: "Mirror entfernen", storage: "Speicher messen", osv: "OSV importieren",
};
const mirrorPhases: Record<NonNullable<MirrorOperation["progress"]>["phase"], string> = {
  metadata: "Repository-Metadaten laden",
  planning: "Paketlisten und vorhandene Dateien prüfen",
  packages: "Pakete laden",
  images: "Installationsdateien laden",
  publishing: "Repository veröffentlichen",
};

function stamp(value: string) {
  return `${time.format(new Date(value))} UTC`;
}

function bytes(value: string | number) {
  const count = Number(value);
  if (count < 1024) return `${number.format(count)} B`;
  const exponent = Math.min(4, Math.floor(Math.log(count) / Math.log(1024)));
  const format = new Intl.NumberFormat("de-DE", { maximumFractionDigits: 1 });
  return `${format.format(count / (1024 ** exponent))} ${["B", "KiB", "MiB", "GiB", "TiB"][exponent]}`;
}

function Title({ children }: { children: ReactNode }) {
  return <h1 className="mb-5 text-[28px] leading-tight font-bold tracking-tight">{children}</h1>;
}

function Pill({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "green" | "red" | "amber" }) {
  return <span className={`inline-flex rounded-full px-2.5 py-1 text-xs font-medium ${{
    neutral: "bg-canvas text-muted", green: "bg-mint text-brand-strong", red: "bg-red-50 text-red-800", amber: "bg-amber-50 text-amber-900",
  }[tone]}`}>{children}</span>;
}

export function ViewError({ message }: { message: string }) {
  return <p role="alert" className={`${card} flex items-start gap-2 p-4 text-sm text-red-800`}><AlertCircle aria-hidden="true" size={18} />{message}</p>;
}

function Blank({ children }: { children: ReactNode }) {
  return <p className="p-5 text-sm text-muted">{children}</p>;
}

function isActive(state: Operation["state"]) {
  return state === "queued" || state === "running" || state === "cancelling";
}

function isResumable(state: Operation["state"]) {
  return state === "cancelled" || state === "failed" || state === "interrupted";
}

function JobStatus({ state }: { state: Operation["state"] }) {
  return <span aria-live="polite"><Pill tone={state === "succeeded" ? "green" : state === "failed" ? "red" : state === "cancelled" ? "neutral" : "amber"}>
    {(state === "running" || state === "cancelling") && <LoaderCircle aria-hidden="true" size={14} className="mr-1.5 motion-safe:animate-spin" />}
    {statusNames[state]}
  </Pill></span>;
}

function JobList({ jobs, refresh = true, mirrorDetails = false }: { jobs: Operation[]; refresh?: boolean; mirrorDetails?: boolean }) {
  return <section className={card}>
    <div className="border-b border-line px-5 py-4"><h2 className="font-semibold">Letzte Aufträge</h2></div>
    <AutoRefresh active={refresh && jobs.some(({ state }) => isActive(state))} />
    {jobs.length ? <ul>
      {jobs.slice(0, 12).map((job) => <li key={job.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-line px-5 py-3 last:border-b-0">
        <span className="min-w-36 text-sm font-medium">{operationNames[job.kind]}</span>
        <span className="flex-1 font-mono text-xs break-all">{job.repository}</span>
        <span className="text-xs text-muted">{stamp(job.createdAt)}</span>
        <JobStatus state={job.state} />
        {mirrorDetails && job.kind === "mirror" && <MirrorJobLink id={job.id} />}
        {job.message && <p className="w-full text-xs text-muted">{job.message}</p>}
      </li>)}
    </ul> : <Blank>Noch keine Aufträge erfasst.</Blank>}
  </section>;
}

function MirrorJobLink({ id }: { id: string }) {
  return <Link href={{ pathname: "/mirror", query: { job: id } }} prefetch={false}
    className="rounded-md border border-line px-3 py-2 text-sm font-medium text-brand-strong hover:bg-canvas">Details</Link>;
}

function MirrorJobs({ jobs, editable }: { jobs: Operation[]; editable: boolean }) {
  if (!jobs.length) return null;
  return <section className={`${card} mb-5`}>
    <h2 className="border-b border-line px-5 py-4 font-semibold">Synchronisierungen</h2>
    <ul className="max-h-80 divide-y divide-line overflow-auto">
      {jobs.map(({ id, repository, state, message }) => <li key={id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
        <Link href={{ pathname: "/mirror", query: { repository } }} className="flex-1 break-all font-mono text-sm text-brand-strong hover:underline">{repository}</Link>
        <JobStatus state={state} />
        <MirrorJobLink id={id} />
        {editable && (state === "queued" || state === "running") &&
          <ActionForm action="controlOperation" fields={{ id, command: "cancel" }} label="Abbrechen" danger />}
        {editable && isResumable(state) &&
          <ActionForm action="controlOperation" fields={{ id, command: "resume" }} label="Fortsetzen" />}
        {state === "failed" && message && <p className="w-full break-words text-sm text-red-800">{message}</p>}
      </li>)}
    </ul>
  </section>;
}

export function MirrorJobView({ job }: { job: MirrorOperation }) {
  const active = isActive(job.state);
  const { progress } = job;
  const remaining = progress?.remainingPackageBytes ?? null;
  const total = progress?.totalPackageBytes ?? null;
  const files = progress?.files ?? [];
  const planning = active && (!progress || progress.phase === "metadata" || progress.phase === "planning");
  const fileHeading = files.length > 1
    ? (active ? "Aktuelle Dateien" : "Zuletzt aktive Dateien")
    : (active ? "Aktuelle Datei" : "Zuletzt aktive Datei");

  return <>
    <AutoRefresh active={active} intervalMs={1500} />
    <Link href={{ pathname: "/mirror", query: { repository: job.repository } }}
      className="mb-4 inline-block text-sm text-brand-strong hover:underline">Zurück zu Mirror &amp; Snapshots</Link>
    <Title>Synchronisierungsdetails</Title>
    <section className={card}>
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line px-5 py-4">
        <div>
          <h2 className="break-all font-mono text-base font-semibold">{job.repository}</h2>
          <p className="mt-1 text-sm text-muted">Auftrag #{job.id} · {stamp(job.createdAt)}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <JobStatus state={job.state} />
          {(job.state === "queued" || job.state === "running") &&
            <ActionForm action="controlOperation" fields={{ id: job.id, command: "cancel" }} label="Abbrechen" danger />}
          {job.latest && isResumable(job.state) &&
            <ActionForm action="controlOperation" fields={{ id: job.id, command: "resume" }} label="Fortsetzen" />}
        </div>
      </div>
      <div className="space-y-5 px-5 py-4">
        {job.message && <p role={job.state === "failed" ? "alert" : undefined}
          className={`break-words text-sm ${job.state === "failed" ? "text-red-800" : "text-muted"}`}>{job.message}</p>}
        {active && progress && <p className="text-sm font-medium">{mirrorPhases[progress.phase]}</p>}
        <dl className="grid gap-4 sm:grid-cols-3">
          <div>
            <dt className="text-sm text-muted">In diesem Lauf geladen</dt>
            <dd className="mt-1 text-lg font-semibold tabular-nums">{progress ? bytes(progress.transferredBytes) : "—"}</dd>
          </div>
          <div>
            <dt className="text-sm text-muted">Noch zu laden (Pakete)</dt>
            <dd className="mt-1 text-lg font-semibold tabular-nums">{remaining === null ? (planning ? "Wird ermittelt" : "—") : bytes(remaining)}</dd>
          </div>
          <div>
            <dt className="text-sm text-muted">Geplante Paketdaten</dt>
            <dd className="mt-1 text-lg font-semibold tabular-nums">{total === null ? "—" : bytes(total)}</dd>
          </div>
        </dl>
        {total !== null && total > 0 && remaining !== null &&
          <progress aria-label="Fortschritt der Paketdownloads" className="block h-2 w-full accent-brand"
            max={total} value={Math.max(0, total - remaining)} />}
        <div className="border-t border-line pt-4">
          <h3 className="text-sm font-medium">{fileHeading}</h3>
          {files.length ? <ul className="mt-2 space-y-3">
            {files.map((file) => <li key={file.path}>
              <p className="break-all font-mono text-sm">{file.path}</p>
              <p className="mt-1 text-sm text-muted tabular-nums">{bytes(file.receivedBytes)}{file.totalBytes !== null && ` von ${bytes(file.totalBytes)}`}</p>
            </li>)}
          </ul> : <p className="mt-1 text-sm text-muted">{active ? "Gerade keine Übertragung." : "—"}</p>}
        </div>
      </div>
    </section>
  </>;
}

export function MirrorsView({ repositories, activity, active, editable }: {
  repositories: Repository[];
  activity: Activity;
  active?: string;
  editable: boolean;
}) {
  const selected = repositories.find((row) => row.name === active) ?? repositories[0];
  const syncs = (activity.mirrors ?? []).filter(({ state }) => isActive(state) || isResumable(state));
  const selectedSync = syncs.find(({ repository }) => repository === selected?.name);
  const hasActiveJobs = syncs.some(({ state }) => isActive(state)) || activity.recent.some(({ state }) => isActive(state));
  return <>
    <Title>Mirror &amp; Snapshots</Title>
    <AutoRefresh active={editable} intervalMs={hasActiveJobs ? 3500 : 10000} />
    <MirrorJobs jobs={syncs} editable={editable} />
    {editable && <details className={`${card} mb-5 px-5 py-4`}>
      <summary className="cursor-pointer rounded-sm text-sm font-semibold text-brand-strong"><Plus className="mr-1 inline" size={16} aria-hidden="true" /> Mirror hinzufügen</summary>
      <div className="mt-4 max-w-2xl"><ActionForm action="mirror" fields={{ sync: "1" }} label="Mirror anlegen und synchronisieren"><MirrorFields /></ActionForm></div>
    </details>}
    <div className="mb-6 grid items-start gap-5 lg:grid-cols-[minmax(12rem,1fr)_minmax(0,3fr)]">
      <section className={card}>
        <h2 className="border-b border-line px-5 py-4 font-semibold">Repositories</h2>
        {repositories.length ? <ul className="max-h-[34rem] overflow-auto">
          {repositories.map((repo) => <li key={repo.name}>
            <Link aria-current={repo.name === selected?.name ? "true" : undefined} href={{ pathname: "/mirror", query: { repository: repo.name } }}
              className={`block border-b border-line px-5 py-3 font-mono text-xs break-all ${repo.name === selected?.name ? "bg-mint" : "hover:bg-canvas"}`}>{repo.name}</Link>
          </li>)}
        </ul> : <Blank>Keine Repositories vorhanden.</Blank>}
      </section>
      {selected && <section className={card}>
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line px-5 py-4">
          <div>
            <h2 className="font-mono text-base font-semibold break-all">{selected.name}</h2>
            <p className="mt-1 text-sm text-muted">{formatName(selected.format)}{selected.sourceHost ? ` · ${selected.sourceHost}` : ""}</p>
          </div>
          {selectedSync && <JobStatus state={selectedSync.state} />}
          {editable && !selectedSync && selected.kind === "mirror" && ["Apt", "Yum", "OpenSuSE"].includes(selected.format) &&
            <ActionForm key={selected.name} action="operation" fields={{ repository: selected.name, kind: "mirror" }} label="Jetzt synchronisieren" />}
        </div>
        <div className="flex flex-wrap items-center gap-2 px-5 py-4">
          <Pill tone={selected.ready ? "green" : "amber"}>{selected.ready ? "head vorhanden" : "head fehlt"}</Pill>
          <span className="text-sm text-muted">Laufender Stand</span>
        </div>
        {editable && selected.download && <details key={selected.name} className="border-t border-line px-5 py-4">
          <summary className="cursor-pointer rounded-sm text-sm font-medium text-brand-strong">Download-Einstellungen</summary>
          <div className="mt-3">
            <p className="mb-3 text-sm text-muted">Änderungen gelten ab der nächsten Synchronisierung.</p>
            <ActionForm action="mirrorDownload" fields={{ repository: selected.name }} label="Speichern">
              <MirrorDownloadFields settings={selected.download} />
            </ActionForm>
          </div>
        </details>}
        <div className="border-t border-line px-5 py-4">
          <h3 className="font-semibold">Snapshots ({selected.snapshots.length})</h3>
          {editable && (selected.ready || selected.snapshots.length > 0) && <details key={selected.name} className="my-4 rounded-md border border-line px-4 py-3">
            <summary className="cursor-pointer rounded-sm text-sm font-medium text-brand-strong">Snapshot erstellen</summary>
            <div className="mt-3"><ActionForm action="operation" fields={{ repository: selected.name, kind: "snapshot" }} label="Snapshot erstellen">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Quelle"><select name="source" className={inputClass}>
                  {selected.ready && <option value="head">head · Laufender Stand</option>}
                  {selected.snapshots.map((tag) => <option key={tag}>{tag}</option>)}
                </select></Field>
                <Field label="Tag-Name"><input name="tag" required maxLength={256} placeholder="freigabe-12" className={inputClass} /></Field>
              </div>
            </ActionForm></div>
          </details>}
          {selected.snapshots.length ? <ul className="mt-2 divide-y divide-line">
            {selected.snapshots.map((tag) => <li key={tag} className="flex flex-wrap items-start justify-between gap-2 py-3 text-sm">
              <span className="font-mono break-all">{tag}</span>
              {editable && <details>
                <summary className="cursor-pointer rounded-sm text-red-800">Entfernen …</summary>
                <div className="mt-2"><ActionForm action="operation" fields={{ repository: selected.name, kind: "delete_snapshot", tag }} label="Snapshot entfernen" danger /></div>
              </details>}
            </li>)}
          </ul> : <p className="mt-2 text-sm text-muted">Keine Snapshots vorhanden.</p>}
        </div>
        {editable && selected.kind === "mirror" && <div className="border-t border-line px-5 py-4">
          <details key={selected.name}>
            <summary className="cursor-pointer rounded-sm text-red-800">Mirror entfernen …</summary>
            <div className="mt-3 max-w-xl">
              <p className="mb-3 text-sm text-muted">
                Entfernt die Konfiguration, den laufenden Stand und alle Snapshots. Der Vorgang kann nicht abgebrochen werden.
                {selectedSync && isActive(selectedSync.state) && " Brich die laufende Synchronisierung zuerst ab."}
              </p>
              <ActionForm action="operation" fields={{ repository: selected.name, kind: "delete_mirror" }} label="Mirror endgültig entfernen" danger />
            </div>
          </details>
        </div>}
      </section>}
    </div>
    <JobList refresh={false} mirrorDetails jobs={activity.recent.filter((job) => ["mirror", "snapshot", "delete_snapshot", "delete_mirror"].includes(job.kind))} />
  </>;
}

export function StatisticsView({ repositories, activity, editable }: {
  repositories: Repository[];
  activity: Activity;
  editable: boolean;
}) {
  const successful = activity.daily.reduce((sum, day) => sum + day.succeeded, 0);
  const failed = activity.daily.reduce((sum, day) => sum + day.failed, 0);
  const total = successful + failed;
  const maxDay = Math.max(1, ...activity.daily.map((day) => day.succeeded + day.failed));
  const storage = new Map(activity.storage.map((row) => [row.repository, row]));
  return <>
    <Title>Statistiken</Title>
    <dl className="mb-6 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      {([
        ["Repositories", number.format(repositories.length)],
        ["Lokale Stände", number.format(repositories.filter((repo) => repo.ready).length)],
        ["Snapshots", number.format(repositories.reduce((sum, repo) => sum + repo.snapshots.length, 0))],
        ["Erfolgreiche Mirror-Läufe · 30 Tage", total ? `${number.format((100 * successful) / total)} %` : "–"],
      ] as const).map(([label, count]) => <div key={label} className={`${card} p-4`}>
        <dt className="text-sm text-muted">{label}</dt><dd className="mt-2 text-2xl font-semibold tabular-nums">{count}</dd>
      </div>)}
    </dl>
    <section className={`${card} mb-6`}>
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
        <h2 className="font-semibold">Mirror-Läufe · letzte 30 Tage</h2>
        <div className="flex gap-2"><Pill tone="green">{successful} erfolgreich</Pill><Pill tone="red">{failed} fehlgeschlagen</Pill></div>
      </header>
      {total ? <ul className="grid gap-2 p-5">
        {activity.daily.map((day) => <li key={day.day} className="grid grid-cols-[7rem_minmax(0,1fr)_2rem] items-center gap-3 text-xs">
          <time dateTime={day.day} className="font-mono">{day.day}</time>
          <div aria-label={`${day.succeeded} erfolgreich, ${day.failed} fehlgeschlagen`} role="img" className="flex h-3 overflow-hidden rounded-sm bg-canvas">
            <span className="bg-brand" style={{width: `${100 * day.succeeded / maxDay}%`}} />
            <span className="bg-red-700" style={{width: `${100 * day.failed / maxDay}%`}} />
          </div>
          <span className="text-right font-mono">{day.succeeded + day.failed}</span>
        </li>)}
      </ul> : <Blank>Im Zeitraum wurden noch keine Mirror-Läufe abgeschlossen.</Blank>}
    </section>
    <section className={`${card} mb-6`}>
      <div className="border-b border-line px-5 py-4">
        <h2 className="flex items-center gap-2 font-semibold"><Database size={16} aria-hidden="true" /> Speicher nach Repository</h2>
        <p className="mt-1 text-sm text-muted">Belegte Blöcke von head und Snapshots. Gemeinsam genutzte Dateien zählen pro Repository einmal.</p>
      </div>
      {repositories.length ? <div className="overflow-x-auto"><table className="w-full min-w-[35rem] text-sm">
        <thead className={head}><tr><th className={cell}>Repository</th><th className={cell}>Speicher</th><th className={cell}>Gemessen am</th>{editable && <th className={cell}>Aktion</th>}</tr></thead>
        <tbody>
          {repositories.map((row) => {const measurement = storage.get(row.name); return <tr key={row.name}>
            <td className={`${cell} font-mono text-xs`}>{row.name}</td>
            <td className={cell}>{measurement ? bytes(measurement.bytes) : "–"}</td>
            <td className={cell}>{measurement ? stamp(measurement.measuredAt) : "–"}</td>
            {editable && <td className={cell}><ActionForm action="operation" fields={{ repository: row.name, kind: "storage" }} label="Speicher messen" /></td>}
          </tr>;})}
        </tbody>
      </table></div> : <Blank>Keine Repositories vorhanden.</Blank>}
    </section>
    <JobList jobs={activity.recent.filter((job) => job.kind === "mirror" || job.kind === "storage")} />
  </>;
}

export function RegistryView({ data, editable }: { data: Registry; editable: boolean }) {
  return <>
    <Title>Container-Registry</Title>
    {data.registries.length ? <>
      <nav aria-label="Registry auswählen" className={`${card} mb-5 flex flex-wrap gap-2 p-3`}>
        {data.registries.map((name) => <Link key={name} href={{ pathname: "/registry", query: { registry: name } }}
          aria-current={name === data.registry ? "true" : undefined}
          className={`rounded-md px-3 py-2 font-mono text-xs ${name === data.registry ? "bg-mint text-brand-strong" : "hover:bg-canvas"}`}>{name}</Link>)}
      </nav>
      <div className="grid items-start gap-5 lg:grid-cols-[minmax(12rem,1fr)_minmax(0,3fr)]">
        <section className={card}>
          <h2 className="flex items-center gap-2 border-b border-line px-5 py-4 font-semibold"><Folder size={16} aria-hidden="true" /> Images</h2>
          {data.images.length ? <ul className="max-h-[36rem] overflow-auto">
            {data.images.map((image) => <li key={image}><Link href={{ pathname: "/registry", query: { registry: data.registry, image } }}
              aria-current={data.image === image ? "true" : undefined}
              className={`block border-b border-line px-5 py-3 font-mono text-xs break-all ${data.image === image ? "bg-mint" : "hover:bg-canvas"}`}>{image}</Link></li>)}
          </ul> : <Blank>Diese Registry enthält noch keine Images.</Blank>}
        </section>
        {data.image && <section className={card}>
          <div className="border-b border-line px-5 py-4">
            <h2 className="font-mono font-semibold break-all">{data.image}</h2>
            <p className="mt-1 text-sm text-muted">{data.tags.length} Tags</p>
          </div>
          {data.tags.length ? <div className="overflow-x-auto"><table className="w-full text-sm">
            <thead className={head}><tr><th className={cell}>Tag</th><th className={cell}>Digest</th>{editable && <th className={cell}>Aktion</th>}</tr></thead>
            <tbody>{data.tags.map(({ tag, digest }) => <tr key={tag}>
              <td className={`${cell} min-w-24 font-mono text-xs break-all`}>{digest ? <Link
                href={{pathname: "/registry", query: {registry: data.registry, image: data.image, tag}}}
                className="inline-block max-w-full font-medium text-brand-strong underline underline-offset-2">{tag}</Link> : tag}</td>
              <td className={`${cell} font-mono text-xs break-all`}>{digest ?? "–"}</td>
              {editable && <td className={cell}>{digest && data.registry && data.image && <details>
                <summary className="cursor-pointer rounded-sm whitespace-nowrap text-red-800">Entfernen …</summary>
                <div className="mt-2"><ActionForm action="deleteTag" fields={{registry: data.registry, image: data.image, tag, digest}} label="Tag entfernen" danger /></div>
              </details>}</td>}
            </tr>)}</tbody>
          </table></div> : <Blank>Dieses Image hat keine Tags.</Blank>}
          {data.manifestError && <p className="px-5 py-3 text-sm text-muted">{data.manifestError}</p>}
          {data.manifest && <section className="p-5">
            <h3 className="mb-2 font-semibold">Manifest · {data.manifest.tag}</h3>
            <p className="mb-2 text-sm text-muted">{data.manifest.mediaType} · {bytes(String(data.manifest.bytes))}</p>
            <CopyValue value={data.manifest.digest} label="Digest kopieren" />
            {data.manifest.content !== null && <pre className="mt-3 max-h-80 overflow-auto rounded-md border border-line bg-canvas p-4 text-xs">
              {JSON.stringify(data.manifest.content, null, 2)}
            </pre>}
          </section>}
        </section>}
      </div>
    </> : <section className={card}><Blank>Keine Docker-Registry konfiguriert.</Blank></section>}
  </>;
}

const fixStatus: Record<string, string> = {
  fix_available: "Im Index verfügbar",
  fix_not_available: "Im gewählten Stand nicht enthalten",
  fix_not_published: "Kein Fix veröffentlicht",
  fix_availability_unknown: "Verfügbarkeit unbekannt",
};

export function SecurityView({ data, repositories, initial, activity, error, editable }: {
  data: Security;
  repositories: Repository[];
  initial: Record<string, string>;
  activity: Activity;
  error?: string;
  editable: boolean;
}) {
  const report = data.report;
  const packageRepos = repositories.filter((row) => data.sources.some((source) => source.repository === row.name));
  const updates = Object.entries(report?.updates ?? {}).flatMap(([version, rows]) =>
    rows.filter((row) => row.source !== "osv").map((row, index) => ({...row, id: row.advisory_name ?? `${version} · ${index + 1}`, available_version: version})),
  );
  const findings = [...report?.advisories ?? [], ...updates];
  return <>
    <Title>CVE / OSV</Title>
    <section className={`${card} mb-6 p-5`}>
      <h2 className="mb-4 flex items-center gap-2 font-semibold"><Shield size={17} aria-hidden="true" /> Paket prüfen</h2>
      {packageRepos.length && editable ? <PackageCheck repositories={packageRepos} initial={initial} /> :
        <p className="text-sm text-muted">Für Paketprüfungen wird ein APT- oder RPM-Repository benötigt.</p>}
      {error && <p role="alert" className="mt-3 text-sm text-red-800">{error}</p>}
    </section>
    {report && <section className={`${card} mb-6`}>
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-b border-line px-5 py-4">
        <h2 className="font-semibold">{report.package} <span className="font-mono text-sm text-muted">{report.version}</span></h2>
        <Pill tone={report.status === "affected" ? "red" : report.status === "no_known_issues" ? "green" : "amber"}>
          {report.status === "affected" ? "Betroffen" : report.status === "no_known_issues" ? "Keine bekannten Befunde" : "Status unbekannt"}
        </Pill>
      </div>
      {findings.length ? <ul className="divide-y divide-line">
        {findings.map((row, index) => <li key={`${row.id}-${index}`} className="p-5">
          <div className="flex flex-wrap items-center gap-2"><strong className="font-mono text-sm">{row.id}</strong>
            <Pill tone={row.fix_mirrored ? "green" : "neutral"}>{row.fix_mirrored ? "Fix lokal verfügbar"
              : row.status === "fix_available" && row.fix_mirrored === false ? "Im Index, Paketdatei fehlt"
                : fixStatus[row.status ?? ""] ?? "Update gemeldet"}</Pill>
          </div>
          {row.synopsis && <p className="mt-2 text-sm">{row.synopsis}</p>}
          {row.available_version ? <p className="mt-1 text-xs text-muted">Version {row.available_version}</p>
            : !!row.fixed_versions?.length && <p className="mt-1 text-xs text-muted">Behoben in {row.fixed_versions.join(", ")}</p>}
          {row.severity?.map(({type, score}, i) => <p key={i} className="mt-1 font-mono text-xs break-all text-muted">{type} {score}</p>)}
        </li>)}
      </ul> : <Blank>Für diese Abfrage wurden keine Befunde zurückgegeben.</Blank>}
    </section>}
    <section className={`${card} mb-6`}>
      <h2 className="border-b border-line px-5 py-4 font-semibold">Datenquellen</h2>
      {data.sources.length ? <ul className="divide-y divide-line">
        {data.sources.map((source) => <li key={source.repository} className="flex flex-wrap items-center gap-3 px-5 py-4">
          <div className="min-w-44 flex-1"><p className="font-mono text-sm break-all">{source.repository}</p>
            <p className="mt-1 text-xs text-muted">{source.mode === "osv" ? source.ecosystem : source.mode === "updateinfo" ? "RPM updateinfo" : "Keine OSV-Quelle konfiguriert"}</p>
          </div>
          {source.mode === "osv" && <>
            <Pill tone={source.importedAt ? "green" : "amber"}>{source.importedAt ? stamp(source.importedAt) : "Noch kein Import"}</Pill>
            {editable && <ActionForm action="operation" fields={{ repository: source.repository, kind: "osv" }} label="OSV aktualisieren" />}
          </>}
          {editable && <details className="w-full">
            <summary className="cursor-pointer rounded-sm text-sm text-brand-strong">Quelle bearbeiten</summary>
            <div className="mt-3 max-w-xl">
              <ActionForm action="securitySource" fields={{repository: source.repository}} label="Quelle speichern">
                <SourceFields format={source.format} configured={source.mode} ecosystem={source.ecosystem} />
              </ActionForm>
            </div>
          </details>}
        </li>)}
      </ul> : <Blank>Keine Paket-Repositories mit Sicherheitsmetadaten konfiguriert.</Blank>}
    </section>
    <JobList jobs={activity.recent.filter((job) => job.kind === "osv")} />
  </>;
}
