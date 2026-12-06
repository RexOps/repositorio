import { notFound } from "next/navigation";
import Link from "next/link";
import { adminOrigin, sessionToken } from "../admin-api";
import { AdminFrame } from "../frame";
import { demoRepositories, getInventory } from "../inventory";
import { LoginForm } from "../login-form";
import { fetchSection, type Activity, type MirrorOperation, type Registry, type Security, type SecurityCatalog } from "../management";
import { MirrorJobView, MirrorsView, RegistryView, SecurityView, StatisticsView, ViewError } from "../management-views";
import { CatalogView, SecurityTabs } from "../osv-catalog";

export const dynamic = "force-dynamic";
const emptyActivity: Activity = { recent: [], mirrors: [], daily: [], storage: [] };
const emptyRegistry: Registry = { registries: [], registry: null, images: [], image: null, tags: [] };

export default async function ManagementPage({ params, searchParams }: {
  params: Promise<{ section: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { section } = await params;
  if (!["mirror", "statistiken", "registry", "sicherheit"].includes(section)) notFound();

  const input = Object.fromEntries(Object.entries(await searchParams).filter(
    (entry): entry is [string, string] => typeof entry[1] === "string",
  ));
  const demo = !process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1";
  const mirrorSecurity = input.view === "mirrors" || Boolean(input.repository);
  if (demo) {
    return <AdminFrame section={section} demo>
      {section === "mirror" && <MirrorsView repositories={demoRepositories} activity={emptyActivity} active={input.repository} editable={false} />}
      {section === "statistiken" && <StatisticsView repositories={demoRepositories} activity={emptyActivity} editable={false} />}
      {section === "registry" && <RegistryView data={emptyRegistry} editable={false} />}
      {section === "sicherheit" && <><SecurityTabs mirrors={mirrorSecurity} />
        {mirrorSecurity
          ? <SecurityView data={{sources: []}} repositories={demoRepositories} initial={input} activity={emptyActivity} editable={false} />
          : <CatalogView data={{ecosystems: [], catalogs: [], jobs: []}} input={input} editable={false} />}
      </>}
    </AdminFrame>;
  }

  const configured = Boolean(adminOrigin());
  const token = await sessionToken();
  if (!configured || !token) return <LoginForm configured={configured} />;

  const jobId = section === "mirror" ? input.job : undefined;
  if (jobId !== undefined && !/^[1-9][0-9]{0,18}$/.test(jobId)) notFound();
  // Read job state before its effects. A completed job must already be reflected in the view.
  const activity = section === "registry" || jobId || (section === "sicherheit" && !mirrorSecurity)
    ? null : await fetchSection<Activity>("/operations", token);
  const inventory = await getInventory(token);
  if (inventory.mode === "unauthorized") return <LoginForm configured expired />;
  if (inventory.mode === "unavailable") {
    return <AdminFrame section={section}><ViewError message={inventory.message} /></AdminFrame>;
  }

  if (jobId) {
    const job = await fetchSection<MirrorOperation>(`/operations/${jobId}`, token);
    return <AdminFrame section={section} username={inventory.username}>
      {"data" in job ? <MirrorJobView job={job.data} /> : <>
        <Link href="/mirror" className="mb-4 inline-block text-sm text-brand-strong hover:underline">Zurück zu Mirror &amp; Snapshots</Link>
        <ViewError message={job.error} />
      </>}
    </AdminFrame>;
  }

  const query = new URLSearchParams();
  if (section === "registry") {
    for (const key of ["registry", "image", "tag"]) if (input[key]) query.set(key, input[key]);
    const registry = await fetchSection<Registry>("/registry", token, query);
    return <AdminFrame section={section} username={inventory.username}>
      {"data" in registry ? <RegistryView data={registry.data} editable /> : <ViewError message={registry.error} />}
    </AdminFrame>;
  }

  if (section === "sicherheit") {
    if (!mirrorSecurity) {
      for (const key of ["ecosystem", "package", "release", "page"]) if (input[key]) query.set(key, input[key]);
      const catalog = await fetchSection<SecurityCatalog>("/security/catalog", token, query);
      return <AdminFrame section={section} username={inventory.username}>
        <SecurityTabs mirrors={false} />
        {"data" in catalog ? <CatalogView data={catalog.data} input={input} editable /> : <ViewError message={catalog.error} />}
      </AdminFrame>;
    }
    const sourceRequest = fetchSection<Security>("/security", token);
    if (input.repository) {
      for (const key of ["repository", "package", "version", "arch", "tag"]) if (input[key]) query.set(key, input[key]);
    }
    const [sources, report] = await Promise.all([
      sourceRequest,
      query.size ? fetchSection<Security>("/security", token, query) : Promise.resolve(null),
    ]);
    return <AdminFrame section={section} username={inventory.username}>
      <SecurityTabs mirrors />
      <SecurityView
        data={report && "data" in report ? report.data : "data" in sources ? sources.data : { sources: [] }}
        repositories={inventory.repositories}
        initial={input}
        activity={activity && "data" in activity ? activity.data : emptyActivity}
        error={report && "error" in report ? report.error : "error" in sources ? sources.error : activity && "error" in activity ? activity.error : undefined}
        editable
      />
    </AdminFrame>;
  }

  if (!activity || "error" in activity) return <AdminFrame section={section} username={inventory.username}><ViewError message={activity?.error ?? "Die Aufträge konnten nicht geladen werden."} /></AdminFrame>;
  return <AdminFrame section={section} username={inventory.username}>
    {section === "mirror"
      ? <MirrorsView repositories={inventory.repositories} activity={activity.data} active={input.repository} editable />
      : <StatisticsView repositories={inventory.repositories} activity={activity.data} editable />}
  </AdminFrame>;
}
