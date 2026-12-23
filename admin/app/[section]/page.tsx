import type { Metadata } from "next";
import Link from "next/link";
import { notFound, permanentRedirect } from "next/navigation";
import { getLocale, getTranslations } from "next-intl/server";
import { isLocale, defaultLocale } from "../../i18n/config";
import { resolvePrincipal } from "../auth";
import { AdminFrame } from "../frame";
import { getDemoRepositories, getInventory } from "../inventory";
import { LoginForm } from "../login-form";
import { fetchSection, type Activity, type MirrorOperation, type Registry, type Security, type SecurityCatalog } from "../management";
import { MirrorJobView, MirrorsView, RegistryView, SecurityView, StatisticsView, ViewError } from "../management-views";
import { CatalogView, SecurityTabs } from "../osv-catalog";

export const dynamic = "force-dynamic";

const canonicalSections = ["mirror", "statistics", "registry", "security"] as const;
type CanonicalSection = (typeof canonicalSections)[number];

const legacySectionRedirects: Record<string, CanonicalSection> = {
  statistiken: "statistics",
  sicherheit: "security",
};

function buildQueryString(params: Record<string, string | string[] | undefined>) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (typeof value === "string") query.set(key, value);
    else if (Array.isArray(value)) for (const item of value) query.append(key, item);
  }
  return query.toString();
}

export async function generateMetadata({ params }: { params: Promise<{ section: string }> }): Promise<Metadata> {
  const { section } = await params;
  const canonical = legacySectionRedirects[section] ?? section;
  if (!canonicalSections.includes(canonical as CanonicalSection)) return {};
  const t = await getTranslations("metadata");
  return { title: t(`sections.${canonical as CanonicalSection}`) };
}

export default async function ManagementPage({ params, searchParams }: {
  params: Promise<{ section: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { section } = await params;
  const resolvedSearchParams = await searchParams;

  if (Object.hasOwn(legacySectionRedirects, section)) {
    const target = `/${legacySectionRedirects[section]}`;
    const qs = buildQueryString(resolvedSearchParams);
    permanentRedirect(qs ? `${target}?${qs}` : target);
  }

  if (!canonicalSections.includes(section as CanonicalSection)) notFound();

  const input = Object.fromEntries(Object.entries(resolvedSearchParams).filter(
    (entry): entry is [string, string] => typeof entry[1] === "string",
  ));
  const rawLocale = await getLocale();
  const locale = isLocale(rawLocale) ? rawLocale : defaultLocale;
  const demo = !process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1";
  const mirrorSecurity = input.view === "mirrors" || Boolean(input.repository);
  if (demo) {
    const demoRepos = getDemoRepositories(locale);
    return <AdminFrame section={section} demo>
      {section === "mirror" && <MirrorsView repositories={demoRepos} activity={emptyActivity} active={input.repository} editable={false} />}
      {section === "statistics" && <StatisticsView repositories={demoRepos} activity={emptyActivity} editable={false} />}
      {section === "registry" && <RegistryView data={emptyRegistry} editable={false} />}
      {section === "security" && <><SecurityTabs mirrors={mirrorSecurity} />
        {mirrorSecurity
          ? <SecurityView data={{ sources: [] }} repositories={demoRepos} initial={input} activity={emptyActivity} editable={false} />
          : <CatalogView data={{ ecosystems: [], catalogs: [], jobs: [] }} input={input} editable={false} />}
      </>}
    </AdminFrame>;
  }

  const auth = await resolvePrincipal();
  if (auth.status === "unconfigured") return <LoginForm configured={false} />;
  if (auth.status === "unauthenticated") {
    return <LoginForm configured expired={auth.expired} allowAnonymousReturn={auth.anonymousEnabled} />;
  }
  if (auth.status === "unavailable") {
    const tErrors = await getTranslations("errors");
    return <AdminFrame section={section}><ViewError message={tErrors("adminApiUnavailable")} /></AdminFrame>;
  }

  const { principal, token } = auth;
  const canManage = section === "statistics"
    ? principal.permissions.statisticsManage
    : section === "registry"
      ? principal.permissions.registryManage
      : section === "security"
        ? principal.permissions.securityManage
        : principal.permissions.repositoriesManage;

  const jobId = section === "mirror" ? input.job : undefined;
  if (jobId !== undefined && !/^[1-9][0-9]{0,18}$/.test(jobId)) notFound();
  // Read job state before its effects. A completed job must already be reflected in the view.
  const activity = section === "registry" || jobId || (section === "security" && !mirrorSecurity)
    ? null : await fetchSection<Activity>("/operations", token);
  const inventory = await getInventory(token);
  if (inventory.mode === "unauthorized") return <LoginForm configured expired />;
  if (inventory.mode === "unavailable") {
    return <AdminFrame section={section} principal={principal}><ViewError message={inventory.message} /></AdminFrame>;
  }

  if (jobId) {
    const tMirrors = await getTranslations("mirrors");
    const job = await fetchSection<MirrorOperation>(`/operations/${jobId}`, token);
    return <AdminFrame section={section} principal={principal}>
      {"data" in job ? <MirrorJobView job={job.data} /> : <>
        <Link href="/mirror" className="mb-4 inline-block text-sm text-brand-strong hover:underline">{tMirrors("backToMirrors")}</Link>
        <ViewError message={job.error} />
      </>}
    </AdminFrame>;
  }

  const query = new URLSearchParams();
  if (section === "registry") {
    for (const key of ["registry", "image", "tag"]) if (input[key]) query.set(key, input[key]);
    const registry = await fetchSection<Registry>("/registry", token, query);
    return <AdminFrame section={section} principal={principal}>
      {"data" in registry ? <RegistryView data={registry.data} editable={canManage} /> : <ViewError message={registry.error} />}
    </AdminFrame>;
  }

  if (section === "security") {
    if (!mirrorSecurity) {
      for (const key of ["ecosystem", "package", "release", "page"]) if (input[key]) query.set(key, input[key]);
      const catalog = await fetchSection<SecurityCatalog>("/security/catalog", token, query);
      return <AdminFrame section={section} principal={principal}>
        <SecurityTabs mirrors={false} />
        {"data" in catalog ? <CatalogView data={catalog.data} input={input} editable={canManage} /> : <ViewError message={catalog.error} />}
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
    return <AdminFrame section={section} principal={principal}>
      <SecurityTabs mirrors />
      <SecurityView
        data={report && "data" in report ? report.data : "data" in sources ? sources.data : { sources: [] }}
        repositories={inventory.repositories}
        initial={input}
        activity={activity && "data" in activity ? activity.data : emptyActivity}
        error={report && "error" in report ? report.error : "error" in sources ? sources.error : activity && "error" in activity ? activity.error : undefined}
        editable={canManage}
      />
    </AdminFrame>;
  }

  const tErrors = await getTranslations("errors");
  if (!activity || "error" in activity) return <AdminFrame section={section} principal={principal}><ViewError message={activity?.error ?? tErrors("loadOperationsFailed")} /></AdminFrame>;
  return <AdminFrame section={section} principal={principal}>
    {section === "mirror"
      ? <MirrorsView repositories={inventory.repositories} activity={activity.data} active={input.repository} editable={canManage} />
      : <StatisticsView repositories={inventory.repositories} activity={activity.data} editable={canManage} />}
  </AdminFrame>;
}

const emptyActivity: Activity = { recent: [], mirrors: [], daily: [], storage: [] };
const emptyRegistry: Registry = { registries: [], registry: null, images: [], image: null, tags: [] };
