import type { Metadata } from "next";
import { getLocale, getTranslations } from "next-intl/server";
import { defaultLocale, isLocale } from "../../i18n/config";
import { requestAdmin } from "../admin-api";
import { resolvePrincipal } from "../auth";
import { AdminFrame } from "../frame";
import { LoginForm } from "../login-form";
import { ViewError } from "../management-views";
import { InfrastructureView } from "./view";
import { demoInfrastructure } from "./demo";
import {
  enrichImportFindings, hierarchy, severities,
  type ImportDetails, type Infrastructure, type ScopeFinding, type Severity,
} from "./model";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("metadata");
  return { title: t("sections.infrastructure") };
}

const idPattern = /^[1-9][0-9]{0,18}$/;

export default async function InfrastructurePage({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const query = await searchParams;
  const tab = query.tab === "tree" || query.tab === "import" ? query.tab : "overview";
  const nodeId = typeof query.node === "string" && idPattern.test(query.node) ? query.node : undefined;
  const view = query.view === "impact" || query.view === "packages" || query.view === "vulnerabilities" || query.view === "manage"
    ? query.view : "tree";
  const selectedImport = typeof query.import === "string" && idPattern.test(query.import) ? query.import : undefined;
  const environment = typeof query.env === "string" ? query.env : undefined;
  const severity = typeof query.severity === "string" && severities.includes(query.severity as Severity)
    ? (query.severity as Severity) : undefined;
  const component = typeof query.component === "string" && query.component.length > 0 ? query.component : undefined;
  const display = query.display === "tree" ? "tree" : undefined;
  const treeMode = query.treeMode === "dependents" ? "dependents" : undefined;
  const selection = { tab, nodeId, view, environment, severity, component, display, treeMode } as const;

  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    const rawLocale = await getLocale();
    const locale = isLocale(rawLocale) ? rawLocale : defaultLocale;
    const demo = demoInfrastructure(locale);
    const id = selectedImport ?? demo.data.latest.find(item => item.nodeId === nodeId)?.id;
    const details = tab === "import" || view === "packages" ? demo.details.find(item => item.id === id) : undefined;
    let scopeFindings: ScopeFinding[] | undefined;
    if (tab === "tree" && view === "vulnerabilities") {
      const tree = hierarchy(demo.data.nodes);
      const active = nodeId ? tree.byId.get(nodeId) : undefined;
      const scopeIds = active ? new Set([active.id, ...tree.descend(active.id).map(node => node.id)]) : undefined;
      scopeFindings = demo.details
        .filter(item => !scopeIds || scopeIds.has(item.nodeId))
        .flatMap(enrichImportFindings);
    }
    return <AdminFrame section="infrastructure" demo>
      <InfrastructureView data={demo.data} selection={selection} details={details} scopeFindings={scopeFindings} editable={false} />
    </AdminFrame>;
  }

  const auth = await resolvePrincipal();
  if (auth.status === "unconfigured") return <LoginForm configured={false} />;
  if (auth.status === "unauthenticated") {
    return <LoginForm configured expired={auth.expired} allowAnonymousReturn={auth.anonymousEnabled} />;
  }
  const tErrors = await getTranslations("infrastructure.errors");
  if (auth.status === "unavailable") {
    return <AdminFrame section="infrastructure"><ViewError message={tErrors("loadFailed")} /></AdminFrame>;
  }
  const { principal, token } = auth;
  const canManage = principal.permissions.infrastructureManage;

  let data: Infrastructure & { username: string };
  try {
    const response = await requestAdmin("/infrastructure", undefined, token);
    if (response.status === 401) return <LoginForm configured expired />;
    if (!response.ok) throw new Error("Unsuccessful infrastructure request");
    data = await response.json();
  } catch {
    return <AdminFrame section="infrastructure" principal={principal}><ViewError message={tErrors("loadFailed")} /></AdminFrame>;
  }
  const detailsId = tab === "import" ? selectedImport
    : tab === "tree" && view === "packages" ? data.latest.find(item => item.nodeId === nodeId)?.id : undefined;
  let details: ImportDetails | undefined;
  let scopeFindings: ScopeFinding[] | undefined;
  let detailsError: string | undefined;
  if (detailsId) {
    try {
      const response = await requestAdmin(`/infrastructure/imports/${detailsId}`, undefined, token);
      if (response.status === 401) return <LoginForm configured expired />;
      if (!response.ok) throw new Error("Unsuccessful SBOM request");
      details = await response.json();
    } catch {
      detailsError = tErrors("importLoadFailed");
    }
  } else if (tab === "tree" && view === "vulnerabilities") {
    try {
      const response = await requestAdmin(
        "/infrastructure/findings",
        undefined,
        token,
        nodeId ? new URLSearchParams({ node: nodeId }) : undefined,
      );
      if (response.status === 401) return <LoginForm configured expired />;
      if (!response.ok) throw new Error("Unsuccessful findings request");
      const payload: { findings?: ScopeFinding[] } = await response.json();
      scopeFindings = payload.findings ?? [];
    } catch {
      detailsError = tErrors("findingsLoadFailed");
    }
  }
  return <AdminFrame section="infrastructure" principal={principal}>
    <InfrastructureView data={data} selection={selection} details={details} scopeFindings={scopeFindings} detailsError={detailsError} editable={canManage} />
  </AdminFrame>;
}
