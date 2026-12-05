import { adminOrigin, requestAdmin, sessionToken } from "../admin-api";
import { AdminFrame } from "../frame";
import { LoginForm } from "../login-form";
import { ViewError } from "../management-views";
import { InfrastructureView } from "./view";
import { demoInfrastructure } from "./demo";
import type { ImportDetails, Infrastructure } from "./model";

export const dynamic = "force-dynamic";
export const metadata = { title: "Infrastruktur · Repositorio" };
const idPattern = /^[1-9][0-9]{0,18}$/;

export default async function InfrastructurePage({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const query = await searchParams;
  const tab = query.tab === "tree" || query.tab === "import" ? query.tab : "overview";
  const nodeId = typeof query.node === "string" && idPattern.test(query.node) ? query.node : undefined;
  const view = query.view === "impact" || query.view === "packages" || query.view === "manage" ? query.view : "tree";
  const selectedImport = typeof query.import === "string" && idPattern.test(query.import) ? query.import : undefined;
  const environment = typeof query.env === "string" ? query.env : undefined;
  const selection = { tab, nodeId, view, environment } as const;

  if (!process.env.REPOSITORIO_API_URL && process.env.REPOSITORIO_DEMO === "1") {
    const demo = demoInfrastructure();
    const id = selectedImport ?? demo.data.latest.find(item => item.nodeId === nodeId)?.id;
    const details = tab === "import" || view === "packages" ? demo.details.find(item => item.id === id) : undefined;
    return <AdminFrame section="infrastruktur" demo><InfrastructureView data={demo.data} selection={selection} details={details} editable={false} /></AdminFrame>;
  }
  const configured = Boolean(adminOrigin());
  const token = await sessionToken();
  if (!configured || !token) return <LoginForm configured={configured} />;

  let data: Infrastructure & { username: string };
  try {
    const response = await requestAdmin("/infrastructure", undefined, token);
    if (response.status === 401) return <LoginForm configured expired />;
    if (!response.ok) throw new Error("Unsuccessful infrastructure request");
    data = await response.json();
  } catch {
    return <AdminFrame section="infrastruktur"><ViewError message="Die Infrastruktur konnte nicht geladen werden. Prüfe, ob die Datenbank mit --db-init aktualisiert wurde." /></AdminFrame>;
  }
  const detailsId = tab === "import" ? selectedImport
    : tab === "tree" && view === "packages" ? data.latest.find(item => item.nodeId === nodeId)?.id : undefined;
  let details: ImportDetails | undefined;
  let detailsError: string | undefined;
  if (detailsId) {
    try {
      const response = await requestAdmin(`/infrastructure/imports/${detailsId}`, undefined, token);
      if (response.status === 401) return <LoginForm configured expired />;
      if (!response.ok) throw new Error("Unsuccessful SBOM request");
      details = await response.json();
    } catch {
      detailsError = "Der ausgewählte SBOM-Import konnte nicht geladen werden.";
    }
  }
  return <AdminFrame section="infrastruktur" username={data.username}>
    <InfrastructureView data={data} selection={selection} details={details} detailsError={detailsError} editable />
  </AdminFrame>;
}
