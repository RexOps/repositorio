import type { Locale } from "../../i18n/config";
import type { ImportDetails, Infrastructure, LatestImport } from "./model";

export function demoInfrastructure(locale: Locale = "en") {
  const isDe = locale === "de";
  const prod = isDe ? "Produktion" : "Production";
  const nodes: Infrastructure["nodes"] = [
    { id: "1", kind: "group", parentId: null, name: "Team Commerce", environment: null },
    { id: "2", kind: "group", parentId: null, name: isDe ? "Team Finanzen" : "Team Finance", environment: null },
    { id: "3", kind: "group", parentId: null, name: isDe ? "Team Plattform" : "Team Platform", environment: null },
    { id: "4", kind: "system", parentId: "1", name: "edge-prod-01", environment: prod },
    { id: "5", kind: "system", parentId: "1", name: "shop-prod-01", environment: prod },
    { id: "6", kind: "system", parentId: "2", name: "payments-prod-01", environment: prod },
    { id: "7", kind: "system", parentId: "3", name: "monitoring-stage-01", environment: "Staging" },
    { id: "8", kind: "service", parentId: "4", name: "edge-lb", environment: null },
    { id: "9", kind: "service", parentId: "5", name: "checkout-api", environment: null },
    { id: "10", kind: "service", parentId: "5", name: "catalog-api", environment: null },
    { id: "11", kind: "service", parentId: "6", name: "payments-api", environment: null },
  ];
  const links: Infrastructure["links"] = [
    { id: "1", sourceId: "4", targetId: "5", relationship: "forwards_to", impact: "required" },
    { id: "2", sourceId: "5", targetId: "6", relationship: "calls", impact: "required" },
    { id: "3", sourceId: "8", targetId: "9", relationship: "forwards_to", impact: "required" },
    { id: "4", sourceId: "8", targetId: "10", relationship: "forwards_to", impact: "required" },
    { id: "5", sourceId: "9", targetId: "11", relationship: "calls", impact: "required" },
  ];
  const checkoutScan: LatestImport = {
    id: "1", nodeId: "9", filename: "checkout-api.cdx.json", format: "CycloneDX", artifact: "checkout-api:1.8.4",
    digest: "daf3a47fc6f49189cb52feca04e090bc8d542fc759559bb390923665ef68202a5",
    state: "scanned", message: null, createdAt: "2026-12-05T08:40:00Z", finishedAt: "2026-12-05T08:42:00Z",
    packageCount: 3, fileCount: 2,
    cves: [
      { id: "CVE-2024-45337", severity: "CRITICAL" },
      { id: "CVE-2024-28863", severity: "HIGH" },
    ],
  };
  const catalogScan: LatestImport = {
    id: "2", nodeId: "10", filename: "catalog-api.cdx.json", format: "CycloneDX", artifact: "catalog-api:2.1.0",
    digest: "7a90a41fc6f49189cb52feca04e090bc8d542fc759559bb390923665ef68991b",
    state: "scanned", message: null, createdAt: "2026-12-05T08:45:00Z", finishedAt: "2026-12-05T08:47:00Z",
    packageCount: 3, fileCount: 1,
    cves: [
      { id: "CVE-2024-45337", severity: "CRITICAL" },
      { id: "CVE-2024-47874", severity: "MEDIUM" },
    ],
  };
  const sshBypassTitle = isDe
    ? "Autorisierungs-Bypass in golang.org/x/crypto/ssh"
    : "Authorization bypass in golang.org/x/crypto/ssh";
  const checkoutDetails: ImportDetails = {
    ...checkoutScan,
    inventory: {
      roots: ["root"],
      dependencies: [["root", "crypto"], ["crypto", "tar"]],
      components: [
        { id: "root", name: "checkout-api", group: "", version: "1.8.4", purl: "pkg:golang/checkout-api@1.8.4", kind: "artifact", paths: [] },
        { id: "crypto", name: "golang.org/x/crypto", group: "", version: "0.28.0", purl: "pkg:golang/golang.org/x/crypto@v0.28.0", kind: "package", paths: ["go.mod"] },
        { id: "tar", name: "tar", group: "", version: "6.1.15", purl: "pkg:npm/tar@6.1.15", kind: "package", paths: ["frontend/package-lock.json"] },
      ],
    },
    findings: [
      { id: "CVE-2024-45337", severity: "CRITICAL", componentId: "crypto", title: sshBypassTitle, package: "golang.org/x/crypto", version: "0.28.0", fixedVersion: "0.31.0", path: "" },
      { id: "GHSA-7rjr-3q55-vv33", severity: "HIGH", componentId: "tar", title: "Denial of Service in node-tar", package: "tar", version: "6.1.15", fixedVersion: "6.2.1", path: "" },
      { id: "CVE-2024-28863", severity: "HIGH", componentId: "tar", title: isDe ? "Tiefe Archiv-Verschachtelung in node-tar" : "Deep archive nesting in node-tar", package: "tar", version: "6.1.15", fixedVersion: "6.2.1", path: "" },
    ],
  };
  const catalogDetails: ImportDetails = {
    ...catalogScan,
    inventory: {
      roots: ["root"],
      dependencies: [["root", "http"], ["http", "crypto"], ["http", "starlette"]],
      components: [
        { id: "root", name: "catalog-api", group: "", version: "2.1.0", purl: "pkg:golang/catalog-api@2.1.0", kind: "artifact", paths: [] },
        { id: "http", name: "http-client-demo", group: "", version: "2.4.0", purl: "pkg:golang/http-client-demo@2.4.0", kind: "package", paths: [] },
        { id: "crypto", name: "golang.org/x/crypto", group: "", version: "0.28.0", purl: "pkg:golang/golang.org/x/crypto@v0.28.0", kind: "package", paths: ["services/catalog/go.mod"] },
        { id: "starlette", name: "starlette", group: "", version: "0.37.2", purl: "pkg:pypi/starlette@0.37.2", kind: "package", paths: ["requirements.txt"] },
      ],
    },
    findings: [
      { id: "CVE-2024-45337", severity: "CRITICAL", componentId: "crypto", title: sshBypassTitle, package: "golang.org/x/crypto", version: "0.28.0", fixedVersion: "0.31.0", path: "" },
      { id: "CVE-2024-47874", severity: "MEDIUM", componentId: "starlette", title: isDe ? "Ungesicherte Paketverarbeitung in Starlette" : "Insecure multipart handling in Starlette", package: "starlette", version: "0.37.2", fixedVersion: "", path: "" },
    ],
  };
  return { data: { nodes, links, latest: [checkoutScan, catalogScan], imports: [catalogScan, checkoutScan] }, details: [checkoutDetails, catalogDetails] };
}
