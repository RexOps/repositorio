import type { ImportDetails, Infrastructure, LatestImport } from "./model";

export function demoInfrastructure() {
  const nodes: Infrastructure["nodes"] = [
    { id: "1", kind: "group", parentId: null, name: "Team Commerce", environment: null },
    { id: "2", kind: "group", parentId: null, name: "Team Finanzen", environment: null },
    { id: "3", kind: "group", parentId: null, name: "Team Plattform", environment: null },
    { id: "4", kind: "system", parentId: "1", name: "edge-prod-01", environment: "Produktion" },
    { id: "5", kind: "system", parentId: "1", name: "shop-prod-01", environment: "Produktion" },
    { id: "6", kind: "system", parentId: "2", name: "payments-prod-01", environment: "Produktion" },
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
  const scan: LatestImport = {
    id: "1", nodeId: "9", filename: "checkout-api.cdx.json", format: "CycloneDX", artifact: "checkout-api:1.8.4",
    digest: "daf3a47fc6f49189cb52feca04e090bc8d542fc759559bb390923665ef68202a5",
    state: "scanned", message: null, createdAt: "2026-12-05T08:40:00Z", finishedAt: "2026-12-05T08:42:00Z",
    packageCount: 2, fileCount: 1, cves: [{ id: "CVE-2099-0001", severity: "CRITICAL" }],
  };
  const details: ImportDetails = {
    ...scan,
    inventory: {
      roots: ["root"],
      dependencies: [["root", "http"], ["http", "tls"]],
      components: [
        { id: "root", name: "checkout-api", group: "", version: "1.8.4", purl: "", kind: "artifact", paths: [] },
        { id: "http", name: "http-client-demo", group: "", version: "2.4.0", purl: "", kind: "package", paths: [] },
        { id: "tls", name: "tls-core-demo", group: "", version: "1.8.2", purl: "", kind: "package", paths: ["/app/vendor/tls-core-demo.jar"] },
        { id: "file", name: "/app/vendor/tls-core-demo.jar", group: "", version: "", purl: "", kind: "file", paths: ["/app/vendor/tls-core-demo.jar"] },
      ],
    },
    findings: [{ ...scan.cves[0], componentId: "tls", title: "Beispielbefund", package: "tls-core-demo", version: "1.8.2", fixedVersion: "1.8.3", path: "" }],
  };
  return { data: { nodes, links, latest: [scan], imports: [scan] }, details: [details] };
}
