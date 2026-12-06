import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";
import {
  componentIndex, enrichImportFindings, filterScopeFindings, groupAffectedPackages,
  groupVulnerabilities, outage, purlEcosystem, scanSummary, uniqueCves, vulnerabilitySource,
} from "../app/infrastructure/model.ts";

const service = (id, parentId = "system") => ({ id, parentId, kind: "service", environment: null, name: id });
const system = { id: "system", kind: "system", name: "System", parentId: "team", environment: "Produktion" };
const link = (sourceId, targetId, impact = "required", relationship = "calls") =>
  ({ id: `${sourceId}-${targetId}`, sourceId, targetId, impact, relationship });

test("simulates configured paths without repeating cycles or propagating through redundancy", () => {
  const edge = service("edge");
  const nodes = [edge, service("checkout"), service("catalog"), service("payments"), service("replica"), service("unknown"), service("indirect")];
  const links = [
    link("edge", "checkout", "required", "forwards_to"), link("edge", "catalog", "required", "forwards_to"),
    link("checkout", "payments"), link("payments", "edge", "required", "forwards_to"), link("checkout", "replica", "redundant"),
    link("catalog", "unknown", "unknown"), link("unknown", "indirect"),
  ];
  deepEqual(outage(edge, nodes, links).map(({ id, from, depth, possible }) => [id, from, depth, possible]), [
    ["checkout", "edge", 1, false], ["catalog", "edge", 1, false],
    ["payments", "checkout", 2, false], ["unknown", "catalog", 2, true],
    ["indirect", "unknown", 3, true],
  ]);
});

test("models failure of the host and reverse dependencies from failed components", () => {
  const nodes = [system, service("hosted"), service("dependent", "other")];
  const links = [link("dependent", "hosted", "required", "depends_on")];
  deepEqual(outage(system, nodes, links).map(({ id, depth }) => [id, depth]), [["hosted", 1], ["dependent", 2]]);
});

test("counts each CVE at its highest severity and keeps missing scans separate", () => {
  const items = uniqueCves([{ id: "cve-2099-0001", severity: "LOW" }, { id: "CVE-2099-0001", severity: "HIGH" }, { id: "GHSA-DEMO", severity: "CRITICAL" }]);
  deepEqual(items, [{ id: "CVE-2099-0001", severity: "HIGH" }]);
  const summary = scanSummary([system, service("hosted")], new Map());
  equal(summary.scanned, 0);
  equal(summary.total, 2);
});

test("uses explicit dependencies and roots without assigning a missing relation", () => {
  const components = ["root", "a", "b", "unlinked"].map(id =>
    ({ id, name: id, group: "", purl: "", version: "", kind: "package", paths: [] }));
  const index = componentIndex({ components, roots: ["root"], dependencies: [["root", "a"], ["a", "b"], ["b", "a"]] });
  equal(index.depth.get("b"), 2);
  equal(index.depth.get("unlinked"), undefined);
  deepEqual(index.ordered.map(({ id }) => id), ["root", "a", "b", "unlinked"]);
});

test("extracts PURL ecosystems and distinguishes CVE vs OSV identifiers", () => {
  equal(purlEcosystem("pkg:golang/golang.org/x/crypto@v0.28.0"), "golang");
  equal(purlEcosystem("pkg:NPM/tar@6.1.15"), "npm");
  equal(purlEcosystem(""), "");
  equal(vulnerabilitySource("CVE-2024-45337"), "CVE");
  equal(vulnerabilitySource("GHSA-7rjr-3q55-vv33"), "OSV");
});

test("enriches, filters, and groups scope findings by vulnerability and by package", () => {
  const detailsA = {
    id: "1", nodeId: "9", filename: "a.cdx.json", format: "CycloneDX", digest: "aa", artifact: "a:1",
    state: "scanned", message: null, packageCount: 2, fileCount: 1,
    createdAt: "2026-12-05T08:40:00Z", finishedAt: "2026-12-05T08:42:00Z",
    inventory: {
      roots: ["root"],
      dependencies: [["root", "crypto"]],
      components: [
        { id: "root", name: "a", group: "", version: "1", purl: "pkg:golang/a@1", kind: "artifact", paths: [] },
        { id: "crypto", name: "golang.org/x/crypto", group: "", version: "0.28.0", purl: "pkg:golang/golang.org/x/crypto@v0.28.0", kind: "package", paths: ["go.mod"] },
      ],
    },
    findings: [
      { id: "cve-2024-45337", severity: "CRITICAL", componentId: "crypto", package: "golang.org/x/crypto", version: "0.28.0", fixedVersion: "0.31.0", path: "", title: "SSH bypass" },
      { id: "GHSA-7rjr-3q55-vv33", severity: "HIGH", componentId: null, package: "legacy-lib", version: "1.0.0", fixedVersion: "", path: "/opt/legacy.jar", title: "Legacy issue" },
    ],
  };
  const detailsB = {
    id: "2", nodeId: "10", filename: "b.cdx.json", format: "CycloneDX", digest: "bb", artifact: "b:1",
    state: "scanned", message: null, packageCount: 2, fileCount: 1,
    createdAt: "2026-12-05T08:45:00Z", finishedAt: "2026-12-05T08:46:00Z",
    inventory: {
      roots: ["root"],
      dependencies: [["root", "mid"], ["mid", "crypto"]],
      components: [
        { id: "root", name: "b", group: "", version: "1", purl: "pkg:golang/b@1", kind: "artifact", paths: [] },
        { id: "mid", name: "mid", group: "", version: "1", purl: "pkg:golang/mid@1", kind: "package", paths: [] },
        { id: "crypto", name: "golang.org/x/crypto", group: "", version: "0.28.0", purl: "pkg:golang/golang.org/x/crypto@v0.28.0", kind: "package", paths: ["sub/go.mod"] },
      ],
    },
    findings: [
      { id: "CVE-2024-45337", severity: "HIGH", componentId: "crypto", package: "golang.org/x/crypto", version: "0.28.0", fixedVersion: "0.31.0", path: "", title: "" },
    ],
  };

  const enriched = [...enrichImportFindings(detailsA), ...enrichImportFindings(detailsB)];
  equal(enriched[0].relationship, "direct");
  equal(enriched[1].relationship, "unassigned");
  deepEqual(enriched[1].paths, ["/opt/legacy.jar"]);
  equal(enriched[2].relationship, "transitive");

  const nodeNames = new Map([["9", "checkout-api"], ["10", "catalog-api"]]);
  equal(filterScopeFindings(enriched, { severity: "CRITICAL" }, nodeNames).length, 1);
  equal(filterScopeFindings(enriched, { fixStatus: "unfixed" }, nodeNames).length, 1);
  equal(filterScopeFindings(enriched, { fixStatus: "fixed", ecosystem: "golang", source: "CVE" }, nodeNames).length, 2);
  equal(filterScopeFindings(enriched, { ecosystem: "__unknown__", source: "OSV" }, nodeNames).length, 1);
  equal(filterScopeFindings(enriched, { query: "catalog-api" }, nodeNames).length, 1);

  const byVuln = groupVulnerabilities(enriched);
  equal(byVuln.length, 2);
  equal(byVuln[0].id, "CVE-2024-45337");
  equal(byVuln[0].severity, "CRITICAL");
  deepEqual(byVuln[0].nodeIds, ["9", "10"]);
  deepEqual(byVuln[0].fixedVersions, ["0.31.0"]);

  const byPkg = groupAffectedPackages(enriched);
  equal(byPkg.length, 2);
  equal(byPkg[0].package, "golang.org/x/crypto");
  deepEqual(byPkg[0].nodeIds, ["9", "10"]);
  equal(byPkg[0].vulnerabilities.length, 1);
});
