import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";
import { componentIndex, outage, scanSummary, uniqueCves } from "../app/infrastruktur/model.ts";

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
