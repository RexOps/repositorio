import { deepEqual, equal, ok } from "node:assert/strict";
import { test } from "node:test";
import {
  allReverseExpandableIds,
  ancestorIds,
  BATCH_NODE_PREFIX,
  buildDependencyTree,
  buildDependentsTree,
  computeOriginPaths,
  cvePathExpandedIds,
  defaultExpandedIds,
  defaultReverseExpandedIds,
  layoutPackageTree,
  MAX_ORIGIN_PATHS,
  preparePackageTree,
  TREE_BATCH_SIZE,
  UNLINKED_GROUP_ID,
  VIRTUAL_ROOT_ID,
} from "../app/infrastructure/package-tree-model.ts";

const pkg = (id, name = id, version = "1.0.0", extra = {}) => ({
  id,
  name,
  group: "",
  version,
  purl: extra.purl ?? `pkg:generic/${name}@${version}`,
  kind: extra.kind ?? "package",
  paths: extra.paths ?? [],
});

const finding = (id, componentId, severity = "HIGH") => ({
  id,
  severity,
  componentId,
  package: componentId,
  version: "1.0.0",
  fixedVersion: "1.0.1",
  path: "",
  title: `${id} issue`,
});

test("builds single-root tree, aggregates deduplicated subtree CVEs, and tracks descendants", () => {
  const inventory = {
    roots: ["app"],
    dependencies: [
      ["app", "poetry"],
      ["app", "gomod"],
      ["poetry", "pygments"],
      ["poetry", "requests"],
    ],
    components: [
      pkg("app", "repositorio-k8s", "1.0.0", { kind: "artifact", purl: "" }),
      pkg("poetry", "poetry.lock", "", { purl: "", paths: ["poetry.lock"] }),
      pkg("gomod", "go.mod", "", { purl: "", paths: ["go.mod"] }),
      pkg("pygments", "pygments", "1.6", { purl: "pkg:pypi/pygments@1.6" }),
      pkg("requests", "requests", "2.31.0", { purl: "pkg:pypi/requests@2.31.0" }),
    ],
  };
  const findings = [
    finding("cve-2015-8557", "pygments", "CRITICAL"),
    finding("CVE-2015-8557", "requests", "LOW"),
    finding("CVE-2021-20270", "pygments", "HIGH"),
  ];

  const prepared = preparePackageTree(inventory, findings, { rootName: "repositorio-k8s" });
  equal(prepared.rootId, "app");
  equal(prepared.totalPackageCount, 4);
  equal(prepared.manifestCount, 2);

  const root = prepared.nodes.get("app");
  equal(root.directChildCount, 2);
  equal(root.descendantCount, 4);
  equal(root.subtreeSeverity.total, 2);
  equal(root.subtreeSeverity.maxSeverity, "CRITICAL");

  const poetry = prepared.nodes.get("poetry");
  equal(poetry.isManifest, true);
  equal(poetry.directChildCount, 2);
  equal(poetry.descendantCount, 2);
  equal(poetry.subtreeSeverity.counts.CRITICAL, 1);
  equal(poetry.subtreeSeverity.counts.HIGH, 1);
});

test("creates virtual root for multi-root SBOM and handles flat or mixed unlinked packages", () => {
  const multiRoot = preparePackageTree(
    {
      roots: ["modA", "modB"],
      dependencies: [
        ["modA", "depA"],
        ["modB", "depB"],
      ],
      components: [
        pkg("modA", "go.mod", "", { purl: "" }),
        pkg("modB", "poetry.lock", "", { purl: "" }),
        pkg("depA", "dep-a"),
        pkg("depB", "dep-b"),
        pkg("orphan", "orphan-pkg"),
        pkg("readme", "README.md", "", { kind: "file", purl: "" }),
      ],
    },
    [],
    { rootName: "billing-service" },
  );

  equal(multiRoot.rootId, VIRTUAL_ROOT_ID);
  equal(multiRoot.nodes.get(VIRTUAL_ROOT_ID).name, "billing-service");
  deepEqual(multiRoot.nodes.get(VIRTUAL_ROOT_ID).children, ["modA", "modB", UNLINKED_GROUP_ID]);
  equal(multiRoot.nodes.get(UNLINKED_GROUP_ID).directChildCount, 1);
  equal(multiRoot.nodes.has("readme"), false);

  const flat = preparePackageTree(
    {
      roots: ["app"],
      dependencies: [],
      components: [
        pkg("app", "flat-app", "1.0", { kind: "artifact", purl: "" }),
        pkg("p1", "alpha"),
        pkg("p2", "beta"),
      ],
    },
    [],
  );
  equal(flat.hasEdges, false);
  deepEqual(flat.nodes.get("app").children, ["p1", "p2"]);
  equal(flat.nodes.has(UNLINKED_GROUP_ID), false);
});

test("prevents cycles and diamond duplicates with deterministic shortest-path parenting", () => {
  const prepared = preparePackageTree(
    {
      roots: ["root"],
      dependencies: [
        ["root", "a"],
        ["root", "b"],
        ["a", "shared"],
        ["b", "shared"],
        ["shared", "a"],
        ["shared", "root"],
      ],
      components: [pkg("root"), pkg("a"), pkg("b"), pkg("shared")],
    },
    [],
  );

  equal(prepared.nodes.get("shared").parentId, "a");
  equal(prepared.nodes.get("shared").depth, 2);

  const built = buildDependencyTree(prepared, {
    expandedIds: new Set(["root", "a", "b", "shared"]),
  });
  const ids = built.nodes.map(n => n.id);
  equal(new Set(ids).size, ids.length);
  deepEqual(ids, ["root", "a", "shared", "b"]);
});

test("supports collapse all, CVE-path expansion, ancestor lookup, and auto-expanding filters", () => {
  const prepared = preparePackageTree(
    {
      roots: ["root"],
      dependencies: [
        ["root", "safeBranch"],
        ["root", "vulnBranch"],
        ["safeBranch", "safeLeaf"],
        ["vulnBranch", "mid"],
        ["mid", "vulnLeaf"],
      ],
      components: [
        pkg("root", "svc", "1.0", { kind: "artifact", purl: "" }),
        pkg("safeBranch"),
        pkg("vulnBranch"),
        pkg("safeLeaf"),
        pkg("mid"),
        pkg("vulnLeaf", "pygments", "1.6"),
      ],
    },
    [finding("CVE-2024-0001", "vulnLeaf", "CRITICAL")],
  );

  deepEqual(ancestorIds(prepared, "vulnLeaf"), ["root", "vulnBranch", "mid"]);

  const cveExpanded = cvePathExpandedIds(prepared);
  equal(cveExpanded.has("root"), true);
  equal(cveExpanded.has("vulnBranch"), true);
  equal(cveExpanded.has("mid"), true);
  equal(cveExpanded.has("safeBranch"), false);

  const collapsed = buildDependencyTree(prepared, { expandedIds: new Set(["root"]) });
  deepEqual(
    collapsed.nodes.map(n => n.id),
    ["root", "safeBranch", "vulnBranch"],
  );

  const filtered = buildDependencyTree(prepared, {
    expandedIds: new Set(["root"]),
    filters: { query: "pygments", onlyWithCves: true },
  });
  deepEqual(
    filtered.nodes.map(n => n.id),
    ["root", "vulnBranch", "mid", "vulnLeaf"],
  );
  equal(filtered.matchedCount, 1);
});

test("applies breadth batching above 16 children while keeping pinned localized packages visible", () => {
  const deps = [];
  const comps = [pkg("root", "svc", "1.0", { kind: "artifact", purl: "" })];
  for (let i = 0; i < 45; i++) {
    const id = `child-${i}`;
    comps.push(pkg(id));
    deps.push(["root", id]);
  }
  const prepared = preparePackageTree({ roots: ["root"], dependencies: deps, components: comps }, []);

  const initial = buildDependencyTree(prepared, { expandedIds: new Set(["root"]) });
  const batchNode = initial.nodes.find(n => n.id === `${BATCH_NODE_PREFIX}root`);
  ok(batchNode);
  equal(batchNode.remainingCount, 45 - TREE_BATCH_SIZE);
  equal(initial.nodes.filter(n => n.kind === "component").length, TREE_BATCH_SIZE);

  const more = buildDependencyTree(prepared, {
    expandedIds: new Set(["root"]),
    batchLimits: new Map([["root", TREE_BATCH_SIZE * 2]]),
  });
  equal(more.nodes.find(n => n.id === `${BATCH_NODE_PREFIX}root`).remainingCount, 45 - TREE_BATCH_SIZE * 2);

  const pinned = buildDependencyTree(prepared, {
    expandedIds: new Set(["root"]),
    pinnedIds: new Set(["child-40"]),
  });
  ok(pinned.nodes.some(n => n.id === "child-40"));
  equal(pinned.nodes.find(n => n.id === `${BATCH_NODE_PREFIX}root`).remainingCount, 45 - TREE_BATCH_SIZE - 1);
});

test("builds reverse dependents tree with convergence root, roles, cycle safety, and origin paths", () => {
  const prepared = preparePackageTree(
    {
      roots: ["root"],
      dependencies: [
        ["root", "poetry"],
        ["root", "docsPoetry"],
        ["root", "rich"],
        ["poetry", "pygments"],
        ["docsPoetry", "sphinx"],
        ["sphinx", "pygments"],
        ["rich", "pygments"],
        ["extra1", "rich"],
        ["extra2", "rich"],
        ["pygments", "rich"], // cycle edge back to rich
      ],
      components: [
        pkg("root", "repositorio-k8s", "1.0", { kind: "artifact", purl: "" }),
        pkg("poetry", "poetry.lock", "", { purl: "" }),
        pkg("docsPoetry", "docs/poetry.lock", "", { purl: "" }),
        pkg("sphinx", "sphinx", "7.2.6"),
        pkg("rich", "rich", "13.0.0"),
        pkg("extra1"),
        pkg("extra2"),
        pkg("pygments", "pygments", "1.6"),
      ],
    },
    [finding("CVE-2015-8557", "pygments", "CRITICAL")],
  );

  const origin = computeOriginPaths(prepared, "pygments");
  equal(origin.directCallerCount, 3);
  equal(origin.totalFound, 5);
  ok(origin.paths.some(p => p.names.join(" -> ") === "pygments -> poetry.lock -> repositorio-k8s"));
  ok(origin.paths.some(p => p.names.join(" -> ") === "pygments -> sphinx -> docs/poetry.lock -> repositorio-k8s"));

  const revExpanded = defaultReverseExpandedIds(prepared, "pygments");
  const allRev = allReverseExpandableIds(prepared, "pygments");
  ok(allRev.has("poetry"));
  ok(allRev.has("sphinx"));

  const built = buildDependentsTree(prepared, "pygments", { expandedIds: revExpanded });
  const byId = new Map(built.nodes.map(n => [n.id, n]));
  equal(byId.get("pygments").role, "focus");
  equal(byId.get("poetry").role, "dependent_direct");
  equal(byId.get("sphinx").role, "dependent_direct");
  equal(byId.get("docsPoetry").role, "dependent_indirect");
  equal(byId.get("root").role, "root");
  ok(byId.get("root").depth > byId.get("docsPoetry").depth);

  // Truncation check for computeOriginPaths
  const capped = computeOriginPaths(prepared, "pygments", 2);
  equal(capped.paths.length, 2);
  equal(capped.truncated, true);
  equal(MAX_ORIGIN_PATHS, 20);
});

test("computes non-overlapping layered layout and scales to 10,000+ packages quickly", () => {
  const deps = [];
  const comps = [pkg("root", "mega-app", "1.0", { kind: "artifact", purl: "" })];
  for (let m = 0; m < 10; m++) {
    const manId = `manifest-${m}`;
    comps.push(pkg(manId, `pkg-${m}/go.mod`, "", { purl: "" }));
    deps.push(["root", manId]);
    for (let k = 0; k < 1000; k++) {
      const id = `p-${m}-${k}`;
      comps.push(pkg(id, `dep-${m}-${k}`));
      deps.push([manId, id]);
    }
  }

  const start = performance.now();
  const prepared = preparePackageTree({ roots: ["root"], dependencies: deps, components: comps }, [
    finding("CVE-2025-0001", "p-3-420", "CRITICAL"),
  ]);
  const defaults = defaultExpandedIds(prepared);
  const built = buildDependencyTree(prepared, { expandedIds: defaults });
  const positioned = layoutPackageTree(built.nodes, built.edges, "dependencies");
  const elapsed = performance.now() - start;

  equal(prepared.totalPackageCount, 10010);
  equal(defaults.size, 1); // Large SBOM keeps only root expanded initially
  equal(positioned.length, 11);
  ok(elapsed < 250, `Expected < 250ms, took ${elapsed.toFixed(1)}ms`);

  // Verify no horizontal overlap on same depth and strictly increasing Y by depth
  const byDepth = new Map();
  for (const node of positioned) {
    const row = byDepth.get(node.depth) ?? [];
    row.push(node);
    byDepth.set(node.depth, row);
  }
  const depths = [...byDepth.keys()].sort((a, b) => a - b);
  for (let i = 1; i < depths.length; i++) {
    ok(byDepth.get(depths[i])[0].y > byDepth.get(depths[i - 1])[0].y);
  }
  for (const row of byDepth.values()) {
    const sorted = [...row].sort((a, b) => a.x - b.x);
    for (let i = 1; i < sorted.length; i++) {
      ok(sorted[i].x >= sorted[i - 1].x + sorted[i - 1].width);
    }
  }
});
