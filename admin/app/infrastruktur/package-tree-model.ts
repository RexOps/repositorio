import type { Component, Finding, Inventory, Severity } from "./model";

export const VIRTUAL_ROOT_ID = "__pkg_tree_root__";
export const UNLINKED_GROUP_ID = "__pkg_tree_unlinked__";
export const BATCH_NODE_PREFIX = "__pkg_tree_batch__:";

export const TREE_BATCH_SIZE = 16;
export const SMART_ROUTING_NODE_LIMIT = 80;
export const MAX_ORIGIN_PATHS = 20;

export const CARD_WIDTH = 236;
export const CARD_HEIGHT = 112;
export const BATCH_CARD_HEIGHT = 64;
export const CARD_GAP_X = 24;
export const ROW_GAP_Y = 64;

const SEVERITY_ORDER: readonly Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const MANIFEST_PATTERN = /(?:^|\/)(?:go\.mod|go\.sum|poetry\.lock|pyproject\.toml|requirements[^/]*\.txt|Pipfile\.lock|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|package\.json|pom\.xml|build\.gradle(?:\.kts)?|Cargo\.lock|Gemfile\.lock|composer\.lock|cpanfile)$/i;

export type PackageTreeMode = "dependencies" | "dependents";

export type PackageTreeFilters = {
  query?: string;
  severity?: Severity | "";
  onlyWithCves?: boolean;
};

export type PackageTreeNodeKind = "root" | "component" | "group" | "batch";

export type PackageTreeNodeRole =
  | "root"
  | "direct"
  | "transitive"
  | "focus"
  | "dependent_direct"
  | "dependent_indirect"
  | "unlinked"
  | "batch";

export type SeveritySummary = {
  total: number;
  maxSeverity: Severity | null;
  counts: Partial<Record<Severity, number>>;
};

export type PreparedTreeNode = {
  id: string;
  kind: "root" | "component" | "group";
  name: string;
  version: string;
  purl: string;
  paths: string[];
  component?: Component;
  parentId: string | null;
  depth: number;
  children: string[];
  directChildCount: number;
  descendantCount: number;
  ownFindings: Finding[];
  ownSeverity: SeveritySummary;
  subtreeSeverity: SeveritySummary;
  isManifest: boolean;
};

export type PreparedPackageTree = {
  rootId: string;
  totalPackageCount: number;
  manifestCount: number;
  nodes: Map<string, PreparedTreeNode>;
  outgoing: Map<string, string[]>;
  incoming: Map<string, string[]>;
  componentsById: Map<string, Component>;
  findingsByComponent: Map<string, Finding[]>;
  realRootIds: string[];
  hasEdges: boolean;
  unlinkedCount: number;
};

export type VisibleTreeNode = {
  id: string;
  kind: PackageTreeNodeKind;
  role: PackageTreeNodeRole;
  depth: number;
  name: string;
  version: string;
  purl: string;
  subtitle: string;
  componentId?: string;
  isManifest: boolean;
  ownSeverity: SeveritySummary;
  subtreeSeverity: SeveritySummary;
  directChildCount: number;
  descendantCount: number;
  expanded: boolean;
  hasChildren: boolean;
  isCollapsedBranch?: boolean;
  expandLabel?: string;
  viaName?: string;
  summaryText?: string;
  parentId?: string;
  remainingCount?: number;
  matchedFilter?: boolean;
  onCvePath?: boolean;
};

export type VisibleTreeEdge = {
  id: string;
  source: string;
  target: string;
  kind: "direct" | "transitive" | "dependent" | "batch";
  dashed: boolean;
  highlighted?: boolean;
};

export type OriginPath = {
  ids: string[];
  names: string[];
};

export type OriginPathSummary = {
  paths: OriginPath[];
  totalFound: number;
  truncated: boolean;
  directCallerCount: number;
  maxDepth: number;
};

export type PositionedNode = VisibleTreeNode & {
  x: number;
  y: number;
  width: number;
  height: number;
};

function emptySeveritySummary(): SeveritySummary {
  return { total: 0, maxSeverity: null, counts: {} };
}

function canonicalVulnKey(id: string): string {
  const trimmed = id.trim();
  return /^CVE-\d{4}-\d{4,}$/i.test(trimmed) ? trimmed.toUpperCase() : trimmed;
}

function worstSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_ORDER.indexOf(a) <= SEVERITY_ORDER.indexOf(b) ? a : b;
}

function summarizeVulnMap(vulns: Map<string, Severity>): SeveritySummary {
  if (!vulns.size) return emptySeveritySummary();
  const counts: Partial<Record<Severity, number>> = {};
  let maxSeverity: Severity | null = null;
  for (const severity of vulns.values()) {
    counts[severity] = (counts[severity] ?? 0) + 1;
    maxSeverity = maxSeverity ? worstSeverity(maxSeverity, severity) : severity;
  }
  return { total: vulns.size, maxSeverity, counts };
}

function collectVulns(findings: readonly Finding[]): Map<string, Severity> {
  const vulns = new Map<string, Severity>();
  for (const item of findings) {
    const key = canonicalVulnKey(item.id);
    if (!key) continue;
    const prev = vulns.get(key);
    vulns.set(key, prev ? worstSeverity(prev, item.severity) : item.severity);
  }
  return vulns;
}

function isManifestComponent(comp: Component, depth: number, hasChildren: boolean): boolean {
  if (MANIFEST_PATTERN.test(comp.name)) return true;
  if (comp.paths.some(path => MANIFEST_PATTERN.test(path)) && depth === 1 && hasChildren && !comp.purl) return true;
  return depth === 1 && hasChildren && !comp.purl && comp.kind !== "artifact";
}

function formatManifestSubtitle(comp?: Component): string {
  if (!comp) return "";
  if (comp.paths.length > 0) return comp.paths[0];
  if (comp.purl) return comp.purl;
  return comp.version;
}

export function preparePackageTree(
  inventory: Inventory,
  findings: readonly Finding[],
  options?: { rootName?: string; artifact?: string; filename?: string },
): PreparedPackageTree {
  const componentsById = new Map<string, Component>();
  for (const item of inventory.components) {
    if (!componentsById.has(item.id)) componentsById.set(item.id, item);
  }

  const findingsByComponent = new Map<string, Finding[]>();
  for (const finding of findings) {
    if (!finding.componentId || !componentsById.has(finding.componentId)) continue;
    const list = findingsByComponent.get(finding.componentId) ?? [];
    list.push(finding);
    findingsByComponent.set(finding.componentId, list);
  }

  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();
  const seenEdges = new Set<string>();
  let hasEdges = false;

  for (const [from, to] of inventory.dependencies) {
    if (from === to || !componentsById.has(from) || !componentsById.has(to)) continue;
    const key = `${from}\0${to}`;
    if (seenEdges.has(key)) continue;
    seenEdges.add(key);
    hasEdges = true;

    const out = outgoing.get(from) ?? [];
    out.push(to);
    outgoing.set(from, out);

    const inc = incoming.get(to) ?? [];
    inc.push(from);
    incoming.set(to, inc);
  }

  const realRootIds: string[] = [];
  const seenRoots = new Set<string>();
  for (const id of inventory.roots) {
    if (componentsById.has(id) && !seenRoots.has(id)) {
      seenRoots.add(id);
      realRootIds.push(id);
    }
  }

  const useVirtualRoot = realRootIds.length !== 1;
  const rootId = useVirtualRoot ? VIRTUAL_ROOT_ID : realRootIds[0];
  const nodes = new Map<string, PreparedTreeNode>();

  if (useVirtualRoot) {
    const label = options?.rootName?.trim() || options?.artifact?.trim() || options?.filename?.trim() || "Projekt";
    nodes.set(VIRTUAL_ROOT_ID, {
      id: VIRTUAL_ROOT_ID,
      kind: "root",
      name: label,
      version: "",
      purl: "",
      paths: [],
      parentId: null,
      depth: 0,
      children: [],
      directChildCount: 0,
      descendantCount: 0,
      ownFindings: [],
      ownSeverity: emptySeveritySummary(),
      subtreeSeverity: emptySeveritySummary(),
      isManifest: false,
    });
  } else {
    const rootComp = componentsById.get(rootId)!;
    const ownFindings = findingsByComponent.get(rootId) ?? [];
    const displayName =
      options?.rootName?.trim() && (rootComp.kind === "artifact" || !rootComp.name || rootComp.name === ".")
        ? options.rootName.trim()
        : rootComp.name;
    nodes.set(rootId, {
      id: rootId,
      kind: "root",
      name: displayName,
      version: rootComp.version,
      purl: rootComp.purl,
      paths: rootComp.paths,
      component: rootComp,
      parentId: null,
      depth: 0,
      children: [],
      directChildCount: 0,
      descendantCount: 0,
      ownFindings,
      ownSeverity: summarizeVulnMap(collectVulns(ownFindings)),
      subtreeSeverity: emptySeveritySummary(),
      isManifest: false,
    });
  }

  const queue: string[] = [];
  if (useVirtualRoot) {
    for (const rId of realRootIds) {
      const comp = componentsById.get(rId)!;
      const ownFindings = findingsByComponent.get(rId) ?? [];
      nodes.set(rId, {
        id: rId,
        kind: "component",
        name: comp.name,
        version: comp.version,
        purl: comp.purl,
        paths: comp.paths,
        component: comp,
        parentId: VIRTUAL_ROOT_ID,
        depth: 1,
        children: [],
        directChildCount: 0,
        descendantCount: 0,
        ownFindings,
        ownSeverity: summarizeVulnMap(collectVulns(ownFindings)),
        subtreeSeverity: emptySeveritySummary(),
        isManifest: isManifestComponent(comp, 1, (outgoing.get(rId)?.length ?? 0) > 0),
      });
      nodes.get(VIRTUAL_ROOT_ID)!.children.push(rId);
      queue.push(rId);
    }
  } else {
    queue.push(rootId);
  }

  for (let i = 0; i < queue.length; i++) {
    const currentId = queue[i];
    const current = nodes.get(currentId)!;
    for (const childId of outgoing.get(currentId) ?? []) {
      if (nodes.has(childId)) continue;
      const comp = componentsById.get(childId);
      if (!comp) continue;
      const ownFindings = findingsByComponent.get(childId) ?? [];
      const depth = current.depth + 1;
      nodes.set(childId, {
        id: childId,
        kind: "component",
        name: comp.name,
        version: comp.version,
        purl: comp.purl,
        paths: comp.paths,
        component: comp,
        parentId: currentId,
        depth,
        children: [],
        directChildCount: 0,
        descendantCount: 0,
        ownFindings,
        ownSeverity: summarizeVulnMap(collectVulns(ownFindings)),
        subtreeSeverity: emptySeveritySummary(),
        isManifest: isManifestComponent(comp, depth, (outgoing.get(childId)?.length ?? 0) > 0),
      });
      current.children.push(childId);
      queue.push(childId);
    }
  }

  const unlinked: Component[] = [];
  for (const comp of inventory.components) {
    if (comp.kind === "file" || nodes.has(comp.id)) continue;
    unlinked.push(comp);
  }

  if (unlinked.length > 0) {
    const parentForUnlinked = hasEdges ? UNLINKED_GROUP_ID : rootId;
    if (hasEdges) {
      nodes.set(UNLINKED_GROUP_ID, {
        id: UNLINKED_GROUP_ID,
        kind: "group",
        name: "Ohne Abhängigkeitszuordnung",
        version: "",
        purl: "",
        paths: [],
        parentId: rootId,
        depth: 1,
        children: [],
        directChildCount: 0,
        descendantCount: 0,
        ownFindings: [],
        ownSeverity: emptySeveritySummary(),
        subtreeSeverity: emptySeveritySummary(),
        isManifest: false,
      });
      nodes.get(rootId)!.children.push(UNLINKED_GROUP_ID);
    }
    const childDepth = hasEdges ? 2 : 1;
    for (const comp of unlinked) {
      const ownFindings = findingsByComponent.get(comp.id) ?? [];
      nodes.set(comp.id, {
        id: comp.id,
        kind: "component",
        name: comp.name,
        version: comp.version,
        purl: comp.purl,
        paths: comp.paths,
        component: comp,
        parentId: parentForUnlinked,
        depth: childDepth,
        children: [],
        directChildCount: 0,
        descendantCount: 0,
        ownFindings,
        ownSeverity: summarizeVulnMap(collectVulns(ownFindings)),
        subtreeSeverity: emptySeveritySummary(),
        isManifest: false,
      });
      nodes.get(parentForUnlinked)!.children.push(comp.id);
    }
  }

  // Post-order traversal to compute descendant counts and deduplicated subtree severities.
  const postOrder: string[] = [];
  const stack: Array<{ id: string; visited: boolean }> = [{ id: rootId, visited: false }];
  const seenWalk = new Set<string>();
  while (stack.length) {
    const item = stack.pop()!;
    const node = nodes.get(item.id);
    if (!node) continue;
    if (item.visited) {
      postOrder.push(item.id);
      continue;
    }
    if (seenWalk.has(item.id)) continue;
    seenWalk.add(item.id);
    stack.push({ id: item.id, visited: true });
    for (let i = node.children.length - 1; i >= 0; i--) {
      stack.push({ id: node.children[i], visited: false });
    }
  }

  const subtreeVulnCache = new Map<string, Map<string, Severity>>();
  for (const id of postOrder) {
    const node = nodes.get(id)!;
    const vulns = collectVulns(node.ownFindings);
    let descendants = 0;
    for (const childId of node.children) {
      const child = nodes.get(childId);
      if (!child) continue;
      descendants += 1 + child.descendantCount;
      const childVulns = subtreeVulnCache.get(childId);
      if (childVulns) {
        for (const [vKey, sev] of childVulns) {
          const prev = vulns.get(vKey);
          vulns.set(vKey, prev ? worstSeverity(prev, sev) : sev);
        }
      }
    }
    node.directChildCount = node.children.length;
    node.descendantCount = descendants;
    node.subtreeSeverity = summarizeVulnMap(vulns);
    subtreeVulnCache.set(id, vulns);
  }

  let totalPackageCount = 0;
  let manifestCount = 0;
  for (const comp of componentsById.values()) {
    if (comp.kind === "package") totalPackageCount++;
  }
  for (const node of nodes.values()) {
    if (node.isManifest) manifestCount++;
  }

  return {
    rootId,
    totalPackageCount,
    manifestCount,
    nodes,
    outgoing,
    incoming,
    componentsById,
    findingsByComponent,
    realRootIds,
    hasEdges,
    unlinkedCount: unlinked.length,
  };
}

export function ancestorIds(prepared: PreparedPackageTree, nodeId: string): string[] {
  const result: string[] = [];
  const seen = new Set<string>([nodeId]);
  let current = prepared.nodes.get(nodeId);
  while (current?.parentId) {
    if (seen.has(current.parentId)) break;
    seen.add(current.parentId);
    result.push(current.parentId);
    current = prepared.nodes.get(current.parentId);
  }
  return result.reverse();
}

export function defaultExpandedIds(prepared: PreparedPackageTree): Set<string> {
  const expanded = new Set<string>([prepared.rootId]);
  if (prepared.totalPackageCount <= 100) {
    const rootNode = prepared.nodes.get(prepared.rootId);
    let count = 0;
    for (const childId of rootNode?.children ?? []) {
      const child = prepared.nodes.get(childId);
      if (!child || child.kind === "group" || child.directChildCount === 0) continue;
      expanded.add(childId);
      count++;
      if (count >= TREE_BATCH_SIZE) break;
    }
  }
  return expanded;
}

export function cvePathExpandedIds(prepared: PreparedPackageTree): Set<string> {
  const expanded = new Set<string>([prepared.rootId]);
  for (const node of prepared.nodes.values()) {
    if (node.ownSeverity.total > 0) {
      for (const ancId of ancestorIds(prepared, node.id)) {
        expanded.add(ancId);
      }
    }
  }
  return expanded;
}

function nodeMatchesFilters(node: PreparedTreeNode, filters: PackageTreeFilters): boolean {
  if (node.kind === "group" || node.id === VIRTUAL_ROOT_ID) return false;
  const q = (filters.query ?? "").trim().toLocaleLowerCase();
  if (filters.onlyWithCves && node.ownSeverity.total === 0) return false;
  if (filters.severity && !node.ownFindings.some(finding => finding.severity === filters.severity)) return false;
  if (q) {
    const findingIds = node.ownFindings.map(item => item.id).join(" ");
    const haystack = `${node.name} ${node.version} ${node.purl} ${node.paths.join(" ")} ${findingIds}`.toLocaleLowerCase();
    if (!haystack.includes(q)) return false;
  }
  return true;
}

export function buildDependencyTree(
  prepared: PreparedPackageTree,
  options: {
    expandedIds: ReadonlySet<string>;
    filters?: PackageTreeFilters;
    batchLimits?: ReadonlyMap<string, number>;
    pinnedIds?: ReadonlySet<string>;
  },
): { nodes: VisibleTreeNode[]; edges: VisibleTreeEdge[]; matchedCount: number; filterActive: boolean } {
  const filters = options.filters ?? {};
  const filterActive = Boolean((filters.query ?? "").trim() || filters.severity || filters.onlyWithCves);
  const matchedIds = new Set<string>();
  const allowedIds = new Set<string>();
  const effectiveExpanded = new Set<string>(options.expandedIds);

  if (filterActive) {
    allowedIds.add(prepared.rootId);
    for (const node of prepared.nodes.values()) {
      if (nodeMatchesFilters(node, filters)) {
        matchedIds.add(node.id);
        allowedIds.add(node.id);
        for (const ancId of ancestorIds(prepared, node.id)) {
          allowedIds.add(ancId);
          effectiveExpanded.add(ancId);
        }
      }
    }
  }

  const visibleNodes: VisibleTreeNode[] = [];
  const visibleEdges: VisibleTreeEdge[] = [];

  if (filterActive && matchedIds.size === 0) {
    return { nodes: [], edges: [], matchedCount: 0, filterActive: true };
  }

  const filteredDescendantCounts = new Map<string, number>();
  function countAllowedDescendants(nodeId: string): number {
    if (!filterActive) return prepared.nodes.get(nodeId)?.descendantCount ?? 0;
    if (filteredDescendantCounts.has(nodeId)) return filteredDescendantCounts.get(nodeId)!;
    const node = prepared.nodes.get(nodeId);
    if (!node) return 0;
    let total = 0;
    for (const childId of node.children) {
      if (!allowedIds.has(childId)) continue;
      total += 1 + countAllowedDescendants(childId);
    }
    filteredDescendantCounts.set(nodeId, total);
    return total;
  }

  function visit(nodeId: string) {
    const prep = prepared.nodes.get(nodeId);
    if (!prep) return;
    if (filterActive && !allowedIds.has(nodeId)) return;

    const eligibleChildren = filterActive
      ? prep.children.filter(childId => allowedIds.has(childId))
      : prep.children;

    const hasChildren = eligibleChildren.length > 0;
    const expanded = hasChildren && effectiveExpanded.has(nodeId);
    const descendantCount = countAllowedDescendants(nodeId);

    const role: PackageTreeNodeRole =
      nodeId === prepared.rootId
        ? "root"
        : prep.kind === "group"
        ? "unlinked"
        : prep.parentId === UNLINKED_GROUP_ID
        ? "unlinked"
        : prep.depth === 1
        ? "direct"
        : "transitive";

    const subtitle =
      role === "root"
        ? `${prepared.totalPackageCount.toLocaleString("de-DE")} Pakete · ${
            prepared.manifestCount > 0 ? `${prepared.manifestCount} Manifeste` : `${prep.directChildCount} direkte`
          }`
        : prep.kind === "group"
        ? `${prep.directChildCount} Pakete ohne Pfad zum Root`
        : formatManifestSubtitle(prep.component);

    const expandLabel = hasChildren
      ? expanded
        ? `▾ ${eligibleChildren.length}`
        : `▸ + ${descendantCount} ${descendantCount === 1 ? "Paket" : "Pakete"}`
      : undefined;

    visibleNodes.push({
      id: prep.id,
      kind: prep.kind,
      role,
      depth: prep.depth,
      name: prep.name,
      version: prep.version,
      purl: prep.purl,
      subtitle,
      componentId: prep.component?.id,
      isManifest: prep.isManifest,
      ownSeverity: prep.ownSeverity,
      subtreeSeverity: prep.subtreeSeverity,
      directChildCount: eligibleChildren.length,
      descendantCount,
      expanded,
      hasChildren,
      isCollapsedBranch: hasChildren && !expanded,
      expandLabel,
      matchedFilter: matchedIds.has(prep.id),
      onCvePath: prep.subtreeSeverity.total > 0,
    });

    if (!expanded) return;

    const limit = options.batchLimits?.get(nodeId) ?? TREE_BATCH_SIZE;
    const shownChildren: string[] = [];
    const shownSet = new Set<string>();

    for (let i = 0; i < eligibleChildren.length && shownChildren.length < limit; i++) {
      const cId = eligibleChildren[i];
      shownChildren.push(cId);
      shownSet.add(cId);
    }

    if (options.pinnedIds?.size) {
      for (const cId of eligibleChildren) {
        if (!shownSet.has(cId) && options.pinnedIds.has(cId)) {
          shownChildren.push(cId);
          shownSet.add(cId);
        }
      }
    }

    const remainingCount = eligibleChildren.length - shownChildren.length;

    for (const childId of shownChildren) {
      const child = prepared.nodes.get(childId);
      if (!child) continue;
      const isDirectEdge = prep.depth === 0;
      visibleEdges.push({
        id: `dep:${prep.id}->${childId}`,
        source: prep.id,
        target: childId,
        kind: isDirectEdge ? "direct" : "transitive",
        dashed: !isDirectEdge,
        highlighted: child.subtreeSeverity.total > 0,
      });
      visit(childId);
    }

    if (remainingCount > 0) {
      const batchId = `${BATCH_NODE_PREFIX}${prep.id}`;
      visibleNodes.push({
        id: batchId,
        kind: "batch",
        role: "batch",
        depth: prep.depth + 1,
        name: `+ ${remainingCount} weitere Pakete anzeigen`,
        version: "",
        purl: "",
        subtitle: "",
        isManifest: false,
        ownSeverity: emptySeveritySummary(),
        subtreeSeverity: emptySeveritySummary(),
        directChildCount: 0,
        descendantCount: 0,
        expanded: false,
        hasChildren: false,
        parentId: prep.id,
        remainingCount,
      });
      visibleEdges.push({
        id: `dep:${prep.id}->${batchId}`,
        source: prep.id,
        target: batchId,
        kind: "batch",
        dashed: true,
      });
    }
  }

  visit(prepared.rootId);
  return {
    nodes: visibleNodes,
    edges: visibleEdges,
    matchedCount: matchedIds.size,
    filterActive,
  };
}

export function computeOriginPaths(
  prepared: PreparedPackageTree,
  focusId: string,
  maxPaths = MAX_ORIGIN_PATHS,
): OriginPathSummary {
  const focusComp = prepared.componentsById.get(focusId);
  if (!focusComp) {
    return { paths: [], totalFound: 0, truncated: false, directCallerCount: 0, maxDepth: 0 };
  }

  const realRootSet = new Set(prepared.realRootIds);
  const directCallers = prepared.incoming.get(focusId) ?? [];
  const paths: OriginPath[] = [];
  let totalFound = 0;
  let maxDepth = 0;

  const stack = [focusId];
  const inStack = new Set<string>([focusId]);

  const nodeDisplayName = (id: string): string => {
    const prep = prepared.nodes.get(id);
    if (prep) return prep.name;
    return prepared.componentsById.get(id)?.name ?? id;
  };

  function dfs(currentId: string) {
    const callers = (prepared.incoming.get(currentId) ?? []).filter(id => !inStack.has(id));
    const isTerminal = callers.length === 0 || (currentId !== focusId && realRootSet.has(currentId));

    if (isTerminal) {
      if (stack.length > 1) {
        const finalIds = [...stack];
        if (prepared.rootId === VIRTUAL_ROOT_ID && realRootSet.has(currentId)) {
          finalIds.push(VIRTUAL_ROOT_ID);
        }
        totalFound++;
        maxDepth = Math.max(maxDepth, finalIds.length - 1);
        if (paths.length < maxPaths) {
          paths.push({
            ids: finalIds,
            names: finalIds.map(nodeDisplayName),
          });
        }
      }
      return;
    }

    for (const callerId of callers) {
      inStack.add(callerId);
      stack.push(callerId);
      dfs(callerId);
      stack.pop();
      inStack.delete(callerId);
      if (totalFound >= maxPaths * 4) return;
    }
  }

  dfs(focusId);

  return {
    paths,
    totalFound,
    truncated: totalFound > paths.length,
    directCallerCount: directCallers.length,
    maxDepth,
  };
}

function collectReverseReachable(prepared: PreparedPackageTree, focusId: string) {
  const dist = new Map<string, number>();
  const children = new Map<string, string[]>();
  const via = new Map<string, string>();
  if (!prepared.componentsById.has(focusId)) {
    return { dist, children, via, hasConvergenceRoot: false };
  }

  const realRootSet = new Set(prepared.realRootIds);
  const queue: string[] = [focusId];
  dist.set(focusId, 0);
  let hasConvergenceRoot = false;

  for (let i = 0; i < queue.length; i++) {
    const currentId = queue[i];
    const currentDepth = dist.get(currentId)!;
    // Do not walk past a real root component in reverse mode.
    if (currentId !== focusId && realRootSet.has(currentId)) {
      hasConvergenceRoot = true;
      continue;
    }

    for (const callerId of prepared.incoming.get(currentId) ?? []) {
      const targetId =
        prepared.rootId === VIRTUAL_ROOT_ID && realRootSet.has(callerId)
          ? VIRTUAL_ROOT_ID
          : callerId;

      if (targetId === prepared.rootId && currentId !== focusId) {
        hasConvergenceRoot = true;
        const list = children.get(currentId) ?? [];
        if (!list.includes(targetId)) list.push(targetId);
        children.set(currentId, list);
        if (!via.has(targetId)) via.set(targetId, currentId);
        continue;
      }

      if (!dist.has(callerId)) {
        dist.set(callerId, currentDepth + 1);
        via.set(callerId, currentId);
        queue.push(callerId);
      }

      if ((dist.get(callerId) ?? Infinity) > currentDepth) {
        const list = children.get(currentId) ?? [];
        if (!list.includes(callerId)) list.push(callerId);
        children.set(currentId, list);
      }
    }
  }

  if (prepared.rootId !== VIRTUAL_ROOT_ID && dist.has(prepared.rootId) && focusId !== prepared.rootId) {
    hasConvergenceRoot = true;
  }

  let maxNonRootDepth = 0;
  for (const [id, d] of dist) {
    if (id !== prepared.rootId && d > maxNonRootDepth) {
      maxNonRootDepth = d;
    }
  }
  if (hasConvergenceRoot) {
    dist.set(prepared.rootId, maxNonRootDepth + 1);
  }

  return { dist, children, via, hasConvergenceRoot };
}

export function defaultReverseExpandedIds(prepared: PreparedPackageTree, focusId: string): Set<string> {
  const expanded = new Set<string>([focusId]);
  const { dist, children } = collectReverseReachable(prepared, focusId);
  if (dist.size <= 1) return expanded;

  const direct = children.get(focusId) ?? [];
  const expandLimit = dist.size <= 10 ? direct.length : Math.min(2, direct.length);
  const queue = direct.slice(0, expandLimit);
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i];
    if (id === prepared.rootId) continue;
    const next = children.get(id) ?? [];
    if (next.length > 0) {
      expanded.add(id);
      for (const childId of next.slice(0, 2)) {
        if (!expanded.has(childId) && childId !== prepared.rootId) queue.push(childId);
      }
    }
  }
  return expanded;
}

export function allReverseExpandableIds(prepared: PreparedPackageTree, focusId: string): Set<string> {
  const { children } = collectReverseReachable(prepared, focusId);
  const expanded = new Set<string>([focusId]);
  for (const [id, list] of children) {
    if (id !== prepared.rootId && list.length > 0) expanded.add(id);
  }
  return expanded;
}

export function buildDependentsTree(
  prepared: PreparedPackageTree,
  focusId: string,
  options: {
    expandedIds: ReadonlySet<string>;
    batchLimits?: ReadonlyMap<string, number>;
    filters?: PackageTreeFilters;
  },
): { nodes: VisibleTreeNode[]; edges: VisibleTreeEdge[]; summary: OriginPathSummary } {
  const summary = computeOriginPaths(prepared, focusId);
  const focusPrep = prepared.nodes.get(focusId);
  const focusComp = prepared.componentsById.get(focusId);
  if (!focusComp) {
    return { nodes: [], edges: [], summary };
  }
  const focusLabel = `${focusComp.name}${focusComp.version ? `@${focusComp.version}` : ""}`;

  const { dist, children, via } = collectReverseReachable(prepared, focusId);
  const filters = options.filters ?? {};
  const filterActive = Boolean((filters.query ?? "").trim() || filters.severity || filters.onlyWithCves);

  const descendantCache = new Map<string, number>();
  function countReverseDescendants(nodeId: string, visited = new Set<string>()): number {
    if (descendantCache.has(nodeId)) return descendantCache.get(nodeId)!;
    if (visited.has(nodeId)) return 0;
    visited.add(nodeId);
    let total = 0;
    for (const childId of children.get(nodeId) ?? []) {
      total += 1 + countReverseDescendants(childId, visited);
    }
    descendantCache.set(nodeId, total);
    return total;
  }

  const visibleMap = new Map<string, VisibleTreeNode>();
  const visibleEdges: VisibleTreeEdge[] = [];
  const emittedEdges = new Set<string>();
  const queue: string[] = [focusId];
  const processed = new Set<string>();

  function buildNodeObject(nodeId: string): VisibleTreeNode {
    const prep = prepared.nodes.get(nodeId);
    const comp = prepared.componentsById.get(nodeId);
    const depth = dist.get(nodeId) ?? 0;
    const childList = nodeId === prepared.rootId ? [] : (children.get(nodeId) ?? []);
    const hasChildren = childList.length > 0;
    const expanded = hasChildren && options.expandedIds.has(nodeId);
    const descendantCount = countReverseDescendants(nodeId);

    const role: PackageTreeNodeRole =
      nodeId === focusId
        ? "focus"
        : nodeId === prepared.rootId
        ? "root"
        : depth === 1
        ? "dependent_direct"
        : "dependent_indirect";

    const name = prep?.name ?? comp?.name ?? nodeId;
    const version = prep?.version ?? comp?.version ?? "";
    const purl = prep?.purl ?? comp?.purl ?? "";
    const ownSeverity = prep?.ownSeverity ?? emptySeveritySummary();
    const subtreeSeverity = prep?.subtreeSeverity ?? emptySeveritySummary();
    const viaId = via.get(nodeId);
    const viaName = viaId ? (prepared.nodes.get(viaId)?.name ?? prepared.componentsById.get(viaId)?.name ?? viaId) : undefined;

    let expandLabel: string | undefined;
    if (hasChildren) {
      if (expanded) {
        expandLabel =
          childList.length === 1 && childList[0] === prepared.rootId
            ? "▾ 1 Root"
            : `▾ ${childList.length} Aufrufer`;
      } else {
        expandLabel =
          descendantCount > 1
            ? `▸ + ${descendantCount} weitere Aufrufer`
            : "▸ + 1 Aufrufer";
      }
    }

    const subtitle =
      role === "root"
        ? `Enthält ${focusLabel} über ${summary.totalFound}${summary.truncated ? "+" : ""} ${summary.totalFound === 1 ? "Pfad" : "Pfade"}`
        : role === "dependent_indirect" && viaName
        ? `Aufrufpfad über ${viaName}`
        : formatManifestSubtitle(comp);

    return {
      id: nodeId,
      kind: nodeId === prepared.rootId ? "root" : "component",
      role,
      depth,
      name,
      version,
      purl,
      subtitle,
      componentId: comp?.id,
      isManifest: prep?.isManifest ?? false,
      ownSeverity,
      subtreeSeverity,
      directChildCount: childList.length,
      descendantCount,
      expanded,
      hasChildren,
      isCollapsedBranch: hasChildren && !expanded,
      expandLabel,
      viaName,
      summaryText: role === "root" ? subtitle : undefined,
      matchedFilter: filterActive && prep ? nodeMatchesFilters(prep, filters) : false,
      onCvePath: ownSeverity.total > 0,
    };
  }

  visibleMap.set(focusId, buildNodeObject(focusId));

  for (let i = 0; i < queue.length; i++) {
    const currentId = queue[i];
    if (processed.has(currentId)) continue;
    processed.add(currentId);
    const node = visibleMap.get(currentId);
    if (!node || !node.expanded) continue;

    const childList = children.get(currentId) ?? [];
    const limit = options.batchLimits?.get(currentId) ?? TREE_BATCH_SIZE;
    const shown = childList.slice(0, limit);
    const remainingCount = childList.length - shown.length;

    for (const childId of shown) {
      if (!visibleMap.has(childId)) {
        visibleMap.set(childId, buildNodeObject(childId));
      }
      const childNode = visibleMap.get(childId)!;
      const edgeKey = `${currentId}->${childId}`;
      if (!emittedEdges.has(edgeKey)) {
        emittedEdges.add(edgeKey);
        visibleEdges.push({
          id: `rev:${edgeKey}`,
          source: currentId,
          target: childId,
          kind: "dependent",
          dashed: Boolean(childNode.isCollapsedBranch),
          highlighted: childId === prepared.rootId || currentId === focusId,
        });
      }
      if (!processed.has(childId) && childId !== prepared.rootId) {
        queue.push(childId);
      }
    }

    if (remainingCount > 0) {
      const batchId = `${BATCH_NODE_PREFIX}rev:${currentId}`;
      visibleMap.set(batchId, {
        id: batchId,
        kind: "batch",
        role: "batch",
        depth: node.depth + 1,
        name: `+ ${remainingCount} weitere Aufrufer anzeigen`,
        version: "",
        purl: "",
        subtitle: "",
        isManifest: false,
        ownSeverity: emptySeveritySummary(),
        subtreeSeverity: emptySeveritySummary(),
        directChildCount: 0,
        descendantCount: 0,
        expanded: false,
        hasChildren: false,
        parentId: currentId,
        remainingCount,
      });
      visibleEdges.push({
        id: `rev:${currentId}->${batchId}`,
        source: currentId,
        target: batchId,
        kind: "batch",
        dashed: true,
      });
    }
  }

  // Keep focus summary aligned even if focusPrep was synthesized/present.
  void focusPrep;
  return {
    nodes: [...visibleMap.values()],
    edges: visibleEdges,
    summary,
  };
}

export function layoutPackageTree(
  nodes: readonly VisibleTreeNode[],
  edges: readonly VisibleTreeEdge[],
  mode: PackageTreeMode,
): PositionedNode[] {
  if (!nodes.length) return [];

  const byId = new Map(nodes.map(node => [node.id, node]));
  const nodeHeight = (node: VisibleTreeNode) => (node.kind === "batch" ? BATCH_CARD_HEIGHT : CARD_HEIGHT);

  if (mode === "dependencies") {
    const childrenMap = new Map<string, string[]>();
    const hasParent = new Set<string>();
    for (const edge of edges) {
      if (!byId.has(edge.source) || !byId.has(edge.target)) continue;
      const list = childrenMap.get(edge.source) ?? [];
      list.push(edge.target);
      childrenMap.set(edge.source, list);
      hasParent.add(edge.target);
    }

    const roots = nodes.filter(node => !hasParent.has(node.id));
    const widthCache = new Map<string, number>();

    function measureWidth(id: string, seen = new Set<string>()): number {
      if (widthCache.has(id)) return widthCache.get(id)!;
      if (seen.has(id)) return CARD_WIDTH;
      seen.add(id);
      const kids = childrenMap.get(id) ?? [];
      if (!kids.length) {
        widthCache.set(id, CARD_WIDTH);
        return CARD_WIDTH;
      }
      const totalKidsWidth =
        kids.reduce((sum, kid) => sum + measureWidth(kid, seen), 0) + (kids.length - 1) * CARD_GAP_X;
      const width = Math.max(CARD_WIDTH, totalKidsWidth);
      widthCache.set(id, width);
      return width;
    }

    const xPositions = new Map<string, number>();
    function assignX(id: string, left: number, seen = new Set<string>()) {
      if (seen.has(id)) return;
      seen.add(id);
      const subtreeWidth = measureWidth(id);
      xPositions.set(id, left + (subtreeWidth - CARD_WIDTH) / 2);
      const kids = childrenMap.get(id) ?? [];
      let cursor = left;
      const childrenTotal = kids.reduce((sum, kid) => sum + measureWidth(kid), 0) + Math.max(0, kids.length - 1) * CARD_GAP_X;
      if (childrenTotal < subtreeWidth) {
        cursor += (subtreeWidth - childrenTotal) / 2;
      }
      for (const kid of kids) {
        const kw = measureWidth(kid);
        assignX(kid, cursor, seen);
        cursor += kw + CARD_GAP_X;
      }
    }

    const totalRootWidth =
      roots.reduce((sum, r) => sum + measureWidth(r.id), 0) + Math.max(0, roots.length - 1) * CARD_GAP_X;
    let cursor = -totalRootWidth / 2;
    for (const root of roots) {
      assignX(root.id, cursor);
      cursor += measureWidth(root.id) + CARD_GAP_X;
    }

    const layerHeights = new Map<number, number>();
    for (const node of nodes) {
      const h = nodeHeight(node);
      layerHeights.set(node.depth, Math.max(layerHeights.get(node.depth) ?? 0, h));
    }
    const sortedDepths = [...layerHeights.keys()].sort((a, b) => a - b);
    const yByDepth = new Map<number, number>();
    let y = 0;
    for (const depth of sortedDepths) {
      yByDepth.set(depth, y);
      y += (layerHeights.get(depth) ?? CARD_HEIGHT) + ROW_GAP_Y;
    }

    return nodes.map(node => ({
      ...node,
      x: xPositions.get(node.id) ?? 0,
      y: yByDepth.get(node.depth) ?? 0,
      width: CARD_WIDTH,
      height: nodeHeight(node),
    }));
  }

  // Reverse DAG layered layout (barycentric ordering + non-overlapping spacing).
  const parentsMap = new Map<string, string[]>();
  for (const edge of edges) {
    if (!byId.has(edge.source) || !byId.has(edge.target)) continue;
    const list = parentsMap.get(edge.target) ?? [];
    list.push(edge.source);
    parentsMap.set(edge.target, list);
  }

  const layers = new Map<number, VisibleTreeNode[]>();
  for (const node of nodes) {
    const list = layers.get(node.depth) ?? [];
    list.push(node);
    layers.set(node.depth, list);
  }

  const depths = [...layers.keys()].sort((a, b) => a - b);
  const xPos = new Map<string, number>();
  const yPos = new Map<string, number>();
  let y = 0;

  for (const depth of depths) {
    const layer = layers.get(depth)!;
    const ordered = [...layer].sort((a, b) => {
      const pa = parentsMap.get(a.id) ?? [];
      const pb = parentsMap.get(b.id) ?? [];
      const avgA = pa.length ? pa.reduce((s, id) => s + (xPos.get(id) ?? 0), 0) / pa.length : 0;
      const avgB = pb.length ? pb.reduce((s, id) => s + (xPos.get(id) ?? 0), 0) / pb.length : 0;
      if (avgA !== avgB) return avgA - avgB;
      if (a.kind === "batch" && b.kind !== "batch") return 1;
      if (b.kind === "batch" && a.kind !== "batch") return -1;
      return (a.isCollapsedBranch ? 1 : 0) - (b.isCollapsedBranch ? 1 : 0);
    });

    const totalWidth = ordered.length * CARD_WIDTH + Math.max(0, ordered.length - 1) * CARD_GAP_X;
    let x = -totalWidth / 2;
    let maxHeight = 0;
    for (const item of ordered) {
      xPos.set(item.id, x);
      yPos.set(item.id, y);
      x += CARD_WIDTH + CARD_GAP_X;
      maxHeight = Math.max(maxHeight, nodeHeight(item));
    }
    y += maxHeight + ROW_GAP_Y;
  }

  return nodes.map(node => ({
    ...node,
    x: xPos.get(node.id) ?? 0,
    y: yPos.get(node.id) ?? 0,
    width: CARD_WIDTH,
    height: nodeHeight(node),
  }));
}
