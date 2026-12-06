export type NodeKind = "group" | "system" | "service" | "project";
export type Relationship = "forwards_to" | "calls" | "depends_on";
export type Impact = "required" | "redundant" | "unknown";
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type ScanState = "queued" | "scanning" | "scanned" | "failed" | "interrupted";

export const nodeLabels = { group: "Gruppe", system: "System", service: "Dienst", project: "Softwareprojekt" };
export const relationshipLabels = { forwards_to: "leitet weiter an", calls: "ruft auf", depends_on: "hängt ab von" };
export const impactLabels = { required: "Aufrufpfad unterbrochen", redundant: "Redundant", unknown: "Unbekannt" };
export const severityLabels: Record<Severity, string> = {
  CRITICAL: "Kritisch", HIGH: "Hoch", MEDIUM: "Mittel", LOW: "Niedrig", UNKNOWN: "Unbekannt",
};
export const severities: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
export const scanLabels: Record<ScanState, string> = {
  queued: "In Warteschlange", scanning: "Scan läuft", scanned: "Gescannt", failed: "Fehlgeschlagen", interrupted: "Unterbrochen",
};

export type InfraNode = {
  id: string; kind: NodeKind; parentId: string | null; name: string; environment: string | null;
  positionX?: number | null; positionY?: number | null; externalId?: string | null;
};
export type InfraLink = { id: string; sourceId: string; targetId: string; relationship: Relationship; impact: Impact };
export type Cve = { id: string; severity: Severity };
export type ImportSummary = {
  id: string; nodeId: string; filename: string; format: string; digest: string; artifact: string;
  state: ScanState; message: string | null; packageCount: number; fileCount: number;
  createdAt: string; finishedAt: string | null;
};
export type LatestImport = ImportSummary & { cves: Cve[] };
export type Infrastructure = { nodes: InfraNode[]; links: InfraLink[]; latest: LatestImport[]; imports: ImportSummary[] };
export type Component = { id: string; name: string; group: string; version: string; purl: string; kind: "package" | "file" | "artifact"; paths: string[] };
export type Inventory = { components: Component[]; dependencies: [string, string][]; roots: string[] };
export type Finding = Cve & {
  componentId: string | null; package: string; version: string; fixedVersion: string; path: string; title: string;
};
export type ImportDetails = ImportSummary & { inventory: Inventory; findings: Finding[] };

export const emptyInfrastructure: Infrastructure = { nodes: [], links: [], latest: [], imports: [] };

export function isRuntimeNode(node: InfraNode) {
  return node.kind === "system" || node.kind === "service";
}

export function uniqueCves(items: readonly Cve[]) {
  const unique = new Map<string, Cve>();
  for (const item of items) {
    if (!/^CVE-\d{4}-\d{4,}$/i.test(item.id)) continue;
    const id = item.id.toUpperCase();
    const previous = unique.get(id);
    if (!previous || severities.indexOf(item.severity) < severities.indexOf(previous.severity)) {
      unique.set(id, { id, severity: item.severity });
    }
  }
  return [...unique.values()];
}

export function hierarchy(nodes: InfraNode[]) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const children = new Map<string | null, InfraNode[]>();
  for (const node of nodes) {
    const siblings = children.get(node.parentId) ?? [];
    siblings.push(node);
    children.set(node.parentId, siblings);
  }
  function ancestry(node: InfraNode) {
    const result = [node];
    while (result[0].parentId) {
      const parent = byId.get(result[0].parentId);
      if (!parent || result.some(item => item.id === parent.id)) break;
      result.unshift(parent);
    }
    return result;
  }
  function descend(id: string | null): InfraNode[] {
    return (children.get(id) ?? []).flatMap(node => [node, ...descend(node.id)]);
  }
  return { byId, children, ancestry, descend };
}

export function scanSummary(nodes: InfraNode[], scans: Map<string, LatestImport>) {
  const targets = nodes.filter(node => node.kind !== "group");
  const services = targets.filter(node => node.kind === "service");
  const scanned = targets.flatMap(node => {
    const scan = scans.get(node.id);
    return scan?.state === "scanned" ? [scan] : [];
  });
  const unscannedServices = services.filter(node => scans.get(node.id)?.state !== "scanned");
  const lastScan = scanned.reduce<string | null>((latest, scan) =>
    scan.finishedAt && (!latest || scan.finishedAt > latest) ? scan.finishedAt : latest, null);
  return {
    cves: uniqueCves(scanned.flatMap(scan => scan.cves)), scanned: scanned.length, total: targets.length,
    scannedServices: services.length - unscannedServices.length, services: services.length, lastScan,
  };
}

type Step = { id: string; from: string; reason: string; impact: Impact; originOnly?: boolean; isolated?: boolean; hosted?: boolean };
export type Affected = { id: string; from: string; depth: number; reason: string; possible: boolean };

export function outage(source: InfraNode, nodes: InfraNode[], links: InfraLink[]): Affected[] {
  const outgoing = new Map<string, Step[]>();
  function add(step: Step) {
    const steps = outgoing.get(step.from) ?? [];
    steps.push(step);
    outgoing.set(step.from, steps);
  }
  for (const node of nodes) {
    if (node.kind === "service" && node.parentId) {
      add({ from: node.parentId, id: node.id, reason: "Dienst auf ausgefallenem System", impact: "required", originOnly: true, hosted: true });
    }
  }
  for (const link of links) {
    const { sourceId, targetId, impact, relationship } = link;
    if (impact === "redundant") continue;
    if (relationship === "depends_on") {
      add({ from: targetId, id: sourceId, reason: "Abhängigkeit vom Ziel", impact, isolated: true });
    } else {
      add({ from: sourceId, id: targetId, reason: relationshipLabels[relationship], impact });
      if (relationship === "calls") {
        add({ from: targetId, id: sourceId, reason: "Aufruf zum ausgefallenen Ziel", impact, originOnly: true });
      }
    }
  }
  const queued = [{ id: source.id, depth: 0, possible: false, actualFailure: true, upstream: true }];
  const possibleQueue: typeof queued = [];
  const known = new Map<string, Affected>();
  const possible = new Map<string, Affected>();
  function visit(queue: typeof queued, includeUnknown: boolean) {
    for (let index = 0; index < queue.length; index++) {
      const current = queue[index];
      if (current.possible && known.has(current.id)) continue;
      for (const edge of outgoing.get(current.id) ?? []) {
        if (edge.id === source.id || known.has(edge.id) || (current.possible && possible.has(edge.id))) continue;
        if ((edge.originOnly && !current.actualFailure) || (edge.isolated && !current.upstream)) continue;
        const uncertain = current.possible || edge.impact === "unknown";
        if (uncertain && possible.has(edge.id)) continue;
        const depth = current.depth + 1;
        const record = { id: edge.id, from: current.id, depth, reason: edge.reason, possible: uncertain };
        const target = { id: edge.id, depth, possible: uncertain, actualFailure: Boolean(edge.hosted), upstream: Boolean(edge.isolated || edge.hosted) };
        (uncertain ? possible : known).set(edge.id, record);
        (uncertain && !includeUnknown ? possibleQueue : queue).push(target);
      }
    }
  }
  visit(queued, false);
  visit(possibleQueue, true);
  return [...known.values(), ...[...possible.values()].filter(item => !known.has(item.id))];
}

export function componentIndex(inventory: Inventory) {
  const byId = new Map(inventory.components.map(item => [item.id, item]));
  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();
  const depth = new Map<string, number>();
  const parent = new Map<string, string>();
  for (const [from, to] of inventory.dependencies) {
    const next = outgoing.get(from) ?? [];
    next.push(to);
    outgoing.set(from, next);
    const previous = incoming.get(to) ?? [];
    previous.push(from);
    incoming.set(to, previous);
  }
  const queue = [...inventory.roots];
  for (const id of queue) depth.set(id, 0);
  for (let index = 0; index < queue.length; index++) {
    const id = queue[index];
    for (const child of outgoing.get(id) ?? []) {
      if (depth.has(child)) continue;
      depth.set(child, depth.get(id)! + 1);
      parent.set(child, id);
      queue.push(child);
    }
  }
  // Walk the shortest-path tree so parents are placed next to their descendants.
  const children = new Map<string, string[]>();
  for (const [child, from] of parent) {
    const siblings = children.get(from) ?? [];
    siblings.push(child);
    children.set(from, siblings);
  }
  const remaining = new Set(byId.keys());
  const ordered: Component[] = [];
  const stack = [...inventory.roots].reverse();
  while (stack.length) {
    const id = stack.pop()!;
    const item = byId.get(id);
    if (!item || !remaining.delete(id)) continue;
    ordered.push(item);
    const nested = children.get(id) ?? [];
    for (let index = nested.length - 1; index >= 0; index--) stack.push(nested[index]);
  }
  for (const id of remaining) ordered.push(byId.get(id)!);
  return { ordered, byId, outgoing, incoming, depth };
}
