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
export type ComponentRelationship = "root" | "direct" | "transitive" | "linked" | "unknown" | "unassigned";
export type VulnerabilitySource = "CVE" | "OSV";
export type FixFilter = "" | "fixed" | "unfixed";
export type ScopeFinding = Finding & {
  nodeId: string;
  importId: string;
  finishedAt: string | null;
  purl: string;
  paths: string[];
  relationship: ComponentRelationship;
};
export type FindingFilters = {
  query?: string;
  severity?: Severity | "";
  fixStatus?: FixFilter;
  ecosystem?: string;
  source?: VulnerabilitySource | "";
};
export type VulnerabilityGroup = {
  id: string;
  source: VulnerabilitySource;
  severity: Severity;
  title: string;
  occurrences: ScopeFinding[];
  packages: { package: string; version: string; ecosystem: string }[];
  nodeIds: string[];
  ecosystems: string[];
  fixedVersions: string[];
  hasFix: boolean;
};
export type AffectedPackageGroup = {
  key: string;
  package: string;
  version: string;
  ecosystem: string;
  severity: Severity;
  findings: ScopeFinding[];
  vulnerabilities: { id: string; severity: Severity; source: VulnerabilitySource; title: string; fixedVersion: string }[];
  nodeIds: string[];
  fixedVersions: string[];
  hasFix: boolean;
};

export const componentRelationshipLabels: Record<ComponentRelationship, string> = {
  root: "Wurzel",
  direct: "Direkt",
  transitive: "Transitiv",
  linked: "Verknüpft",
  unknown: "Beziehung unbekannt",
  unassigned: "Nicht zugeordnet",
};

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

export function purlEcosystem(purl: string): string {
  const match = /^pkg:([^/]+)\//i.exec(purl.trim());
  return match ? match[1].toLocaleLowerCase() : "";
}

export function vulnerabilitySource(id: string): VulnerabilitySource {
  return /^CVE-\d{4}-\d{4,}$/i.test(id.trim()) ? "CVE" : "OSV";
}

export function canonicalVulnerabilityId(id: string): string {
  const trimmed = id.trim();
  return /^CVE-\d{4}-\d{4,}$/i.test(trimmed) ? trimmed.toUpperCase() : trimmed;
}

function worstSeverity(a: Severity, b: Severity): Severity {
  return severities.indexOf(a) <= severities.indexOf(b) ? a : b;
}

export function enrichImportFindings(details: ImportDetails): ScopeFinding[] {
  if (details.state !== "scanned" || !details.findings.length) return [];
  const index = componentIndex(details.inventory);
  return details.findings.map(finding => {
    const comp = finding.componentId ? index.byId.get(finding.componentId) : undefined;
    const depth = comp ? index.depth.get(comp.id) : undefined;
    const relationship: ComponentRelationship = !comp
      ? "unassigned"
      : depth === 0
      ? "root"
      : depth === 1
      ? "direct"
      : depth !== undefined
      ? "transitive"
      : index.incoming.has(comp.id) || index.outgoing.has(comp.id)
      ? "linked"
      : "unknown";
    const paths: string[] = [];
    const seen = new Set<string>();
    for (const candidate of [...(comp?.paths ?? []), finding.path]) {
      if (!candidate || seen.has(candidate)) continue;
      seen.add(candidate);
      paths.push(candidate);
    }
    return {
      ...finding,
      componentId: comp ? comp.id : null,
      package: finding.package || comp?.name || "",
      version: finding.version || comp?.version || "",
      purl: comp?.purl ?? "",
      paths,
      relationship,
      nodeId: details.nodeId,
      importId: details.id,
      finishedAt: details.finishedAt,
    };
  });
}

export function filterScopeFindings(
  findings: readonly ScopeFinding[],
  filters: FindingFilters,
  nodeNames?: Map<string, string>,
): ScopeFinding[] {
  const q = (filters.query ?? "").trim().toLocaleLowerCase();
  return findings.filter(item => {
    if (filters.severity && item.severity !== filters.severity) return false;
    const hasFix = Boolean(item.fixedVersion.trim());
    if (filters.fixStatus === "fixed" && !hasFix) return false;
    if (filters.fixStatus === "unfixed" && hasFix) return false;
    const ecosystem = purlEcosystem(item.purl);
    if (filters.ecosystem === "__unknown__" && ecosystem) return false;
    if (filters.ecosystem && filters.ecosystem !== "__unknown__" && ecosystem !== filters.ecosystem) return false;
    if (filters.source && vulnerabilitySource(item.id) !== filters.source) return false;
    if (q) {
      const nodeName = nodeNames?.get(item.nodeId) ?? "";
      const haystack = `${item.id} ${item.package} ${item.version} ${item.title} ${ecosystem} ${nodeName} ${item.paths.join(" ")}`.toLocaleLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
}

export function groupVulnerabilities(findings: readonly ScopeFinding[]): VulnerabilityGroup[] {
  const groups = new Map<string, {
    id: string;
    source: VulnerabilitySource;
    severity: Severity;
    title: string;
    occurrences: ScopeFinding[];
    packages: Map<string, { package: string; version: string; ecosystem: string }>;
    nodeIds: Set<string>;
    ecosystems: Set<string>;
    fixedVersions: Set<string>;
  }>();
  for (const item of findings) {
    const id = canonicalVulnerabilityId(item.id);
    const key = id.toUpperCase();
    const ecosystem = purlEcosystem(item.purl);
    const fix = item.fixedVersion.trim();
    let group = groups.get(key);
    if (!group) {
      group = {
        id,
        source: vulnerabilitySource(id),
        severity: item.severity,
        title: item.title,
        occurrences: [],
        packages: new Map(),
        nodeIds: new Set(),
        ecosystems: new Set(),
        fixedVersions: new Set(),
      };
      groups.set(key, group);
    } else {
      group.severity = worstSeverity(group.severity, item.severity);
      if (!group.title && item.title) group.title = item.title;
    }
    group.occurrences.push(item);
    const pkgKey = `${ecosystem}\0${item.package}\0${item.version}`;
    if (!group.packages.has(pkgKey)) {
      group.packages.set(pkgKey, { package: item.package, version: item.version, ecosystem });
    }
    group.nodeIds.add(item.nodeId);
    if (ecosystem) group.ecosystems.add(ecosystem);
    if (fix) group.fixedVersions.add(fix);
  }
  return [...groups.values()]
    .map(group => {
      const fixedVersions = [...group.fixedVersions].sort((a, b) => a.localeCompare(b));
      return {
        id: group.id,
        source: group.source,
        severity: group.severity,
        title: group.title,
        occurrences: group.occurrences,
        packages: [...group.packages.values()],
        nodeIds: [...group.nodeIds],
        ecosystems: [...group.ecosystems].sort((a, b) => a.localeCompare(b)),
        fixedVersions,
        hasFix: fixedVersions.length > 0,
      };
    })
    .sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) || a.id.localeCompare(b.id));
}

export function groupAffectedPackages(findings: readonly ScopeFinding[]): AffectedPackageGroup[] {
  const groups = new Map<string, {
    key: string;
    package: string;
    version: string;
    ecosystem: string;
    severity: Severity;
    findings: ScopeFinding[];
    vulnerabilities: Map<string, { id: string; severity: Severity; source: VulnerabilitySource; title: string; fixedVersion: string }>;
    nodeIds: Set<string>;
    fixedVersions: Set<string>;
  }>();
  for (const item of findings) {
    const ecosystem = purlEcosystem(item.purl);
    const key = `${ecosystem}\0${item.package}\0${item.version}`;
    const id = canonicalVulnerabilityId(item.id);
    const vulnKey = id.toUpperCase();
    const fix = item.fixedVersion.trim();
    let group = groups.get(key);
    if (!group) {
      group = {
        key,
        package: item.package,
        version: item.version,
        ecosystem,
        severity: item.severity,
        findings: [],
        vulnerabilities: new Map(),
        nodeIds: new Set(),
        fixedVersions: new Set(),
      };
      groups.set(key, group);
    } else {
      group.severity = worstSeverity(group.severity, item.severity);
    }
    group.findings.push(item);
    group.nodeIds.add(item.nodeId);
    if (fix) group.fixedVersions.add(fix);
    const prev = group.vulnerabilities.get(vulnKey);
    if (!prev) {
      group.vulnerabilities.set(vulnKey, {
        id,
        severity: item.severity,
        source: vulnerabilitySource(id),
        title: item.title,
        fixedVersion: fix,
      });
    } else {
      prev.severity = worstSeverity(prev.severity, item.severity);
      if (!prev.title && item.title) prev.title = item.title;
      if (!prev.fixedVersion && fix) prev.fixedVersion = fix;
    }
  }
  return [...groups.values()]
    .map(group => {
      const vulnerabilities = [...group.vulnerabilities.values()].sort(
        (a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) || a.id.localeCompare(b.id),
      );
      const fixedVersions = [...group.fixedVersions].sort((a, b) => a.localeCompare(b));
      return {
        key: group.key,
        package: group.package,
        version: group.version,
        ecosystem: group.ecosystem,
        severity: group.severity,
        findings: group.findings,
        vulnerabilities,
        nodeIds: [...group.nodeIds],
        fixedVersions,
        hasFix: fixedVersions.length > 0,
      };
    })
    .sort((a, b) =>
      severities.indexOf(a.severity) - severities.indexOf(b.severity)
      || b.vulnerabilities.length - a.vulnerabilities.length
      || a.package.localeCompare(b.package)
      || a.version.localeCompare(b.version),
    );
}

export function severityCounts(items: readonly { severity: Severity }[]): Map<Severity, number> {
  const counts = new Map<Severity, number>();
  for (const item of items) counts.set(item.severity, (counts.get(item.severity) ?? 0) + 1);
  return counts;
}
