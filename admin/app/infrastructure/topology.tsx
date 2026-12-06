"use client";

import { useTranslations } from "next-intl";
import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ExternalLink, Folder, Package, Server, Workflow } from "lucide-react";
import {
  Background, BackgroundVariant, Controls, Handle, MarkerType, Position,
  ReactFlow, ViewportPortal, useNodesInitialized, useNodesState, useReactFlow,
  type Connection, type Edge, type Node, type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { savePosition } from "./actions";
import {
  hierarchy, isRuntimeNode, scanSummary,
  type InfraLink, type InfraNode, type Infrastructure,
} from "./model";
import { CveBadges, infraPath } from "./ui";
import { EdgeRouting, openPort, portId, RoutedEdge } from "./routed-edge";

type Tree = ReturnType<typeof hierarchy>;
type Scans = Map<string, Infrastructure["latest"][number]>;
export type LinkDraft = { id?: string; sourceId?: string; targetId?: string };
type CardData = {
  node: InfraNode;
  subtitle: string;
  summary: ReturnType<typeof scanSummary>;
  external: boolean;
  canConnect: boolean;
  scope: boolean;
};
type Card = Node<CardData, "serviceCard">;
type Arrow = Edge<{ link?: InfraLink; lane?: number; labelPosition?: number }, "routed">;
const icons = { group: Folder, system: Server, service: Workflow, project: Package };
const colors = { forwards_to: "#435447", calls: "#4b5caa", depends_on: "#996228" };
const cardWidth = 212;
const columnGap = 284;
const rowGap = 166;
const routingPorts = [Position.Top, Position.Right, Position.Bottom, Position.Left];

export function nodeDestination(node: InfraNode) {
  return infraPath({ tab: "tree", nodeId: node.id, view: node.kind === "service" || node.kind === "project" ? "packages" : "tree" });
}

function ServiceCard({ data }: NodeProps<Card>) {
  const t = useTranslations("infrastructure.topology");
  const { node, subtitle, summary, external, canConnect, scope } = data;
  const Icon = icons[node.kind];
  const severe = summary.cves.some(cve => cve.severity === "CRITICAL");
  const high = summary.cves.some(cve => cve.severity === "HIGH");
  const action = node.kind === "group" ? t("openGroup") : node.kind === "system" ? t("openServices") : t("openPackages");
  return <article className={`infra-map-card ${external ? "infra-map-external" : ""}`}>
    <div className="flex items-start gap-2.5">
      <span className="rounded-md bg-mint p-2 text-brand-strong"><Icon size={16} aria-hidden="true" /></span>
      <div className="min-w-0 flex-1">
        <h3 className={`truncate text-sm font-semibold ${node.kind === "group" ? "" : "font-mono"}`} title={node.name}>{node.name}</h3>
        <p className="truncate text-xs text-muted" title={subtitle}>{subtitle}</p>
      </div>
      <span className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${severe ? "bg-red-600" : high ? "bg-indigo-600" : summary.scanned ? "bg-brand" : "bg-stone-300"}`} aria-hidden="true" />
    </div>
    <div className="mt-2"><CveBadges cves={summary.cves} scanned={summary.scanned}
      hrefFor={severity => infraPath({ tab: "tree", nodeId: node.id, view: "vulnerabilities", severity })}
      linkClassName="nodrag nopan" /></div>
    {!scope && <Link className="nodrag nopan mt-2 inline-flex items-center gap-1 text-xs font-medium text-brand-strong hover:underline" href={nodeDestination(node)}>
      {action}<ExternalLink size={11} aria-hidden="true" />
    </Link>}
    {(node.kind === "group" || isRuntimeNode(node)) && routingPorts.map(side => <span key={side}>
      <Handle id={portId("in", side)} type="target" position={side} className="infra-map-port"
        isConnectable={canConnect && side === Position.Top} title={side === Position.Top ? t("inputPort", { name: node.name }) : undefined} />
      <Handle id={portId("out", side)} type="source" position={side} className="infra-map-port"
        isConnectable={canConnect && side === Position.Bottom} title={side === Position.Bottom ? t("outputPort", { name: node.name }) : undefined} />
    </span>)}
  </article>;
}

const nodeTypes = { serviceCard: ServiceCard };
const edgeTypes = { routed: RoutedEdge };
const fitOptions = { padding: 0.24, maxZoom: 1 };

function FitPinnedNodes({ visiblePins }: { visiblePins: string }) {
  const { fitView } = useReactFlow();
  const initialized = useNodesInitialized();
  const previous = useRef(visiblePins);
  useEffect(() => {
    if (!initialized || previous.current === visiblePins) return;
    previous.current = visiblePins;
    void fitView({ ...fitOptions, duration: 200 });
  }, [initialized, visiblePins, fitView]);
  return null;
}

type TopologyTranslator = ReturnType<typeof useTranslations<"infrastructure.topology">>;
type NodeLabelTranslator = ReturnType<typeof useTranslations<"infrastructure.nodeLabels">>;
type RelTranslator = ReturnType<typeof useTranslations<"infrastructure.relationshipLabels">>;

function layoutCards(
  candidates: InfraNode[],
  visible: InfraNode[],
  scope: InfraNode | undefined,
  tree: Tree,
  links: InfraLink[],
  scans: Scans,
  editable: boolean,
  pinnedIds: string[],
  tTopology: TopologyTranslator,
  tNode: NodeLabelTranslator,
  tRel: RelTranslator,
) {
  const local = new Map(visible.map(node => [node.id, node]));
  const localIds = new Set(candidates.map(node => node.id));
  if (scope && scope.kind !== "group") local.set(scope.id, scope);
  const pinned = new Map<string, InfraNode>();
  for (const id of pinnedIds) {
    const node = tree.byId.get(id);
    if (node && !local.has(id)) pinned.set(id, node);
  }
  const external = new Map(pinned);
  const nearest = (node: InfraNode) => {
    let current: InfraNode | undefined = node;
    while (current) {
      if (local.has(current.id) || pinned.has(current.id)) return current;
      if (localIds.has(current.id)) return;
      current = current.parentId ? tree.byId.get(current.parentId) : undefined;
    }
  };

  const arrows: Arrow[] = [];
  for (const link of links) {
    const source = tree.byId.get(link.sourceId);
    const target = tree.byId.get(link.targetId);
    if (!source || !target) continue;
    const start = nearest(source);
    const end = nearest(target);
    if (!start && !end) continue;
    const remote = (node: InfraNode) => scope?.kind === "group" && node.kind === "service" && node.parentId
      ? tree.byId.get(node.parentId) ?? node : node;
    const projectedSource = start ?? remote(source);
    const projectedTarget = end ?? remote(target);
    if (projectedSource.id === projectedTarget.id) continue;
    if (!local.has(projectedSource.id)) external.set(projectedSource.id, projectedSource);
    if (!local.has(projectedTarget.id)) external.set(projectedTarget.id, projectedTarget);
    const color = colors[link.relationship];
    const relLabel = tRel(link.relationship);
    arrows.push({
      id: link.id, source: projectedSource.id, target: projectedTarget.id, type: "routed",
      sourceHandle: "out", targetHandle: "in", data: { link },
      label: relLabel,
      ariaLabel: `${source.name} ${relLabel} ${target.name}`,
      markerEnd: { type: MarkerType.ArrowClosed, color },
      style: { stroke: color, strokeWidth: 2, strokeDasharray: link.impact === "redundant" ? "5 4" : undefined },
      reconnectable: editable && source.id === projectedSource.id && target.id === projectedTarget.id,
    });
  }

  const pairs = new Map<string, Arrow[]>();
  for (const arrow of arrows) {
    const key = [arrow.source, arrow.target].sort().join("/");
    const pair = pairs.get(key) ?? [];
    pair.push(arrow);
    pairs.set(key, pair);
  }
  for (const pair of pairs.values()) {
    if (pair.length < 2) continue;
    pair.forEach((arrow, index) => {
      const fraction = (index + 1) / (pair.length + 1);
      arrow.data = { link: arrow.data?.link, lane: index, labelPosition: arrow.source < arrow.target ? fraction : 1 - fraction };
    });
  }
  if (scope?.kind === "system") {
    visible.forEach(node => arrows.unshift({
      id: `belongs-${node.id}`, source: scope.id, target: node.id, sourceHandle: "out", targetHandle: "in",
      type: "routed", selectable: false, reconnectable: false, focusable: false,
      style: { stroke: "#9bac9b", strokeDasharray: "4 4" },
    }));
  }

  const columns = scope?.kind === "group" && candidates.length <= 3 ? 1 : 2;
  const offsetY = scope?.kind === "system" ? rowGap : 0;
  function card(node: InfraNode, fallback: { x: number; y: number }, isExternal = false, isScope = false): Card {
    const movable = !isExternal && !isScope;
    const children = tree.children.get(node.id) ?? [];
    const parent = tree.byId.get(node.parentId ?? "");
    const subtitle = isExternal ? parent?.name ?? tTopology("outsideLevel") :
      node.kind === "system" ? tTopology("serviceCount", { count: children.length }) :
      node.kind === "group" ? tTopology("groupCounts", {
        systems: children.filter(child => child.kind === "system").length,
        projects: children.filter(child => child.kind === "project").length,
      }) :
      node.kind === "service" && !parent ? tTopology("unassignedService") : tNode(node.kind);
    return {
      id: node.id, type: "serviceCard", position: movable && node.positionX != null && node.positionY != null
        ? { x: node.positionX, y: node.positionY } : fallback,
      style: { width: cardWidth },
      draggable: editable && movable, connectable: editable && isRuntimeNode(node),
      ariaLabel: `${tNode(node.kind)} ${node.name}`,
      data: { node, subtitle, summary: scanSummary([node, ...tree.descend(node.id)], scans),
        external: isExternal, canConnect: editable && isRuntimeNode(node), scope: isScope },
    };
  }
  const cards = visible.map(node => {
    const index = candidates.indexOf(node);
    return card(node, { x: (index % columns) * columnGap, y: Math.floor(index / columns) * rowGap + offsetY });
  });
  if (scope && scope.kind !== "group") cards.unshift(card(scope, { x: scope.kind === "system" ? columnGap / 2 : 0, y: 0 }, false, true));
  const remoteX = Math.max(0, ...cards.map(node => node.position.x)) + columnGap + 24;
  const remoteY = Math.min(0, ...cards.map(node => node.position.y));
  [...external.values()].forEach((node, i) => cards.push(card(node, { x: remoteX + Math.floor(i / 5) * columnGap, y: remoteY + (i % 5) * rowGap }, true)));
  return { cards, arrows };
}

export function Topology({ candidates, visible, scope, tree, links, scans, editable, selectedId, draft, pinnedIds, onSelect, onEditLink, onDraft }: {
  candidates: InfraNode[]; visible: InfraNode[]; scope?: InfraNode; tree: Tree; links: InfraLink[]; scans: Scans; editable: boolean;
  selectedId?: string; draft?: LinkDraft; pinnedIds: string[];
  onSelect: (id: string) => void; onEditLink: (id: string) => void; onDraft: (draft: LinkDraft) => void;
}) {
  const tTopology = useTranslations("infrastructure.topology");
  const tNode = useTranslations("infrastructure.nodeLabels");
  const tRel = useTranslations("infrastructure.relationshipLabels");
  const tErrors = useTranslations("infrastructure.errors");
  const router = useRouter();
  const { cards, arrows } = useMemo(
    () => layoutCards(candidates, visible, scope, tree, links, scans, editable, pinnedIds, tTopology, tNode, tRel),
    [candidates, visible, scope, tree, links, scans, editable, pinnedIds, tTopology, tNode, tRel],
  );
  const [nodes, setNodes, onNodesChange] = useNodesState(cards);
  const [error, setError] = useState<string>();
  const saving = useRef(new Map<string, Card["position"]>());
  useEffect(() => {
    setNodes(previous => {
      const byId = new Map(previous.map(node => [node.id, node]));
      return cards.map(card => {
        const old = byId.get(card.id);
        return { ...card, measured: old?.measured,
          position: old && (old.dragging || saving.current.has(card.id)) ? old.position : card.position };
      });
    });
  }, [cards, setNodes]);

  async function persistPosition(node: Card) {
    if (!node.draggable) return;
    const position = node.position;
    saving.current.set(node.id, position);
    setError(undefined);
    try {
      const state = await savePosition(node.id, node.data.node.parentId, Math.round(position.x), Math.round(position.y));
      if (state.error) throw new Error(state.error);
    } catch (failure) {
      if (saving.current.get(node.id) !== position) return;
      setError(failure instanceof Error ? failure.message : tErrors("saveFailed"));
      const fallback = cards.find(card => card.id === node.id);
      if (fallback) setNodes(current => current.map(card => card.id === node.id ? { ...card, position: fallback.position } : card));
    } finally {
      if (saving.current.get(node.id) === position) saving.current.delete(node.id);
    }
  }

  const obstacles = useMemo(() => nodes.map(node => ({ ...node, measured: {
    width: node.measured?.width ?? cardWidth, height: node.measured?.height ?? 122,
  } })), [nodes]);
  const selection = nodes.map(node => ({ ...node, selected: node.id === selectedId }));
  const byId = new Map(obstacles.map(node => [node.id, node]));
  const edges = arrows.map(arrow => ({ ...arrow, selected: arrow.id === draft?.id }));
  const attachPorts = (arrow: Arrow) => {
    const source = byId.get(arrow.source);
    const target = byId.get(arrow.target);
    if (!source || !target) return arrow;
    const dx = target.position.x - source.position.x;
    const dy = target.position.y - source.position.y;
    const side = Math.abs(dx) >= columnGap - 36 && (arrow.selectable !== false || arrow.id === "draft");
    const out = side ? (dx > 0 ? Position.Right : Position.Left) : dy >= 0 ? Position.Bottom : Position.Top;
    const into = side ? (dx > 0 ? Position.Left : Position.Right) : dy >= 0 ? Position.Top : Position.Bottom;
    return { ...arrow,
      sourceHandle: portId("out", openPort(source, out, obstacles)),
      targetHandle: portId("in", openPort(target, into, obstacles)) };
  };
  if (draft?.sourceId && draft.targetId && byId.has(draft.sourceId) && byId.has(draft.targetId)) {
    const existing = edges.findIndex(edge => edge.id === draft.id);
    if (existing >= 0) edges.splice(existing, 1);
    edges.push({ id: "draft", source: draft.sourceId, target: draft.targetId, type: "routed",
      sourceHandle: "out", targetHandle: "in", label: tTopology("draftLabel"), selected: false, selectable: false, focusable: false,
      reconnectable: false, style: { stroke: "#347a3b", strokeDasharray: "5 4", strokeWidth: 2 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#347a3b" } });
  }
  const inner = nodes.filter(node => !node.data.external);
  const boundary = inner.length && (scope?.kind === "group" || scope?.kind === "system") ? {
    left: Math.min(...inner.map(node => node.position.x)) - 28,
    top: Math.min(...inner.map(node => node.position.y)) - 46,
    right: Math.max(...inner.map(node => node.position.x + cardWidth)) + 28,
    bottom: Math.max(...inner.map(node => node.position.y + (node.measured?.height ?? 122))) + 24,
  } : null;
  const connect = (connection: Connection, id?: string) => onDraft({ id, sourceId: connection.source, targetId: connection.target });

  return <div className="infra-map relative" aria-label={tTopology("mapAriaLabel")}>
    <EdgeRouting obstacles={obstacles}>
      <ReactFlow<Card, Arrow> nodes={selection} edges={edges.map(attachPorts)} nodeTypes={nodeTypes} edgeTypes={edgeTypes}
        onNodesChange={onNodesChange} onNodeDragStop={(_, node) => { void persistPosition(node); }}
        onNodeClick={(_, node) => onSelect(node.id)}
        onNodeDoubleClick={(_, node) => { if (!node.data.scope) router.push(nodeDestination(node.data.node)); }}
        onEdgeClick={(_, edge) => { if (edge.data?.link) onEditLink(edge.data.link.id); }}
        onConnect={connect}
        onReconnect={(edge, connection) => connect(connection, edge.id)}
        isValidConnection={connection => connection.source !== connection.target} nodesConnectable={editable}
        edgesReconnectable={editable} reconnectRadius={7} deleteKeyCode={null} multiSelectionKeyCode={null}
        disableKeyboardA11y zoomOnDoubleClick={false} minZoom={0.2} maxZoom={2}
        fitView fitViewOptions={fitOptions} colorMode="light">
        <FitPinnedNodes visiblePins={pinnedIds.filter(id => byId.has(id)).join(",")} />
        <Background variant={BackgroundVariant.Dots} gap={17} size={1.35} color="#bbc9b8" />
        {boundary && <ViewportPortal><div aria-hidden="true" className="infra-map-boundary"
          style={{ left: boundary.left, top: boundary.top, width: boundary.right - boundary.left, height: boundary.bottom - boundary.top }}>
          <span>{scope?.name}</span>
        </div></ViewportPortal>}
        <Controls position="bottom-right" orientation="horizontal" showInteractive={false}
          aria-label={tTopology("zoomAriaLabel")} />
      </ReactFlow>
    </EdgeRouting>
    {!visible.length && scope?.kind !== "service" && scope?.kind !== "project" &&
      <p className="pointer-events-none absolute inset-x-7 bottom-12 text-center text-sm text-muted">
        {candidates.length ? tTopology("noFilterMatches") : tTopology("noEntriesOnLevel")}
      </p>}
    {error && <p role="alert" className="absolute inset-x-3 top-3 rounded border border-red-200 bg-red-50 p-2 text-sm text-red-900">{error}</p>}
  </div>;
}
