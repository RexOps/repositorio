"use client";

import { useTranslations } from "next-intl";
import { useMemo } from "react";
import { Handle, MarkerType, Position, ReactFlow, Controls, type Edge, type Node, type NodeProps } from "@xyflow/react";
import { Server, Workflow } from "lucide-react";
import { hierarchy, type Affected, type InfraNode } from "./model";
import { EdgeRouting, RoutedEdge } from "./routed-edge";

export const impactStatusTone = {
  source: { tone: "border-red-300 bg-red-50 text-red-950", badge: "bg-red-100 text-red-900", dot: "bg-red-600" },
  direct: { tone: "border-indigo-300 bg-indigo-50 text-indigo-950", badge: "bg-indigo-100 text-indigo-900", dot: "bg-indigo-600" },
  indirect: { tone: "border-slate-300 bg-slate-50 text-slate-900", badge: "bg-slate-200 text-slate-800", dot: "bg-slate-600" },
  possible: { tone: "border-amber-300 bg-amber-50 text-amber-950", badge: "bg-amber-100 text-amber-950", dot: "bg-amber-600" },
};
export type ImpactStatus = keyof typeof impactStatusTone;
type Tree = ReturnType<typeof hierarchy>;
type Entry = { node: InfraNode; step?: Affected; via?: string };
type Owner = { team: string; system?: string };
type ImpactNode = Node<Entry, "impactCard">;
type OwnershipNode = Node<Owner, "ownership">;

const cardWidth = 212;
const cardHeight = 90;
const cardGap = 10;
const framePadding = 12;
const frameTop = 32;
const frameGap = 24;
const rowGap = 48;
const pathColor = "#415b45";
const possibleColor = "#926715";

export function statusOf(step?: Affected): ImpactStatus {
  return !step ? "source" : step.possible ? "possible" : step.depth === 1 ? "direct" : "indirect";
}

function ImpactCard({ data, selected }: NodeProps<ImpactNode>) {
  const t = useTranslations("infrastructure.impactMap");
  const tReasons = useTranslations("infrastructure.outageReasons");
  const { node, step, via } = data;
  const kind = statusOf(step);
  const status = impactStatusTone[kind];
  const Icon = node.kind === "system" ? Server : Workflow;
  return <article className={`infra-impact-card ${status.tone} ${selected ? "ring-2 ring-current ring-offset-2" : ""}`}>
    <Handle type="target" position={Position.Top} isConnectable={false} />
    <h3 title={node.name} className="flex items-center gap-2 font-mono text-sm font-semibold">
      <Icon className="shrink-0" size={15} aria-hidden="true" /><span className="truncate">{node.name}</span>
    </h3>
    <p className={`mt-1 inline-block rounded px-1.5 py-0.5 text-[11px] leading-4 font-medium ${status.badge}`}>{t(`status.${kind}`)}</p>
    {via && <p title={step ? tReasons(step.reason) : undefined} className="mt-1 truncate text-[11px] leading-tight">{t("via", { name: via })}</p>}
    <Handle type="source" position={Position.Bottom} isConnectable={false} />
  </article>;
}

function Ownership({ data }: NodeProps<OwnershipNode>) {
  return <div className="infra-impact-owner" aria-hidden="true">
    <span className="min-w-0 truncate text-xs font-medium" title={data.team}>{data.team}</span>
    {data.system && <span className="min-w-0 truncate font-mono text-xs text-muted" title={data.system}>{data.system}</span>}
  </div>;
}

const nodeTypes = { impactCard: ImpactCard, ownership: Ownership };
const edgeTypes = { routed: RoutedEdge };
const fitOptions = { padding: 0.14, maxZoom: 1 };

function impactLayout(
  source: InfraNode,
  report: Affected[],
  tree: Tree,
  unassignedLabel: string,
  statusLabels: Record<ImpactStatus, string>,
) {
  type Frame = Owner & { entries: Entry[] };
  const stages = new Map<number, Map<string, Frame>>();
  function add(node: InfraNode, step?: Affected) {
    const depth = step?.depth ?? 0;
    const ancestry = tree.ancestry(node);
    const team = ancestry[0].kind === "group" ? ancestry[0].name : unassignedLabel;
    const system = ancestry.find(entry => entry.kind === "system");
    const owner = system?.id ?? ancestry[0].id;
    const stage = stages.get(depth) ?? new Map<string, Frame>();
    const frame = stage.get(owner) ?? { team, system: system?.name, entries: [] };
    frame.entries.push({ node, step, via: step ? tree.byId.get(step.from)?.name : undefined });
    stage.set(owner, frame);
    stages.set(depth, stage);
  }
  add(source);
  for (const step of report) {
    const node = tree.byId.get(step.id);
    if (node) add(node, step);
  }

  const nodes: (ImpactNode | OwnershipNode)[] = [];
  let y = 0;
  for (const [depth, stage] of [...stages.entries()].sort(([a], [b]) => a - b)) {
    const frames = [...stage.entries()].map(([key, frame]) => {
      const columns = Math.min(3, frame.entries.length);
      const rows = Math.ceil(frame.entries.length / columns);
      const cardsWidth = columns * cardWidth + (columns - 1) * cardGap;
      return {
        ...frame, id: `owner-${depth}-${key}`, columns, cardsWidth,
        width: Math.max(270, cardsWidth + framePadding * 2),
        height: frameTop + framePadding + rows * cardHeight + (rows - 1) * cardGap,
      };
    });
    let x = -(frames.reduce((width, frame) => width + frame.width, 0) + (frames.length - 1) * frameGap) / 2;
    for (const frame of frames) {
      nodes.push({
        id: frame.id, type: "ownership", position: { x, y }, data: { team: frame.team, system: frame.system },
        style: { width: frame.width, height: frame.height, pointerEvents: "none" },
        draggable: false, selectable: false, focusable: false, ariaRole: "presentation",
      });
      frame.entries.forEach((entry, index) => {
        nodes.push({
          id: entry.node.id, type: "impactCard", parentId: frame.id, data: entry, extent: "parent",
          position: { x: (frame.width - frame.cardsWidth) / 2 + (index % frame.columns) * (cardWidth + cardGap), y: frameTop + Math.floor(index / frame.columns) * (cardHeight + cardGap) },
          style: { width: cardWidth, height: cardHeight }, measured: { width: cardWidth, height: cardHeight },
          draggable: false, connectable: false, zIndex: 2,
          ariaLabel: `${entry.node.name} · ${statusLabels[statusOf(entry.step)]}`,
        });
      });
      x += frame.width + frameGap;
    }
    y += Math.max(...frames.map(frame => frame.height)) + rowGap;
  }
  return nodes;
}

export function ImpactMap({ source, report, tree, selectedId, path, onSelect }: {
  source: InfraNode; report: Affected[]; tree: Tree; selectedId: string; path: string[]; onSelect: (id: string) => void;
}) {
  const t = useTranslations("infrastructure.impactMap");
  const tCommon = useTranslations("common");
  const unassignedLabel = tCommon("unassigned");
  const statusLabels = useMemo<Record<ImpactStatus, string>>(() => ({
    source: t("status.source"),
    direct: t("status.direct"),
    indirect: t("status.indirect"),
    possible: t("status.possible"),
  }), [t]);
  const layout = useMemo(
    () => impactLayout(source, report, tree, unassignedLabel, statusLabels),
    [source, report, tree, unassignedLabel, statusLabels],
  );
  const obstacles = useMemo(() => {
    const frames = new Map(layout.map(node => [node.id, node.position]));
    return layout.flatMap(node => {
      if (node.type !== "impactCard") return [];
      const parent = frames.get(node.parentId ?? "");
      return [{ ...node, parentId: undefined, position: { x: node.position.x + (parent?.x ?? 0), y: node.position.y + (parent?.y ?? 0) } }];
    });
  }, [layout]);
  const nodes = layout.map(node => ({ ...node, selected: node.id === selectedId }));
  const pathIds = new Set(path);
  const edges: Edge[] = report.map(step => {
    const color = step.possible ? possibleColor : pathIds.has(step.id) ? "#25602b" : pathColor;
    return {
      id: `impact-${step.id}`, source: step.from, target: step.id, type: "routed",
      selectable: false, focusable: false, reconnectable: false, zIndex: 1,
      ariaLabel: `${tree.byId.get(step.from)?.name} → ${tree.byId.get(step.id)?.name} · ${step.possible ? t("possiblePath") : t("confirmedPath")}`,
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 15, height: 15 },
      style: { stroke: color, strokeWidth: pathIds.has(step.id) ? 2.8 : 1.8,
        strokeDasharray: step.possible ? "6 5" : undefined, opacity: pathIds.size && !pathIds.has(step.id) ? 0.34 : 1 },
    };
  });

  return <div className="infra-map infra-impact-map" aria-label={t("mapAriaLabel")}>
    <EdgeRouting obstacles={obstacles}>
      <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} edgeTypes={edgeTypes} onNodeClick={(_, node) => onSelect(node.id)}
        onNodesChange={changes => {
          const picked = changes.find(change => change.type === "select" && change.selected);
          if (picked?.type === "select") onSelect(picked.id);
        }}
        nodesDraggable={false} nodesConnectable={false} edgesReconnectable={false} deleteKeyCode={null}
        multiSelectionKeyCode={null} minZoom={0.12} maxZoom={2} zoomOnDoubleClick={false} fitView fitViewOptions={fitOptions}
        colorMode="light">
        <Controls position="bottom-right" orientation="horizontal" showInteractive={false} aria-label={t("zoomAriaLabel")} />
      </ReactFlow>
    </EdgeRouting>
  </div>;
}
