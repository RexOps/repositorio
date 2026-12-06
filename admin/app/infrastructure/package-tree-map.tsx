"use client";

import { useFormatter, useTranslations } from "next-intl";
import { useEffect, useMemo, useRef } from "react";
import {
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useNodesInitialized,
  useReactFlow,
  useViewport,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Box, ChevronDown, ChevronUp, Focus, GitFork, Minus, Plus, ShieldAlert, X } from "lucide-react";
import { severities } from "./model";
import { severityStyle } from "./ui";
import { EdgeRouting, RoutedEdge } from "./routed-edge";
import {
  SMART_ROUTING_NODE_LIMIT,
  UNLINKED_GROUP_ID,
  type OriginPathSummary,
  type PackageTreeMode,
  type PositionedNode,
  type SeveritySummary,
  type VisibleTreeEdge,
} from "./package-tree-model";

type CardNodeData = PositionedNode & {
  scanned: boolean;
  treeMode: PackageTreeMode;
  onToggleExpand: (id: string) => void;
};

type BatchNodeData = PositionedNode & {
  parentId: string;
  remainingCount: number;
  treeMode: PackageTreeMode;
  onLoadMore: (parentId: string) => void;
};

type PkgCardNode = Node<CardNodeData, "pkgCard">;
type PkgBatchNode = Node<BatchNodeData, "pkgBatch">;
type TreeFlowNode = PkgCardNode | PkgBatchNode;

const edgeTypes = { routed: RoutedEdge };
const fitOptions = { padding: 0.16, maxZoom: 1 };

function formatSubtreeSeveritySummary(
  summary: SeveritySummary,
  tSev: ReturnType<typeof useTranslations<"infrastructure.severityLabels">>,
): string {
  const parts: string[] = [];
  for (const level of severities) {
    const count = summary.counts[level];
    if (count) parts.push(`${count} ${tSev(level)}`);
  }
  return parts.slice(0, 2).join(" · ");
}

function cardTone(data: CardNodeData): string {
  if (data.role === "focus") return "border-red-400 bg-red-50/70 text-ink";
  if (data.role === "root" && data.treeMode === "dependents") return "border-brand/40 bg-mint/45 text-ink";
  if (data.role === "dependent_direct") return "border-indigo-300 bg-indigo-50/80 text-indigo-950";
  if (data.role === "dependent_indirect") return "border-slate-300 bg-slate-50 text-slate-900";
  if (data.isCollapsedBranch && data.treeMode === "dependents") return "border-stone-300 bg-stone-50 text-ink";
  if (data.ownSeverity.maxSeverity === "CRITICAL" || data.subtreeSeverity.maxSeverity === "CRITICAL") {
    return "border-red-300 bg-white text-ink";
  }
  if (data.ownSeverity.maxSeverity === "HIGH" || data.subtreeSeverity.maxSeverity === "HIGH") {
    return "border-indigo-300 bg-white text-ink";
  }
  return "border-line bg-white text-ink";
}

function roleBadge(
  data: CardNodeData,
  t: ReturnType<typeof useTranslations<"infrastructure.packageTree">>,
): { label: string; className: string } {
  if (data.role === "focus") {
    return { label: t("roles.focus"), className: "bg-red-700 text-white" };
  }
  if (data.role === "root") {
    return { label: t("roles.root"), className: "bg-mint text-brand-strong" };
  }
  if (data.role === "dependent_direct") {
    return { label: t("roles.dependent_direct"), className: "bg-indigo-100 text-indigo-900" };
  }
  if (data.role === "dependent_indirect") {
    return { label: t("roles.dependent_indirect"), className: "bg-slate-200 text-slate-800" };
  }
  if (data.role === "unlinked") {
    return { label: t("roles.unlinked"), className: "bg-stone-100 text-stone-700" };
  }
  if (data.role === "direct") {
    return { label: t("roles.direct"), className: "border border-line bg-canvas text-muted" };
  }
  return { label: t("roles.transitive"), className: "border border-line bg-canvas text-muted" };
}

function PackageTreeCard({ data, selected }: NodeProps<PkgCardNode>) {
  const t = useTranslations("infrastructure.packageTree");
  const tSev = useTranslations("infrastructure.severityLabels");
  const format = useFormatter();

  const badge = roleBadge(data, t);
  const ownMax = data.ownSeverity.maxSeverity;
  const subtreeMax = data.subtreeSeverity.maxSeverity;
  const showRedRing = data.role === "focus" || ownMax === "CRITICAL";
  const ringClass = selected
    ? showRedRing
      ? "ring-2 ring-red-600 ring-offset-2"
      : "ring-2 ring-brand ring-offset-2"
    : "";
  const stackedClass = data.hasChildren && !data.expanded ? "infra-pkg-card-stacked" : "";

  const displayName =
    data.kind === "group" && data.id === UNLINKED_GROUP_ID
      ? t("unlinkedGroupName")
      : data.role === "root" && !data.name
      ? t("defaultRootName")
      : data.name;

  const computedSubtitle =
    data.role === "root" && data.treeMode === "dependencies"
      ? t("rootSubtitle", {
          total: format.number(data.totalPackageCount ?? 0),
          manifests: data.manifestCount ?? 0,
          direct: data.directChildCount,
        })
      : data.role === "root" && data.treeMode === "dependents"
      ? t("reverseRootSubtitle", {
          focus: data.focusLabel ?? "",
          total: data.originPathTotal ?? 0,
          truncated: data.originPathTruncated ? "+" : "",
        })
      : data.kind === "group" && data.id === UNLINKED_GROUP_ID
      ? t("unlinkedSubtitle", { count: data.directChildCount })
      : data.role === "dependent_indirect" && data.viaName
      ? t("reverseViaSubtitle", { via: data.viaName })
      : data.subtitle;

  const expandText = data.hasChildren
    ? data.treeMode === "dependents"
      ? data.expanded
        ? t("expandLabelRevExpanded", {
            singleRoot: String(Boolean(data.singleRootChild)),
            count: data.directChildCount,
          })
        : t("expandLabelRevCollapsed", { count: data.descendantCount })
      : data.expanded
      ? String(data.directChildCount)
      : t("expandLabelDep", { count: data.descendantCount })
    : undefined;

  return (
    <article className={`infra-pkg-card ${cardTone(data)} ${ringClass} ${stackedClass}`}>
      <Handle type="target" position={Position.Top} isConnectable={false} />
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            {data.role === "root" && <Box size={14} className="shrink-0 text-brand-strong" aria-hidden="true" />}
            <h3 title={displayName} className="truncate font-mono text-xs font-semibold">
              {displayName}
            </h3>
            {data.version && data.role !== "root" && (
              <span className="shrink-0 font-mono text-[11px] text-muted" title={data.version}>
                {data.version}
              </span>
            )}
          </div>
          {computedSubtitle && data.role !== "root" && (
            <p className="mt-0.5 truncate font-mono text-[11px] text-muted" title={computedSubtitle}>
              {computedSubtitle}
            </p>
          )}
        </div>
        <span className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] leading-4 font-medium ${badge.className}`}>
          {badge.label}
        </span>
      </div>

      {data.role === "root" && data.treeMode === "dependents" && (
        <div className="mt-2 grid gap-1">
          <span className="inline-flex w-fit rounded border border-line bg-white px-1.5 py-0.5 text-[10px] font-medium text-muted">
            {t("affectedComponent")}
          </span>
          {computedSubtitle && (
            <p className="line-clamp-2 text-[11px] leading-tight text-muted" title={computedSubtitle}>
              {computedSubtitle}
            </p>
          )}
        </div>
      )}

      {data.role === "root" && data.treeMode === "dependencies" && (
        <p className="mt-2 truncate text-[11px] text-muted" title={computedSubtitle}>
          {computedSubtitle}
        </p>
      )}

      {data.role !== "root" && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
          {data.ownSeverity.total > 0 && ownMax ? (
            <span
              className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${severityStyle[ownMax]}`}
            >
              {ownMax === "CRITICAL" && <ShieldAlert size={11} aria-hidden="true" />}
              {t("cveBadge", { severity: tSev(ownMax), count: data.ownSeverity.total })}
            </span>
          ) : data.subtreeSeverity.total > 0 && subtreeMax ? (
            <span
              className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${severityStyle[subtreeMax]}`}
            >
              {formatSubtreeSeveritySummary(data.subtreeSeverity, tSev)}
            </span>
          ) : (
            <span className="text-[11px] text-muted">{data.scanned ? t("noCves") : t("notScanned")}</span>
          )}
          {data.isManifest && data.role !== "dependent_direct" && data.role !== "dependent_indirect" && (
            <span className="rounded bg-canvas px-1.5 py-0.5 text-[10px] text-muted">{t("manifest")}</span>
          )}
        </div>
      )}

      {data.hasChildren && expandText && (
        <button
          type="button"
          className="infra-pkg-expand-pill nodrag nopan"
          aria-expanded={data.expanded}
          aria-label={data.expanded ? t("collapseNode", { name: displayName }) : t("expandNode", { name: displayName })}
          data-testid={`tree-toggle-${data.id}`}
          onClick={event => {
            event.stopPropagation();
            data.onToggleExpand(data.id);
          }}
        >
          {data.expanded ? <ChevronUp size={12} aria-hidden="true" /> : <ChevronDown size={12} aria-hidden="true" />}
          <span>{expandText}</span>
        </button>
      )}
      <Handle type="source" position={Position.Bottom} isConnectable={false} />
    </article>
  );
}

function PackageBatchCard({ data }: NodeProps<PkgBatchNode>) {
  const t = useTranslations("infrastructure.packageTree");
  const label =
    data.treeMode === "dependents"
      ? t("loadMoreRev", { count: data.remainingCount })
      : t("loadMoreDep", { count: data.remainingCount });

  return (
    <div className="flex h-full w-full items-center justify-center">
      <Handle type="target" position={Position.Top} isConnectable={false} />
      <button
        type="button"
        className="nodrag nopan w-full rounded-lg border border-dashed border-brand/50 bg-mint/40 px-3 py-2 text-center text-xs font-medium text-brand-strong hover:bg-mint"
        onClick={event => {
          event.stopPropagation();
          data.onLoadMore(data.parentId);
        }}
      >
        {label}
      </button>
    </div>
  );
}

const nodeTypes = {
  pkgCard: PackageTreeCard,
  pkgBatch: PackageBatchCard,
};

function TreeViewportControls({
  treeMode,
  hasCves,
  allReverseExpanded,
  onCollapseAll,
  onExpandCvePaths,
  onToggleReverseAll,
}: {
  treeMode: PackageTreeMode;
  hasCves: boolean;
  allReverseExpanded: boolean;
  onCollapseAll: () => void;
  onExpandCvePaths: () => void;
  onToggleReverseAll: () => void;
}) {
  const t = useTranslations("infrastructure.packageTree");
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const { zoom } = useViewport();
  const btnClass =
    "inline-flex min-h-8 items-center gap-1 rounded-md border border-line bg-white px-2.5 py-1 text-xs font-medium text-ink hover:bg-mint disabled:opacity-45";

  return (
    <div className="flex flex-wrap items-center gap-2">
      {treeMode === "dependencies" ? (
        <>
          <button type="button" className={btnClass} onClick={onCollapseAll}>
            {t("collapseAll")}
          </button>
          <button type="button" className={btnClass} disabled={!hasCves} onClick={onExpandCvePaths}>
            {t("onlyCvePaths")}
          </button>
        </>
      ) : (
        <button type="button" className={btnClass} onClick={onToggleReverseAll}>
          {allReverseExpanded ? t("collapseAll") : t("expandAll")}
        </button>
      )}
      <div className="inline-flex items-center rounded-md border border-line bg-white text-xs" role="group" aria-label={t("zoomAriaLabel")}>
        <button
          type="button"
          className="inline-flex h-8 w-8 items-center justify-center border-r border-line hover:bg-mint"
          aria-label={t("zoomOut")}
          onClick={() => void zoomOut({ duration: 150 })}
        >
          <Minus size={13} aria-hidden="true" />
        </button>
        <span className="min-w-12 px-2 text-center font-mono text-xs tabular-nums">{Math.round(zoom * 100)}%</span>
        <button
          type="button"
          className="inline-flex h-8 w-8 items-center justify-center border-l border-line hover:bg-mint"
          aria-label={t("zoomIn")}
          onClick={() => void zoomIn({ duration: 150 })}
        >
          <Plus size={13} aria-hidden="true" />
        </button>
      </div>
      <button
        type="button"
        className={btnClass}
        onClick={() => void fitView({ ...fitOptions, duration: 200 })}
      >
        <Focus size={13} aria-hidden="true" />
        {t("fitView")}
      </button>
    </div>
  );
}

function AutoFitController({
  centerRequest,
  visibleIds,
  layoutSignature,
}: {
  centerRequest: { nodeId?: string; seq: number };
  visibleIds: ReadonlySet<string>;
  layoutSignature: string;
}) {
  const { fitView } = useReactFlow();
  const initialized = useNodesInitialized();
  const lastSeqRef = useRef(-1);
  const lastSigRef = useRef("");

  useEffect(() => {
    if (!initialized || !visibleIds.size) return;
    const seqChanged = centerRequest.seq !== lastSeqRef.current;
    const sigChanged = layoutSignature !== lastSigRef.current;
    if (!seqChanged && !sigChanged) return;

    lastSeqRef.current = centerRequest.seq;
    lastSigRef.current = layoutSignature;

    const reducedMotion =
      typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const duration = reducedMotion ? 0 : 200;

    if (seqChanged && centerRequest.nodeId && visibleIds.has(centerRequest.nodeId)) {
      void fitView({
        nodes: [{ id: centerRequest.nodeId }],
        padding: 0.65,
        maxZoom: 1,
        duration,
      });
    } else {
      void fitView({ ...fitOptions, duration });
    }
  }, [initialized, centerRequest, visibleIds, layoutSignature, fitView]);

  return null;
}

export type PackageTreeMapProps = {
  treeMode: PackageTreeMode;
  positioned: PositionedNode[];
  edges: VisibleTreeEdge[];
  selectedId?: string;
  scanned: boolean;
  hasCves: boolean;
  focusNode?: { id: string; name: string; version: string };
  originSummary?: OriginPathSummary;
  allReverseExpanded?: boolean;
  centerRequest: { nodeId?: string; seq: number };
  onSelect: (id: string) => void;
  onToggleExpand: (id: string) => void;
  onLoadMore: (parentId: string) => void;
  onCollapseAll: () => void;
  onExpandCvePaths: () => void;
  onToggleReverseAll: () => void;
  onExitFocus: () => void;
};

function PackageTreeMapInner({
  treeMode,
  positioned,
  edges,
  selectedId,
  scanned,
  hasCves,
  focusNode,
  originSummary,
  allReverseExpanded = false,
  centerRequest,
  onSelect,
  onToggleExpand,
  onLoadMore,
  onCollapseAll,
  onExpandCvePaths,
  onToggleReverseAll,
  onExitFocus,
}: PackageTreeMapProps) {
  const t = useTranslations("infrastructure.packageTree");
  const useSmartRouting = positioned.length > 0 && positioned.length <= SMART_ROUTING_NODE_LIMIT;

  const flowNodes: TreeFlowNode[] = useMemo(
    () =>
      positioned.map(node => {
        if (node.kind === "batch") {
          return {
            id: node.id,
            type: "pkgBatch" as const,
            position: { x: node.x, y: node.y },
            data: {
              ...node,
              parentId: node.parentId ?? "",
              remainingCount: node.remainingCount ?? 0,
              treeMode,
              onLoadMore,
            },
            style: { width: node.width, height: node.height },
            measured: { width: node.width, height: node.height },
            draggable: false,
            selectable: false,
            connectable: false,
            zIndex: 2,
          };
        }
        const ariaName =
          node.kind === "group" && node.id === UNLINKED_GROUP_ID
            ? t("unlinkedGroupName")
            : node.role === "root" && !node.name
            ? t("defaultRootName")
            : node.name;
        return {
          id: node.id,
          type: "pkgCard" as const,
          position: { x: node.x, y: node.y },
          selected: Boolean(node.componentId && node.componentId === selectedId),
          data: {
            ...node,
            scanned,
            treeMode,
            onToggleExpand,
          },
          style: { width: node.width, height: node.height },
          measured: { width: node.width, height: node.height },
          draggable: false,
          connectable: false,
          zIndex: 2,
          ariaLabel: `${ariaName}${node.version ? ` ${node.version}` : ""}`,
        };
      }),
    [positioned, selectedId, scanned, treeMode, onToggleExpand, onLoadMore, t],
  );

  const flowEdges: Edge[] = useMemo(
    () =>
      edges.map(edge => {
        const stroke = edge.highlighted
          ? "#8b2635"
          : edge.dashed
          ? "#6c7a6e"
          : "#415b45";
        return {
          id: edge.id,
          source: edge.source,
          target: edge.target,
          type: useSmartRouting ? "routed" : "smoothstep",
          selectable: false,
          focusable: false,
          reconnectable: false,
          zIndex: 1,
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 14, height: 14 },
          style: {
            stroke,
            strokeWidth: edge.highlighted ? 2.1 : 1.6,
            strokeDasharray: edge.dashed ? "5 4" : undefined,
          },
        };
      }),
    [edges, useSmartRouting],
  );

  const obstacles = useMemo(
    () => (useSmartRouting ? flowNodes : []),
    [useSmartRouting, flowNodes],
  );

  const visibleIds = useMemo(() => new Set(positioned.map(node => node.id)), [positioned]);
  const layoutSignature = useMemo(
    () => `${treeMode}:${positioned.map(n => `${n.id}@${Math.round(n.x)},${Math.round(n.y)}`).join("|")}`,
    [treeMode, positioned],
  );

  const flowCanvas = (
    <ReactFlow
      nodes={flowNodes}
      edges={flowEdges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodeClick={(_, node) => {
        if (node.type === "pkgCard" && node.data.componentId) {
          onSelect(node.data.componentId);
        }
      }}
      nodesDraggable={false}
      nodesConnectable={false}
      edgesReconnectable={false}
      deleteKeyCode={null}
      multiSelectionKeyCode={null}
      minZoom={0.12}
      maxZoom={2}
      zoomOnDoubleClick={false}
      fitView
      fitViewOptions={fitOptions}
      colorMode="light"
    >
      <AutoFitController centerRequest={centerRequest} visibleIds={visibleIds} layoutSignature={layoutSignature} />
    </ReactFlow>
  );

  return (
    <div className="grid">
      {treeMode === "dependents" && focusNode && (
        <div
          className="flex flex-wrap items-center gap-2 border-b border-line bg-red-50/60 px-4 py-2.5 text-sm"
          aria-label={t("focusBarAriaLabel")}
        >
          <span className="inline-flex items-center gap-1.5 rounded-md bg-red-700 px-2.5 py-1 text-xs font-medium text-white">
            <GitFork size={13} aria-hidden="true" />
            {t("requiredBy")}
          </span>
          <span className="text-xs text-muted">{t("focusLabel")}</span>
          <span className="rounded border border-line bg-white px-2 py-0.5 font-mono text-xs font-medium">
            {focusNode.name}
            {focusNode.version ? ` · ${focusNode.version}` : ""}
          </span>
          {originSummary && (
            <span className="rounded-md bg-mint px-2.5 py-0.5 text-xs font-medium text-brand-strong">
              {t("originSummary", {
                total: originSummary.totalFound,
                truncated: originSummary.truncated ? "+" : "",
                callers: originSummary.directCallerCount,
                depth: originSummary.maxDepth,
              })}
            </span>
          )}
          <button
            type="button"
            className="ml-auto inline-flex min-h-8 items-center gap-1 rounded-md border border-line bg-white px-2.5 py-1 text-xs font-medium hover:bg-mint"
            onClick={onExitFocus}
          >
            <X size={13} aria-hidden="true" />
            {t("exitFocus")}
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-canvas/50 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="text-xs font-semibold tracking-wide text-muted uppercase">
            {treeMode === "dependencies" ? t("dependenciesTitle") : t("dependentsTitle")}
          </span>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
            <span className="inline-flex items-center gap-1.5">
              <span className="infra-pkg-key" aria-hidden="true" />
              {treeMode === "dependencies" ? t("legendDirect") : t("legendRequiredBy")}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="infra-pkg-key infra-pkg-key-dashed" aria-hidden="true" />
              {treeMode === "dependencies" ? t("legendTransitive") : t("legendCollapsed")}
            </span>
          </div>
        </div>
        <TreeViewportControls
          treeMode={treeMode}
          hasCves={hasCves}
          allReverseExpanded={allReverseExpanded}
          onCollapseAll={onCollapseAll}
          onExpandCvePaths={onExpandCvePaths}
          onToggleReverseAll={onToggleReverseAll}
        />
      </div>

      {positioned.length === 0 ? (
        <p className="p-6 text-sm text-muted">{t("noFilterMatches")}</p>
      ) : (
        <div
          className="infra-pkg-tree-map"
          aria-label={treeMode === "dependencies" ? t("dependenciesTitle") : t("dependentsTitle")}
        >
          {useSmartRouting ? <EdgeRouting obstacles={obstacles}>{flowCanvas}</EdgeRouting> : flowCanvas}
        </div>
      )}
    </div>
  );
}

export function PackageTreeMap(props: PackageTreeMapProps) {
  return (
    <ReactFlowProvider>
      <PackageTreeMapInner {...props} />
    </ReactFlowProvider>
  );
}
