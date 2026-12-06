"use client";

import { createContext, useContext, useMemo, type ReactNode } from "react";
import { BaseEdge, Position, type Edge, type EdgeProps, type Node, type XYPosition } from "@xyflow/react";
import { SmartEdgeProvider, isDirectPathBlocked, useSmartEdgePath } from "@tisoap/react-flow-smart-edge";

type RouteData = { lane?: number; labelPosition?: number };
const routingNodes = createContext<Node[]>([]);
const portOffsets = {
  [Position.Top]: { x: 0, y: -1 }, [Position.Bottom]: { x: 0, y: 1 },
  [Position.Left]: { x: -1, y: 0 }, [Position.Right]: { x: 1, y: 0 },
};
const sides = [Position.Right, Position.Left, Position.Bottom, Position.Top];

export function portId(type: "in" | "out", side: Position) {
  if ((type === "in" && side === Position.Top) || (type === "out" && side === Position.Bottom)) return type;
  return `${type}-${side}`;
}

export function openPort(node: Node, preferred: Position, obstacles: Node[]) {
  const { x, y } = node.position;
  const width = node.measured?.width ?? 0;
  const height = node.measured?.height ?? 0;
  return [preferred, ...sides.filter(side => side !== preferred)].find(side => {
    const offset = portOffsets[side];
    const port = { x: x + width * (1 + offset.x) / 2, y: y + height * (1 + offset.y) / 2 };
    return !isDirectPathBlocked(port, portExit(port, side, 24), obstacles, { nodePadding: 0, excludeNodeIds: [node.id] });
  }) ?? preferred;
}

export function EdgeRouting({ obstacles, children }: { obstacles: Node[]; children: ReactNode }) {
  const options = useMemo(() => {
    const xs = obstacles.flatMap(node => [node.position.x, node.position.x + (node.measured?.width ?? 0)]);
    const ys = obstacles.flatMap(node => [node.position.y, node.position.y + (node.measured?.height ?? 0)]);
    // Keep the worker's grid bounded even when cards have been placed far apart.
    const extent = Math.max(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys));
    return { routeOnlyWhenBlocked: false, routeWhileDragging: true, gridRatio: Math.max(4, Math.ceil(extent / 1000)), nodePadding: 8 };
  }, [obstacles]);
  return <routingNodes.Provider value={obstacles}>
    <SmartEdgeProvider nodes={obstacles} options={options}>{children}</SmartEdgeProvider>
  </routingNodes.Provider>;
}

function simplify(points: XYPosition[]) {
  const result: XYPosition[] = [];
  for (const point of points) {
    const last = result[result.length - 1];
    const before = result[result.length - 2];
    if (last && last.x === point.x && last.y === point.y) continue;
    if (before && ((before.x === last.x && last.x === point.x && (last.y - before.y) * (point.y - last.y) > 0) ||
      (before.y === last.y && last.y === point.y && (last.x - before.x) * (point.x - last.x) > 0))) result.pop();
    result.push(point);
  }
  return result;
}

function portExit(point: XYPosition, side: Position, distance = 12) {
  const offset = portOffsets[side];
  return { x: point.x + offset.x * distance, y: point.y + offset.y * distance };
}

function leavesPort(port: XYPosition, next: XYPosition, side: Position) {
  const offset = portOffsets[side];
  return (next.x - port.x) * offset.x + (next.y - port.y) * offset.y > 0;
}

function labelPoint(points: XYPosition[], nodes: Node[], text: string, fraction: number) {
  let total = 0;
  const segments = points.slice(1).map((end, index) => {
    const start = points[index];
    const length = Math.hypot(end.x - start.x, end.y - start.y);
    const segment = { start, end, length, offset: total };
    total += length;
    return segment;
  });
  const wanted = total * fraction;
  const halfWidth = text.length * 2.85 + 7;
  const halfHeight = 12;
  const candidates = segments.flatMap(({ start, end, length, offset }) =>
    [Math.min(0.9, Math.max(0.1, (wanted - offset) / length)), 0.5, 0.4, 0.6].map(ratio => ({
      x: start.x + (end.x - start.x) * ratio, y: start.y + (end.y - start.y) * ratio,
      distance: Math.abs(offset + length * ratio - wanted),
    }))).sort((a, b) => a.distance - b.distance);
  const shifts = [{ x: 0, y: 0 }, { x: 0, y: -18 }, { x: 0, y: 18 },
    { x: halfWidth + 6, y: 0 }, { x: -halfWidth - 6, y: 0 }];
  for (const shift of shifts) {
    const point = candidates.find(({ x, y }) => nodes.every(node =>
      x + shift.x + halfWidth <= node.position.x || x + shift.x - halfWidth >= node.position.x + (node.measured?.width ?? 0) ||
      y + shift.y + halfHeight <= node.position.y || y + shift.y - halfHeight >= node.position.y + (node.measured?.height ?? 0)));
    if (point) return { x: point.x + shift.x, y: point.y + shift.y };
  }
}

export function RoutedEdge(props: EdgeProps<Edge<RouteData>>) {
  const nodes = useContext(routingNodes);
  const { route } = useSmartEdgePath({ ...props, preset: "step", options: props.data?.lane ? { nodePadding: 8 + Math.min(props.data.lane * 3, 12) } : undefined });
  const source = { x: props.sourceX, y: props.sourceY };
  const target = { x: props.targetX, y: props.targetY };

  function clear(points: XYPosition[]) {
    if (points.length < 2 || !leavesPort(source, points[1], props.sourcePosition) ||
      !leavesPort(target, points[points.length - 2], props.targetPosition)) return false;
    return points.slice(1).every((point, index) => {
      // Only the segment attached to a port may touch that card.
      const except = [];
      if (index === 0) except.push(props.source);
      if (index === points.length - 2) except.push(props.target);
      return !isDirectPathBlocked(points[index], point, nodes, { nodePadding: 0, excludeNodeIds: except });
    });
  }

  let points = route?.kind === "routed"
    ? simplify([source, ...route.points.map(([x, y]) => ({ x, y })), target])
    : [];
  if (points.length < 2 || !clear(points)) {
    const start = portExit(source, props.sourcePosition);
    const end = portExit(target, props.targetPosition);
    points = [[source, target], ...[{ x: start.x, y: end.y }, { x: end.x, y: start.y }]
      .map(corner => simplify([source, start, corner, end, target]))]
      .find(clear) ?? [];
  }
  // With overlapping cards a port may be covered. Wait for room instead of drawing through the obstruction.
  if (!points.length) return null;
  const label = typeof props.label === "string" ? labelPoint(points, nodes, props.label, props.data?.labelPosition ?? 0.5) : undefined;
  const path = points.map(({ x, y }, index) => `${index ? "L" : "M"} ${x} ${y}`).join(" ");
  return <BaseEdge id={props.id} path={path} markerStart={props.markerStart} markerEnd={props.markerEnd}
    label={label && props.label} labelX={label?.x} labelY={label?.y}
    labelStyle={{ fill: props.style?.stroke, fontSize: 11, fontWeight: 600 }}
    labelBgStyle={{ fill: "#fff" }} labelBgPadding={[6, 4]} labelBgBorderRadius={5}
    style={{ ...props.style, strokeWidth: props.selected ? 3 : props.style?.strokeWidth }} />;
}
