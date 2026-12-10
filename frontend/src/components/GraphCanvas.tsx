import { useEffect, useMemo, useRef } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import dagre from 'dagre';
import type { CallGraphResponse, FunctionCFGResponse } from '../types';

interface GraphCanvasProps {
  mode: 'cfg' | 'callgraph';
  cfg: FunctionCFGResponse | null;
  callGraph: CallGraphResponse | null;
  executedAddrs: Set<string>;
  activePcHex: string | null;
  onSelectFunction: (addrHex: string) => void;
  onSelectInstruction: (addr: number, mnemonic: string, opStr: string) => void;
}

interface PositionedNode {
  id: string;
  x: number;
  y: number;
}

function computePositions(
  items: { id: string; width: number; height: number }[],
  edges: { source: string; target: string; id: string }[]
): Map<string, PositionedNode> {
  const result = new Map<string, PositionedNode>();
  if (items.length === 0) return result;

  const validIds = new Set(items.map((i) => i.id));
  const g = new dagre.graphlib.Graph({ multigraph: true });
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: 'TB', nodesep: 40, ranksep: 65 });

  for (const item of items) {
    g.setNode(item.id, { width: item.width, height: item.height });
  }
  for (const e of edges) {
    // Skip dangling edges or self-loops in Dagre to avoid NaN layout failures
    if (!validIds.has(e.source) || !validIds.has(e.target) || e.source === e.target) {
      continue;
    }
    g.setEdge(e.source, e.target, {}, e.id);
  }

  try {
    dagre.layout(g);
  } catch {
    items.forEach((item, idx) => {
      result.set(item.id, { id: item.id, x: 0, y: idx * 140 });
    });
    return result;
  }

  for (const item of items) {
    const pos = g.node(item.id);
    const x = pos && Number.isFinite(pos.x) ? pos.x - item.width / 2 : 0;
    const y = pos && Number.isFinite(pos.y) ? pos.y - item.height / 2 : 0;
    result.set(item.id, { id: item.id, x, y });
  }
  return result;
}

function GraphCanvasInner({
  mode,
  cfg,
  callGraph,
  executedAddrs,
  activePcHex,
  onSelectFunction,
  onSelectInstruction,
}: GraphCanvasProps) {
  const { fitView } = useReactFlow();

  // Keep latest callbacks in refs so Dagre layout & nodes never recompute on keystrokes
  const selectFnRef = useRef(onSelectFunction);
  selectFnRef.current = onSelectFunction;
  const selectInsRef = useRef(onSelectInstruction);
  selectInsRef.current = onSelectInstruction;

  // 1. Static Dagre layout + edges (ONLY recomputes when graph topology changes!)
  const { positions, edges } = useMemo(() => {
    if (mode === 'callgraph' && callGraph) {
      const dims = callGraph.nodes.map((fn) => ({ id: fn.id, width: 230, height: 72 }));
      const rawEdges: Edge[] = callGraph.edges.map((e, idx) => ({
        id: `cg-${e.source}->${e.target}-${idx}`,
        source: e.source,
        target: e.target,
        animated: true,
        style: { stroke: '#34d399', strokeWidth: 1.5 },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#34d399' },
      }));
      return { positions: computePositions(dims, rawEdges), edges: rawEdges };
    }

    if (mode === 'cfg' && cfg) {
      const dims = cfg.blocks.map((bb) => ({
        id: bb.id,
        width: 300,
        height: Math.max(76, 34 + bb.instructions.length * 20),
      }));
      const rawEdges: Edge[] = cfg.edges.map((e, idx) => {
        const color =
          e.kind === 'branch_true'
            ? '#34d399'
            : e.kind === 'branch_false'
              ? '#f87171'
              : '#60a5fa';
        return {
          id: `cfg-${cfg.function.addr_hex}-${e.source}->${e.target}-${e.kind}-${idx}`,
          source: e.source,
          target: e.target,
          label: e.kind === 'branch_true' ? 'T' : e.kind === 'branch_false' ? 'F' : undefined,
          labelStyle: { fill: color, fontSize: 10, fontWeight: 700 },
          labelBgStyle: { fill: '#09090b' },
          style: { stroke: color, strokeWidth: 1.5 },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      });
      return { positions: computePositions(dims, rawEdges), edges: rawEdges };
    }

    return { positions: new Map<string, PositionedNode>(), edges: [] as Edge[] };
  }, [mode, cfg, callGraph]);

  // 2. Decorate pre-positioned nodes with live execution & Time-Travel highlights
  const nodes: Node[] = useMemo(() => {
    if (mode === 'callgraph' && callGraph) {
      return callGraph.nodes.map((fn) => {
        const pos = positions.get(fn.id) ?? { x: 0, y: 0 };
        return {
          id: fn.id,
          position: { x: pos.x, y: pos.y },
          data: {
            label: (
              <div
                className="cursor-pointer text-left"
                onClick={() => selectFnRef.current(fn.addr_hex)}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-emerald-300">
                    {fn.name}
                  </span>
                  {fn.is_entry && (
                    <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300">
                      ENTRY
                    </span>
                  )}
                </div>
                <div className="mt-1 font-mono text-[11px] text-zinc-400">
                  {fn.addr_hex} · {fn.instruction_count} insns
                </div>
              </div>
            ),
          },
          style: {
            width: 230,
            background: '#18181b',
            border: fn.is_entry ? '1.5px solid #10b981' : '1px solid #3f3f46',
            borderRadius: 10,
            padding: 10,
            color: '#f4f4f5',
          },
        };
      });
    }

    if (mode === 'cfg' && cfg) {
      return cfg.blocks.map((bb) => {
        const pos = positions.get(bb.id) ?? { x: 0, y: 0 };
        const blockExecuted = bb.instructions.some((i) => executedAddrs.has(i.addr_hex));
        const blockActive = bb.instructions.some((i) => i.addr_hex === activePcHex);

        return {
          id: bb.id,
          position: { x: pos.x, y: pos.y },
          data: {
            label: (
              <div className="text-left font-mono text-[11px] leading-5">
                <div className="mb-1 flex items-center justify-between border-b border-zinc-800 pb-1 text-[10px] text-zinc-400">
                  <span>{bb.start_hex}</span>
                  {blockActive ? (
                    <span className="rounded bg-amber-500/25 px-1.5 text-amber-300">PC</span>
                  ) : blockExecuted ? (
                    <span className="rounded bg-emerald-500/20 px-1.5 text-emerald-300">
                      EXECUTED
                    </span>
                  ) : null}
                </div>
                {bb.instructions.map((ins) => {
                  const isActive = ins.addr_hex === activePcHex;
                  return (
                    <div
                      key={ins.addr}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        selectInsRef.current(ins.addr, ins.mnemonic, ins.op_str);
                      }}
                      className={`flex cursor-pointer gap-2 rounded px-1 hover:bg-zinc-800 ${
                        isActive ? 'bg-amber-500/25 text-amber-200' : ''
                      }`}
                    >
                      <span className="text-zinc-500">{ins.addr_hex.slice(2)}</span>
                      <span
                        className={
                          ins.is_patched
                            ? 'font-semibold text-fuchsia-300'
                            : 'font-semibold text-sky-300'
                        }
                      >
                        {ins.mnemonic}
                      </span>
                      <span className="truncate text-zinc-200">{ins.op_str}</span>
                    </div>
                  );
                })}
              </div>
            ),
          },
          style: {
            width: 300,
            background: blockActive
              ? '#272013'
              : blockExecuted
                ? '#0d231c'
                : '#141417',
            border: blockActive
              ? '2px solid #f59e0b'
              : blockExecuted
                ? '1.5px solid #10b981'
                : '1px solid #3f3f46',
            borderRadius: 10,
            padding: 8,
            color: '#f4f4f5',
          },
        };
      });
    }

    return [];
  }, [mode, cfg, callGraph, positions, executedAddrs, activePcHex]);

  // Re-fit viewport whenever switching function, binary, or graph mode
  const graphIdentity =
    mode === 'callgraph'
      ? `cg:${callGraph?.binary_id ?? ''}:${callGraph?.nodes.length ?? 0}`
      : `cfg:${cfg?.binary_id ?? ''}:${cfg?.function.addr_hex ?? ''}:${cfg?.blocks.length ?? 0}`;

  useEffect(() => {
    if (nodes.length === 0) return;
    const raf = requestAnimationFrame(() => {
      fitView({ padding: 0.15, duration: 200 });
    });
    return () => cancelAnimationFrame(raf);
  }, [graphIdentity, fitView, nodes.length]);

  if (nodes.length === 0) {
    return (
      <div className="flex h-full w-full items-center justify-center bg-zinc-950 p-6 text-xs text-zinc-500">
        {mode === 'callgraph'
          ? 'No executable functions discovered in this binary. Check the ROM/FW tab to carve or extract embedded executables.'
          : 'No Control-Flow Graph available for this binary. Select a function or inspect Hex / ROM/FW artifacts.'}
      </div>
    );
  }

  return (
    <div className="h-full w-full bg-zinc-950">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        fitView
        minZoom={0.2}
        maxZoom={2}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#27272a" gap={20} />
        <Controls className="!border-zinc-700 !bg-zinc-900 !text-zinc-200" />
      </ReactFlow>
    </div>
  );
}

export function GraphCanvas(props: GraphCanvasProps) {
  return (
    <ReactFlowProvider>
      <GraphCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
