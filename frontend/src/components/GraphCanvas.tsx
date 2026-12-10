import { useMemo } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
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

function layoutGraph(nodes: Node[], edges: Edge[], nodeW = 290, nodeH = 120): Node[] {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: 'TB', nodesep: 40, ranksep: 65 });

  for (const n of nodes) {
    const h = (n.data as { height?: number }).height ?? nodeH;
    g.setNode(n.id, { width: nodeW, height: h });
  }
  for (const e of edges) {
    g.setEdge(e.source, e.target);
  }
  dagre.layout(g);

  return nodes.map((n) => {
    const pos = g.node(n.id);
    const h = (n.data as { height?: number }).height ?? nodeH;
    return {
      ...n,
      position: { x: pos.x - nodeW / 2, y: pos.y - h / 2 },
    };
  });
}

export function GraphCanvas({
  mode,
  cfg,
  callGraph,
  executedAddrs,
  activePcHex,
  onSelectFunction,
  onSelectInstruction,
}: GraphCanvasProps) {
  const { nodes, edges } = useMemo(() => {
    if (mode === 'callgraph' && callGraph) {
      const rawNodes: Node[] = callGraph.nodes.map((fn) => ({
        id: fn.id,
        data: {
          height: 68,
          label: (
            <div
              className="text-left cursor-pointer"
              onClick={() => onSelectFunction(fn.addr_hex)}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-xs text-emerald-300">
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
        position: { x: 0, y: 0 },
        style: {
          width: 230,
          background: '#18181b',
          border: fn.is_entry ? '1.5px solid #10b981' : '1px solid #3f3f46',
          borderRadius: 10,
          padding: 10,
          color: '#f4f4f5',
        },
      }));

      const rawEdges: Edge[] = callGraph.edges.map((e, idx) => ({
        id: `cg-${idx}`,
        source: e.source,
        target: e.target,
        animated: true,
        style: { stroke: '#34d399', strokeWidth: 1.5 },
        markerEnd: { type: MarkerType.ArrowClosed, color: '#34d399' },
      }));

      return { nodes: layoutGraph(rawNodes, rawEdges, 230, 72), edges: rawEdges };
    }

    if (mode === 'cfg' && cfg) {
      const rawNodes: Node[] = cfg.blocks.map((bb) => {
        const blockExecuted = bb.instructions.some((i) => executedAddrs.has(i.addr_hex));
        const blockActive = bb.instructions.some((i) => i.addr_hex === activePcHex);
        const estHeight = Math.max(76, 34 + bb.instructions.length * 20);

        return {
          id: bb.id,
          data: {
            height: estHeight,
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
                        onSelectInstruction(ins.addr, ins.mnemonic, ins.op_str);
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
          position: { x: 0, y: 0 },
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

      const rawEdges: Edge[] = cfg.edges.map((e, idx) => {
        const color =
          e.kind === 'branch_true'
            ? '#34d399'
            : e.kind === 'branch_false'
              ? '#f87171'
              : '#60a5fa';
        return {
          id: `cfg-${idx}`,
          source: e.source,
          target: e.target,
          label: e.kind === 'branch_true' ? 'T' : e.kind === 'branch_false' ? 'F' : undefined,
          labelStyle: { fill: color, fontSize: 10, fontWeight: 700 },
          labelBgStyle: { fill: '#09090b' },
          style: { stroke: color, strokeWidth: 1.5 },
          markerEnd: { type: MarkerType.ArrowClosed, color },
        };
      });

      return { nodes: layoutGraph(rawNodes, rawEdges, 300, 120), edges: rawEdges };
    }

    return { nodes: [], edges: [] };
  }, [mode, cfg, callGraph, executedAddrs, activePcHex, onSelectFunction, onSelectInstruction]);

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
        <Controls className="!bg-zinc-900 !border-zinc-700 !text-zinc-200" />
      </ReactFlow>
    </div>
  );
}
