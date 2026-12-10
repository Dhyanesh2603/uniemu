"""Deterministic multi-architecture disassembler, CFG & Call Graph builder (Capstone + NetworkX)."""

from __future__ import annotations

from dataclasses import dataclass

from capstone import (
    CS_ARCH_ARM,
    CS_ARCH_ARM64,
    CS_ARCH_MIPS,
    CS_ARCH_X86,
    CS_MODE_32,
    CS_MODE_64,
    CS_MODE_ARM,
    CS_MODE_BIG_ENDIAN,
    CS_MODE_LITTLE_ENDIAN,
    CS_MODE_MIPS32,
    Cs,
)
import networkx as nx

from app.models.schemas import (
    BasicBlockItem,
    CallGraphEdge,
    CallGraphNode,
    CallGraphResponse,
    CFGEdge,
    FunctionCFGResponse,
    FunctionSummary,
    InstructionItem,
    SymbolInfo,
)

X86_UNCOND_JUMPS = {"jmp", "jmpq", "b"}
X86_COND_JUMPS = {
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
    "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno", "jp", "jnp",
    "loop", "loope", "loopne", "jecxz", "jrcxz",
    "b.eq", "b.ne", "b.gt", "b.ge", "b.lt", "b.le",
    "b.hi", "b.hs", "b.lo", "b.ls", "b.cs", "b.cc", "b.mi", "b.pl", "b.vs", "b.vc",
    "cbz", "cbnz", "tbz", "tbnz",
}
X86_RETURNS = {"ret", "retq", "retn", "iret", "iretq"}
X86_CALLS = {"call", "callq", "bl"}


@dataclass
class DisasmAnalysis:
    functions: dict[int, FunctionCFGResponse]
    call_graph: CallGraphResponse


def get_capstone(arch: str, endian: str = "little") -> Cs:
    end = CS_MODE_BIG_ENDIAN if endian == "big" else CS_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        md = Cs(CS_ARCH_X86, CS_MODE_64)
    elif arch == "x86":
        md = Cs(CS_ARCH_X86, CS_MODE_32)
    elif arch == "arm64":
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM | end)
    elif arch == "arm":
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM | end)
    elif arch == "mips":
        md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | end)
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = False
    return md


def _parse_imm_target(op_str: str) -> int | None:
    s = op_str.split(",")[-1].strip().lstrip("#")
    if s.lower().startswith("0x") or s.lower().startswith("-0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    if s.isdigit():
        return int(s)
    return None


def _disassemble_function_region(
    md: Cs,
    code: bytes,
    base_vaddr: int,
    func_addr: int,
    func_size: int,
    patched_addrs: set[int],
) -> list[InstructionItem]:
    offset = func_addr - base_vaddr
    if offset < 0 or offset >= len(code):
        return []

    max_len = func_size if func_size > 0 else min(512, len(code) - offset)
    slice_bytes = code[offset : offset + max_len]
    insns: list[InstructionItem] = []
    max_forward_target = func_addr

    for ins in md.disasm(slice_bytes, func_addr):
        item = InstructionItem(
            addr=ins.address,
            addr_hex=hex(ins.address),
            size=ins.size,
            bytes_hex=ins.bytes.hex(),
            mnemonic=ins.mnemonic,
            op_str=ins.op_str,
            is_patched=ins.address in patched_addrs,
        )
        insns.append(item)
        mnem = ins.mnemonic.lower()
        if func_size == 0 and (mnem in X86_COND_JUMPS or mnem in X86_UNCOND_JUMPS):
            target = _parse_imm_target(ins.op_str)
            if target is not None and func_addr <= target < func_addr + max_len:
                if target > max_forward_target:
                    max_forward_target = target
        # Stop at ret only once we have passed all discovered local forward branch targets
        if func_size == 0 and mnem in X86_RETURNS and ins.address >= max_forward_target:
            break

    return insns


def _build_cfg(insns: list[InstructionItem]) -> tuple[list[BasicBlockItem], list[CFGEdge], set[int]]:
    if not insns:
        return [], [], set()

    addr_set = {i.addr for i in insns}
    leaders: set[int] = {insns[0].addr}
    call_targets: set[int] = set()

    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic.lower()
        next_addr = insns[idx + 1].addr if idx + 1 < len(insns) else None

        if mnem in X86_CALLS:
            target = _parse_imm_target(ins.op_str)
            if target is not None:
                call_targets.add(target)
        elif mnem in X86_UNCOND_JUMPS or mnem in X86_COND_JUMPS:
            target = _parse_imm_target(ins.op_str)
            if target is not None and target in addr_set:
                leaders.add(target)
            if next_addr is not None:
                leaders.add(next_addr)
        elif mnem in X86_RETURNS:
            if next_addr is not None:
                leaders.add(next_addr)

    sorted_leaders = sorted(leaders)
    leader_to_block_id = {addr: f"bb_{hex(addr)}" for addr in sorted_leaders}

    # Partition instructions into basic blocks
    blocks: list[BasicBlockItem] = []
    block_by_start: dict[int, BasicBlockItem] = {}
    current_insns: list[InstructionItem] = []
    current_start = insns[0].addr

    for ins in insns:
        if ins.addr in leaders and current_insns:
            bb = BasicBlockItem(
                id=leader_to_block_id[current_start],
                start_addr=current_start,
                start_hex=hex(current_start),
                end_addr=current_insns[-1].addr + current_insns[-1].size,
                instructions=current_insns,
            )
            blocks.append(bb)
            block_by_start[current_start] = bb
            current_insns = []
            current_start = ins.addr
        current_insns.append(ins)

    if current_insns:
        bb = BasicBlockItem(
            id=leader_to_block_id[current_start],
            start_addr=current_start,
            start_hex=hex(current_start),
            end_addr=current_insns[-1].addr + current_insns[-1].size,
            instructions=current_insns,
        )
        blocks.append(bb)
        block_by_start[current_start] = bb

    # Connect edges deterministically
    edges: list[CFGEdge] = []
    for idx, bb in enumerate(blocks):
        last = bb.instructions[-1]
        mnem = last.mnemonic.lower()
        next_bb = blocks[idx + 1] if idx + 1 < len(blocks) else None

        if mnem in X86_UNCOND_JUMPS:
            target = _parse_imm_target(last.op_str)
            if target is not None and target in block_by_start:
                t_id = block_by_start[target].id
                bb.targets.append(t_id)
                edges.append(CFGEdge(source=bb.id, target=t_id, kind="jump"))
        elif mnem in X86_COND_JUMPS:
            target = _parse_imm_target(last.op_str)
            if target is not None and target in block_by_start:
                t_id = block_by_start[target].id
                bb.targets.append(t_id)
                edges.append(CFGEdge(source=bb.id, target=t_id, kind="branch_true"))
            if next_bb is not None:
                bb.targets.append(next_bb.id)
                edges.append(CFGEdge(source=bb.id, target=next_bb.id, kind="branch_false"))
        elif mnem not in X86_RETURNS and next_bb is not None:
            bb.targets.append(next_bb.id)
            edges.append(CFGEdge(source=bb.id, target=next_bb.id, kind="fallthrough"))

    return blocks, edges, call_targets


def analyze_disassembly(
    binary_id: str,
    arch: str,
    endian: str,
    entry_point: int,
    symbols: list[SymbolInfo],
    exec_sections: list[tuple[int, bytes]],
    patched_addrs: set[int] | None = None,
) -> DisasmAnalysis:
    patched_set = patched_addrs or set()
    md = get_capstone(arch, endian)

    # Sort symbols and infer sizes if missing
    sym_map: dict[int, SymbolInfo] = {s.vaddr: s for s in symbols}
    cg = nx.DiGraph()
    func_cfgs: dict[int, FunctionCFGResponse] = {}
    discovered_calls: dict[int, set[int]] = {}

    def find_section(addr: int) -> tuple[int, bytes] | None:
        for base, data in exec_sections:
            if base <= addr < base + len(data):
                return base, data
        return None

    # First pass: analyze known symbols and discover call targets
    queue = sorted(sym_map.keys())
    visited: set[int] = set()

    while queue:
        addr = queue.pop(0)
        if addr in visited:
            continue
        sec = find_section(addr)
        if sec is None:
            continue
        visited.add(addr)

        base, data = sec
        sym = sym_map.get(addr) or SymbolInfo(
            name=f"sub_{addr:x}", vaddr=addr, vaddr_hex=hex(addr), size=0, kind="function"
        )
        sym_map[addr] = sym

        insns = _disassemble_function_region(md, data, base, addr, sym.size, patched_set)
        blocks, edges, calls = _build_cfg(insns)
        discovered_calls[addr] = calls

        for callee in calls:
            if find_section(callee) is not None and callee not in visited:
                queue.append(callee)

        byte_size = sum(i.size for i in insns)
        summary = FunctionSummary(
            addr=addr,
            addr_hex=hex(addr),
            name=sym.name,
            size=byte_size,
            block_count=len(blocks),
            instruction_count=len(insns),
        )
        func_cfgs[addr] = FunctionCFGResponse(
            binary_id=binary_id,
            function=summary,
            blocks=blocks,
            edges=edges,
        )
        cg.add_node(addr, name=sym.name, instruction_count=len(insns))

    # Populate caller/callee relationships via NetworkX DiGraph
    for caller, callees in discovered_calls.items():
        for callee in callees:
            if callee in func_cfgs:
                cg.add_edge(caller, callee)

    for addr, cfg_resp in func_cfgs.items():
        cfg_resp.function.callees = [hex(c) for c in sorted(cg.successors(addr))]
        cfg_resp.function.callers = [hex(c) for c in sorted(cg.predecessors(addr))]

    cg_nodes = [
        CallGraphNode(
            id=hex(addr),
            addr=addr,
            addr_hex=hex(addr),
            name=func_cfgs[addr].function.name,
            instruction_count=func_cfgs[addr].function.instruction_count,
            is_entry=(addr == entry_point),
        )
        for addr in sorted(func_cfgs.keys())
    ]
    cg_edges = [
        CallGraphEdge(source=hex(u), target=hex(v))
        for u, v in cg.edges()
    ]

    return DisasmAnalysis(
        functions=func_cfgs,
        call_graph=CallGraphResponse(binary_id=binary_id, nodes=cg_nodes, edges=cg_edges),
    )
