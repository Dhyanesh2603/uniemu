"""Deterministic Z3 SMT Symbolic Execution & Path Constraint Solver (Zero-AI).

Symbolically executes Capstone basic blocks (`x86_64`, `x86`, `arm64`) using
64-bit `z3.BitVec` expressions to mathematically solve inputs that:
  1. Produce a specific return value (e.g., `(x0 + 7) ^ 0x55 == 0x44` -> `x0 = 10`), OR
  2. Reach a specific target basic block in the CFG.

Every Z3 model is cross-verified dynamically in Unicorn Engine 2.
"""

from __future__ import annotations

from typing import Any
import z3

from app.engines.emulator import emulate_function
from app.models.schemas import BasicBlockItem, EmulateRequest

REG_ALIASES_64: dict[str, str] = {
    "eax": "rax", "ax": "rax", "al": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "esi": "rsi", "edi": "rdi", "esp": "rsp", "ebp": "rbp",
    "w0": "x0", "w1": "x1", "w2": "x2", "w3": "x3",
    "w4": "x4", "w5": "x5", "w6": "x6", "w7": "x7",
}


def _norm_reg(name: str) -> str:
    n = name.strip().lower()
    return REG_ALIASES_64.get(n, n)


def _parse_operand(op: str, env: dict[str, z3.BitVecRef], width: int = 64) -> z3.BitVecRef | None:
    s = op.strip().lstrip("#")
    if not s:
        return None
    if s.lower().startswith("0x") or s.lower().startswith("-0x"):
        try:
            return z3.BitVecVal(int(s, 16) & ((1 << width) - 1), width)
        except ValueError:
            return None
    if s.lstrip("+-").isdigit():
        return z3.BitVecVal(int(s, 10) & ((1 << width) - 1), width)
    reg = _norm_reg(s)
    if reg.isalnum():
        if reg not in env:
            env[reg] = z3.BitVec(reg, width)
        return env[reg]
    return None


def _cond_expr(mnem: str, lhs: z3.BitVecRef, rhs: z3.BitVecRef) -> z3.BoolRef | None:
    m = mnem.lower()
    if m in ("je", "jz", "b.eq"):
        return lhs == rhs
    if m in ("jne", "jnz", "b.ne"):
        return lhs != rhs
    if m in ("jg", "b.gt"):
        return lhs > rhs
    if m in ("jge", "b.ge"):
        return lhs >= rhs
    if m in ("jl", "b.lt"):
        return lhs < rhs
    if m in ("jle", "b.le"):
        return lhs <= rhs
    if m in ("ja", "b.hi"):
        return z3.UGT(lhs, rhs)
    if m in ("jae", "b.hs"):
        return z3.UGE(lhs, rhs)
    if m in ("jb", "b.lo"):
        return z3.ULT(lhs, rhs)
    if m in ("jbe", "b.ls"):
        return z3.ULE(lhs, rhs)
    return None


def _parse_jump_target(op_str: str) -> int | None:
    s = op_str.split(",")[-1].strip().lstrip("#")
    try:
        return int(s, 0)
    except ValueError:
        return None


def symbolic_solve_function(
    binary_id: str,
    arch: str,
    endian: str,
    fmt: str,
    mapped_sections: list[tuple[int, bytes, int]],
    start_addr: int,
    blocks: list[BasicBlockItem],
    target_return: int | None = None,
    target_block_addr: int | None = None,
    input_register: str | None = None,
) -> dict[str, Any]:
    """Symbolically explore CFG paths with Z3 and verify the winning input in Unicorn 2."""
    width = 32 if arch == "x86" else 64
    if input_register:
        in_reg = _norm_reg(input_register)
    elif arch == "arm64":
        in_reg = "x0"
    elif arch == "x86":
        in_reg = "ecx" if fmt == "PE" else "edi"
    elif fmt == "PE":
        in_reg = "rcx"
    else:
        in_reg = "rdi"

    ret_reg = "x0" if arch == "arm64" else ("eax" if arch == "x86" else "rax")
    block_map = {bb.start_addr: bb for bb in blocks}
    block_order = [bb.start_addr for bb in blocks]

    sym_input = z3.BitVec(in_reg, width)
    initial_env: dict[str, z3.BitVecRef] = {in_reg: sym_input}

    # Bounded DFS path exploration (max 32 paths, max depth 16 blocks)
    solutions: list[tuple[int, list[str], list[str]]] = []  # (input_val, path_hex, constraints_str)
    worklist: list[tuple[int, dict[str, z3.BitVecRef], list[z3.BoolRef], list[int]]] = [
        (start_addr, dict(initial_env), [], [])
    ]
    paths_explored = 0

    while worklist and paths_explored < 32 and not solutions:
        bb_addr, env, constraints, visited = worklist.pop()
        if bb_addr not in block_map or len(visited) >= 16:
            continue
        if visited.count(bb_addr) >= 3:
            continue

        bb = block_map[bb_addr]
        env = dict(env)
        constraints = list(constraints)
        path = visited + [bb_addr]

        # If we reached a requested target basic block, solve current path constraints!
        if target_block_addr is not None and bb_addr == target_block_addr and target_return is None:
            paths_explored += 1
            s = z3.Solver()
            s.set("timeout", 2000)
            s.add(*constraints)
            if s.check() == z3.sat:
                model = s.model()
                val = model.eval(sym_input, model_completion=True).as_long()
                solutions.append((val, [hex(p) for p in path], [str(c) for c in constraints]))
                break

        last_cmp: tuple[z3.BitVecRef, z3.BitVecRef] | None = None
        branched = False

        for ins in bb.instructions:
            m = ins.mnemonic.lower()
            ops = [o.strip() for o in ins.op_str.split(",") if o.strip()]

            if m in ("mov", "movabs", "movzx", "movsx") and len(ops) == 2:
                dst = _norm_reg(ops[0])
                src = _parse_operand(ops[1], env, width)
                if src is not None:
                    env[dst] = src
            elif m in ("add", "sub", "xor", "eor", "and", "or", "shl", "lsl", "shr", "lsr"):
                if len(ops) == 2:
                    dst = _norm_reg(ops[0])
                    lhs = _parse_operand(ops[0], env, width)
                    rhs = _parse_operand(ops[1], env, width)
                    if m in ("xor", "eor") and _norm_reg(ops[0]) == _norm_reg(ops[1]):
                        env[dst] = z3.BitVecVal(0, width)
                    elif lhs is not None and rhs is not None:
                        if m == "add":
                            env[dst] = lhs + rhs
                        elif m == "sub":
                            env[dst] = lhs - rhs
                        elif m in ("xor", "eor"):
                            env[dst] = lhs ^ rhs
                        elif m == "and":
                            env[dst] = lhs & rhs
                        elif m == "or":
                            env[dst] = lhs | rhs
                        elif m in ("shl", "lsl"):
                            env[dst] = lhs << rhs
                        elif m in ("shr", "lsr"):
                            env[dst] = z3.LShR(lhs, rhs)
                elif len(ops) == 3:
                    dst = _norm_reg(ops[0])
                    lhs = _parse_operand(ops[1], env, width)
                    rhs = _parse_operand(ops[2], env, width)
                    if lhs is not None and rhs is not None:
                        if m == "add":
                            env[dst] = lhs + rhs
                        elif m == "sub":
                            env[dst] = lhs - rhs
                        elif m in ("xor", "eor"):
                            env[dst] = lhs ^ rhs
                        elif m == "and":
                            env[dst] = lhs & rhs
                        elif m == "or":
                            env[dst] = lhs | rhs
            elif m == "inc" and ops:
                dst = _norm_reg(ops[0])
                lhs = _parse_operand(ops[0], env, width)
                if lhs is not None:
                    env[dst] = lhs + 1
            elif m == "dec" and ops:
                dst = _norm_reg(ops[0])
                lhs = _parse_operand(ops[0], env, width)
                if lhs is not None:
                    env[dst] = lhs - 1
            elif m == "cmp" and len(ops) == 2:
                lhs = _parse_operand(ops[0], env, width)
                rhs = _parse_operand(ops[1], env, width)
                if lhs is not None and rhs is not None:
                    last_cmp = (lhs, rhs)
            elif m == "test" and len(ops) == 2:
                lhs = _parse_operand(ops[0], env, width)
                rhs = _parse_operand(ops[1], env, width)
                if lhs is not None and rhs is not None:
                    last_cmp = (lhs & rhs, z3.BitVecVal(0, width))
            elif m in ("cbz", "cbnz") and len(ops) >= 2:
                reg_v = _parse_operand(ops[0], env, width)
                target = _parse_jump_target(ins.op_str)
                idx = block_order.index(bb_addr)
                fallthrough = block_order[idx + 1] if idx + 1 < len(block_order) else None
                if reg_v is not None:
                    cond = (reg_v == 0) if m == "cbz" else (reg_v != 0)
                    if fallthrough is not None:
                        worklist.append((fallthrough, env, constraints + [z3.Not(cond)], path))
                    if target is not None and target in block_map:
                        worklist.append((target, env, constraints + [cond], path))
                    branched = True
                    break
            elif m in ("jmp", "b"):
                target = _parse_jump_target(ins.op_str)
                if target is not None and target in block_map:
                    worklist.append((target, env, constraints, path))
                branched = True
                break
            elif _cond_expr(m, z3.BitVecVal(0, width), z3.BitVecVal(0, width)) is not None:
                target = _parse_jump_target(ins.op_str)
                idx = block_order.index(bb_addr)
                fallthrough = block_order[idx + 1] if idx + 1 < len(block_order) else None
                if last_cmp is not None:
                    cond = _cond_expr(m, last_cmp[0], last_cmp[1])
                    if cond is not None:
                        if fallthrough is not None:
                            worklist.append((fallthrough, env, constraints + [z3.Not(cond)], path))
                        if target is not None and target in block_map:
                            worklist.append((target, env, constraints + [cond], path))
                        branched = True
                        break
            elif m in ("ret", "retq", "retn"):
                paths_explored += 1
                branched = True
                if target_block_addr is not None and target_block_addr not in path:
                    break
                ret_expr = env.get(_norm_reg(ret_reg), z3.BitVecVal(0, width))
                s = z3.Solver()
                s.set("timeout", 2000)
                s.add(*constraints)
                if target_return is not None:
                    ret_constraint = ret_expr == z3.BitVecVal(target_return & ((1 << width) - 1), width)
                else:
                    ret_constraint = ret_expr != z3.BitVecVal(0, width)
                s.add(ret_constraint)
                if s.check() == z3.sat:
                    model = s.model()
                    val = model.eval(sym_input, model_completion=True).as_long()
                    all_c = [str(c) for c in constraints] + [str(ret_constraint)]
                    solutions.append((val, [hex(p) for p in path], all_c))
                break

        if not branched:
            idx = block_order.index(bb_addr)
            if idx + 1 < len(block_order):
                worklist.append((block_order[idx + 1], env, constraints, path))

    if not solutions:
        return {
            "solved": False,
            "engine": "z3-smt",
            "input_register": in_reg,
            "return_register": ret_reg,
            "paths_explored": paths_explored,
            "constraints": [],
            "winning_input": None,
            "winning_input_hex": None,
            "verified_in_unicorn": False,
            "emulation": None,
        }

    val, path_hex, constraints_str = solutions[0]
    emu = emulate_function(
        binary_id=binary_id,
        arch=arch,
        endian=endian,
        mapped_sections=mapped_sections,
        req=EmulateRequest(
            start_addr=start_addr,
            registers={in_reg: val},
            max_instructions=5000,
            timeout_ms=1000,
            use_patched=True,
        ),
    )
    actual_ret = int(emu.final_registers.get(ret_reg, "0x0"), 16)
    verified = emu.exit_reason == "returned" and (
        (target_return is not None and actual_ret == target_return)
        or (target_block_addr is not None and hex(target_block_addr) in emu.executed_addresses)
        or (target_return is None and target_block_addr is None and actual_ret != 0)
    )

    return {
        "solved": True,
        "engine": "z3-smt",
        "input_register": in_reg,
        "return_register": ret_reg,
        "paths_explored": paths_explored,
        "path_blocks": path_hex,
        "constraints": constraints_str,
        "winning_input": val,
        "winning_input_hex": hex(val),
        "verified_in_unicorn": verified,
        "emulation": emu.model_dump(),
    }
