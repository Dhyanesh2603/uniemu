"""Deterministic Branch / Input Auto-Solver (Static Constant Extraction + Unicorn 2 Verification).

Zero AI: extracts comparison immediates from Capstone disassembly (e.g. `cmp rdi, 0x2a`,
`cmp rcx, 0x7a69`, `cmp x0, #99`), generates candidate test vectors, and runs each candidate
through Unicorn Engine 2 in milliseconds until the desired return value is proven.
"""

from __future__ import annotations

import re
from typing import Any

from app.engines.emulator import emulate_function
from app.models.schemas import BasicBlockItem, EmulateRequest, EmulateResponse

IMM_RE = re.compile(r"#?(0x[0-9a-fA-F]+|\b\d+\b)")


def extract_candidate_inputs(blocks: list[BasicBlockItem]) -> list[int]:
    """Deterministically harvest immediate constants from cmp/sub/xor/test/mov instructions."""
    candidates: list[int] = [0, 1]
    seen = {0, 1}

    def add(val: int) -> None:
        if 0 <= val <= 0xFFFFFFFF and val not in seen:
            seen.add(val)
            candidates.append(val)

    for bb in blocks:
        for ins in bb.instructions:
            mnem = ins.mnemonic.lower()
            if mnem in ("cmp", "sub", "xor", "eor", "test", "mov", "add"):
                for match in IMM_RE.findall(ins.op_str):
                    try:
                        val = int(match, 16) if match.lower().startswith("0x") else int(match)
                        add(val)
                        if val > 0:
                            add(val - 1)
                        add(val + 1)
                    except ValueError:
                        continue
    return candidates[:64]


def solve_function_input(
    binary_id: str,
    arch: str,
    endian: str,
    fmt: str,
    mapped_sections: list[tuple[int, bytes]],
    start_addr: int,
    blocks: list[BasicBlockItem],
    target_return: int | None = None,
    input_register: str | None = None,
) -> dict[str, Any]:
    """Find an input register value that hits target_return (or any non-zero return if omitted)."""
    if input_register:
        in_reg = input_register.lower()
    elif arch == "arm64":
        in_reg = "x0"
    elif fmt == "PE":
        in_reg = "rcx"
    else:
        in_reg = "rdi"

    ret_reg = "x0" if arch == "arm64" else ("eax" if arch == "x86" else "rax")
    candidates = extract_candidate_inputs(blocks)

    attempts: list[dict[str, Any]] = []
    winning_emu: EmulateResponse | None = None
    winning_input: int | None = None

    for val in candidates:
        req = EmulateRequest(
            start_addr=start_addr,
            registers={in_reg: val},
            max_instructions=5000,
            timeout_ms=1000,
            use_patched=True,
        )
        emu = emulate_function(
            binary_id=binary_id,
            arch=arch,
            endian=endian,
            mapped_sections=mapped_sections,
            req=req,
        )
        ret_hex = emu.final_registers.get(ret_reg, "0x0")
        ret_int = int(ret_hex, 16)
        attempts.append(
            {
                "input_reg": in_reg,
                "input_val": val,
                "input_hex": hex(val),
                "return_reg": ret_reg,
                "return_hex": ret_hex,
                "exit_reason": emu.exit_reason,
                "steps": emu.steps_executed,
            }
        )

        matched = (
            emu.exit_reason == "returned"
            and (
                (target_return is not None and ret_int == target_return)
                or (target_return is None and ret_int != 0)
            )
        )
        if matched:
            winning_emu = emu
            winning_input = val
            break

    return {
        "solved": winning_input is not None,
        "input_register": in_reg,
        "return_register": ret_reg,
        "winning_input": winning_input,
        "winning_input_hex": hex(winning_input) if winning_input is not None else None,
        "candidates_tested": len(attempts),
        "attempts": attempts[:20],
        "emulation": winning_emu.model_dump() if winning_emu else None,
    }
