"""100% Pure Deterministic Instruction-to-Pseudocode Lifter (Zero-AI).

Translates Capstone basic blocks (x86, x86_64, ARM64) into clean C-like
structured pseudocode with exact address mappings so the Workbench UI can
highlight Assembly <-> Pseudocode <-> Hex in lockstep.
"""

from __future__ import annotations

from app.models.schemas import BasicBlockItem, InstructionItem

COND_MAP = {
    "je": "==", "jz": "==", "b.eq": "==",
    "jne": "!=", "jnz": "!=", "b.ne": "!=",
    "jg": ">", "ja": ">", "b.gt": ">",
    "jge": ">=", "jae": ">=", "b.ge": ">=",
    "jl": "<", "jb": "<", "b.lt": "<",
    "jle": "<=", "jbe": "<=", "b.le": "<=",
}


def _lift_instruction(ins: InstructionItem, last_cmp: str | None) -> tuple[str, str | None]:
    m = ins.mnemonic.lower()
    ops = [o.strip() for o in ins.op_str.split(",") if o.strip()]

    if m in ("nop",):
        return "// nop", last_cmp
    if m in ("push",):
        return f"stack_push({ops[0]});" if ops else "stack_push();", last_cmp
    if m in ("pop",):
        return f"{ops[0]} = stack_pop();" if ops else "stack_pop();", last_cmp
    if m in ("mov", "movabs", "movzx", "movsx", "lea"):
        if len(ops) == 2:
            prefix = "&" if m == "lea" else ""
            return f"{ops[0]} = {prefix}{ops[1]};", last_cmp
    if m in ("add", "sub", "xor", "eor", "and", "or", "shl", "shr"):
        op_sym = {"add": "+", "sub": "-", "xor": "^", "eor": "^", "and": "&", "or": "|", "shl": "<<", "shr": ">>"}[m]
        if len(ops) == 2:
            if m in ("xor", "eor") and ops[0] == ops[1]:
                return f"{ops[0]} = 0;", last_cmp
            return f"{ops[0]} {op_sym}= {ops[1]};", last_cmp
        if len(ops) == 3:
            return f"{ops[0]} = {ops[1]} {op_sym} {ops[2]};", last_cmp
    if m in ("inc",):
        return f"{ops[0]}++;" if ops else "inc();", last_cmp
    if m in ("dec",):
        return f"{ops[0]}--;" if ops else "dec();", last_cmp
    if m in ("cmp",):
        if len(ops) == 2:
            return f"// compare({ops[0]}, {ops[1]})", f"{ops[0]} __OP__ {ops[1]}"
    if m in ("test",):
        if len(ops) == 2:
            expr = f"{ops[0]} __OP__ 0" if ops[0] == ops[1] else f"({ops[0]} & {ops[1]}) __OP__ 0"
            return f"// test({ops[0]}, {ops[1]})", expr
    if m in ("cbz", "cbnz") and len(ops) >= 2:
        sym = "==" if m == "cbz" else "!="
        target = ops[-1].lstrip("#")
        return f"if ({ops[0]} {sym} 0) goto L_{target};", None
    if m in COND_MAP:
        sym = COND_MAP[m]
        cond = last_cmp.replace("__OP__", sym) if last_cmp else f"flags_{m}"
        target = (ops[-1] if ops else "?").lstrip("#")
        return f"if ({cond}) goto L_{target};", None
    if m in ("jmp", "b"):
        target = (ops[-1] if ops else "?").lstrip("#")
        return f"goto L_{target};", None
    if m in ("call", "bl"):
        target = (ops[-1] if ops else "?").lstrip("#")
        return f"ret_val = fn_{target}();", None
    if m in ("ret", "retq", "retn"):
        return "return rax / x0;", None

    return f"__asm__(\"{ins.mnemonic} {ins.op_str}\");", last_cmp


def lift_function_pseudocode(func_name: str, blocks: list[BasicBlockItem]) -> list[dict[str, object]]:
    """Return list of {addr, addr_hex, code} lines for synced UI rendering."""
    lines: list[dict[str, object]] = []
    for bb in blocks:
        lines.append(
            {
                "addr": bb.start_addr,
                "addr_hex": bb.start_hex,
                "code": f"L_{bb.start_hex}:",
                "is_label": True,
            }
        )
        last_cmp: str | None = None
        for ins in bb.instructions:
            stmt, last_cmp = _lift_instruction(ins, last_cmp)
            lines.append(
                {
                    "addr": ins.addr,
                    "addr_hex": ins.addr_hex,
                    "code": f"    {stmt}",
                    "is_label": False,
                }
            )
    return lines
