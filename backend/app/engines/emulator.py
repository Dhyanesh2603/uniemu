"""Sandboxed CPU Micro-Emulator & Time-Travel Delta Trace Recorder (Unicorn Engine 2)."""

from __future__ import annotations

import struct
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ARCH_MIPS,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_MODE_BIG_ENDIAN,
    UC_MODE_LITTLE_ENDIAN,
    UC_MODE_MIPS32,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBP,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDI,
    UC_X86_REG_EDX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_EIP,
    UC_X86_REG_ESI,
    UC_X86_REG_ESP,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_RAX,
    UC_X86_REG_RBP,
    UC_X86_REG_RBX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

from app.engines.disasm import get_capstone
from app.models.schemas import EmulateRequest, EmulateResponse, MemoryWriteEvent, TraceStep

STACK_BASE = 0x7FFF0000
STACK_SIZE = 0x10000  # 64 KB synthetic stack
HEAP_INPUT_BASE = 0x60000000
RETURN_SENTINEL = 0xDEAD0000

X64_REGS = {
    "rax": UC_X86_REG_RAX,
    "rbx": UC_X86_REG_RBX,
    "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX,
    "rsi": UC_X86_REG_RSI,
    "rdi": UC_X86_REG_RDI,
    "rbp": UC_X86_REG_RBP,
    "rsp": UC_X86_REG_RSP,
    "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9,
    "r10": UC_X86_REG_R10,
    "r11": UC_X86_REG_R11,
    "rip": UC_X86_REG_RIP,
    "eflags": UC_X86_REG_EFLAGS,
}

X86_REGS = {
    "eax": UC_X86_REG_EAX,
    "ebx": UC_X86_REG_EBX,
    "ecx": UC_X86_REG_ECX,
    "edx": UC_X86_REG_EDX,
    "esi": UC_X86_REG_ESI,
    "edi": UC_X86_REG_EDI,
    "ebp": UC_X86_REG_EBP,
    "esp": UC_X86_REG_ESP,
    "eip": UC_X86_REG_EIP,
    "eflags": UC_X86_REG_EFLAGS,
}


ARM64_REGS = {
    "x0": UC_ARM64_REG_X0,
    "x1": UC_ARM64_REG_X1,
    "x2": UC_ARM64_REG_X2,
    "x3": UC_ARM64_REG_X3,
    "x4": UC_ARM64_REG_X4,
    "x5": UC_ARM64_REG_X5,
    "x6": UC_ARM64_REG_X6,
    "x7": UC_ARM64_REG_X7,
    "x8": UC_ARM64_REG_X8,
    "sp": UC_ARM64_REG_SP,
    "lr": UC_ARM64_REG_LR,
    "pc": UC_ARM64_REG_PC,
}


def _align_down(addr: int, page: int = 0x1000) -> int:
    return addr & ~(page - 1)


def _align_up(size: int, page: int = 0x1000) -> int:
    return (size + page - 1) & ~(page - 1)


def _create_uc(arch: str, endian: str = "little") -> tuple[Uc, dict[str, int]]:
    end = UC_MODE_BIG_ENDIAN if endian == "big" else UC_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        return Uc(UC_ARCH_X86, UC_MODE_64), X64_REGS
    if arch == "x86":
        return Uc(UC_ARCH_X86, UC_MODE_32), X86_REGS
    if arch == "arm64":
        return Uc(UC_ARCH_ARM64, UC_MODE_ARM | end), ARM64_REGS
    if arch == "arm":
        return Uc(UC_ARCH_ARM, UC_MODE_ARM | end), {}
    if arch == "mips":
        return Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | end), {}
    return Uc(UC_ARCH_X86, UC_MODE_64), X64_REGS


def emulate_function(
    binary_id: str,
    arch: str,
    endian: str,
    mapped_sections: list[tuple[int, bytes]],
    req: EmulateRequest,
) -> EmulateResponse:
    """Safely micro-emulate a function in Unicorn 2 and record a delta time-travel trace."""
    mu, reg_map = _create_uc(arch, endian)
    md = get_capstone(arch, endian)

    # 1. Map all binary sections (merging overlapping pages cleanly)
    mapped_pages: set[int] = set()
    for vaddr, data in mapped_sections:
        if vaddr == 0 or not data:
            continue
        start_page = _align_down(vaddr)
        end_page = _align_up(vaddr + len(data))
        for page in range(start_page, end_page, 0x1000):
            if page not in mapped_pages:
                mu.mem_map(page, 0x1000, UC_PROT_ALL)
                mapped_pages.add(page)
        mu.mem_write(vaddr, data)

    # 2. Map synthetic stack + sentinel return page
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    mu.mem_map(RETURN_SENTINEL, 0x1000, UC_PROT_ALL)
    mu.mem_write(RETURN_SENTINEL, b"\x90" * 16)

    # 3. Initialize stack pointer and push sentinel return address
    if arch == "x86_64":
        sp = STACK_BASE + STACK_SIZE - 0x100
        mu.mem_write(sp, struct.pack("<Q", RETURN_SENTINEL))
        mu.reg_write(UC_X86_REG_RSP, sp)
        mu.reg_write(UC_X86_REG_RBP, sp + 0x40)
    elif arch == "x86":
        sp = STACK_BASE + STACK_SIZE - 0x100
        mu.mem_write(sp, struct.pack("<I", RETURN_SENTINEL))
        mu.reg_write(UC_X86_REG_ESP, sp)
        mu.reg_write(UC_X86_REG_EBP, sp + 0x40)
    elif arch == "arm64":
        sp = STACK_BASE + STACK_SIZE - 0x100
        mu.reg_write(UC_ARM64_REG_SP, sp)
        mu.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)

    # Apply caller-provided register values (e.g. rdi=42)
    for name, val in req.registers.items():
        reg_const = reg_map.get(name.lower())
        if reg_const is not None:
            mu.reg_write(reg_const, int(val))

    # Map caller-provided memory buffer inputs (e.g. pass a string/hex pointer in rdi/x0)
    mapped_input_buffers: list[tuple[str, int, int]] = []
    if req.memory_inputs:
        mu.mem_map(HEAP_INPUT_BASE, 0x10000, UC_PROT_ALL)
        cursor = HEAP_INPUT_BASE
        for spec in req.memory_inputs[:16]:
            payload = b""
            if spec.hex_bytes:
                payload = bytes.fromhex(spec.hex_bytes.replace(" ", ""))
            elif spec.utf8 is not None:
                payload = spec.utf8.encode("utf-8") + b"\x00"
            if not payload:
                payload = b"\x00" * 16
            mu.mem_write(cursor, payload)
            reg_const = reg_map.get(spec.register.lower())
            if reg_const is not None:
                mu.reg_write(reg_const, cursor)
            mapped_input_buffers.append((spec.register.lower(), cursor, len(payload)))
            cursor += max(64, ((len(payload) + 15) // 16) * 16)

    def snapshot_regs() -> dict[str, int]:
        return {k: mu.reg_read(v) for k, v in reg_map.items()}

    initial_regs = snapshot_regs()
    prev_regs = dict(initial_regs)
    trace: list[TraceStep] = []
    executed_addrs: list[str] = []
    pending_mem_writes: list[MemoryWriteEvent] = []
    step_counter = 0
    hit_max = False
    hit_return = False

    def hook_mem_write(uc: Uc, access: int, address: int, size: int, value: int, user_data: object) -> None:
        try:
            old_bytes = bytes(uc.mem_read(address, size))
        except Exception:
            old_bytes = b""
        new_bytes = int(value & ((1 << (size * 8)) - 1)).to_bytes(size, byteorder="little")
        pending_mem_writes.append(
            MemoryWriteEvent(
                addr=address,
                addr_hex=hex(address),
                size=size,
                old_hex=old_bytes.hex(),
                new_hex=new_bytes.hex(),
            )
        )

    def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        nonlocal step_counter, prev_regs, hit_max, hit_return

        # Flush register deltas from the *previous* instruction now that it completed
        if trace:
            curr = snapshot_regs()
            deltas = {
                k: hex(v) for k, v in curr.items() if prev_regs.get(k) != v
            }
            trace[-1].reg_deltas = deltas
            if pending_mem_writes:
                trace[-1].mem_writes.extend(pending_mem_writes)
                pending_mem_writes.clear()
            prev_regs = curr

        if address == RETURN_SENTINEL:
            hit_return = True
            uc.emu_stop()
            return

        if step_counter >= req.max_instructions:
            hit_max = True
            uc.emu_stop()
            return

        code_bytes = bytes(uc.mem_read(address, max(1, min(size, 16))))
        dis = list(md.disasm(code_bytes, address, count=1))
        mnem = dis[0].mnemonic if dis else "db"
        op = dis[0].op_str if dis else code_bytes.hex()

        executed_addrs.append(hex(address))
        trace.append(
            TraceStep(
                step=step_counter,
                pc=address,
                pc_hex=hex(address),
                mnemonic=mnem,
                op_str=op,
            )
        )
        step_counter += 1

    mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem_write)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    stop_addr = req.end_addr if req.end_addr is not None else RETURN_SENTINEL
    error_msg: str | None = None
    try:
        mu.emu_start(
            req.start_addr,
            stop_addr,
            timeout=req.timeout_ms * 1000,
            count=req.max_instructions + 2,
        )
    except UcError as exc:
        error_msg = str(exc)

    final_regs = snapshot_regs()
    if trace:
        deltas = {k: hex(v) for k, v in final_regs.items() if prev_regs.get(k) != v}
        trace[-1].reg_deltas = deltas
        if pending_mem_writes:
            trace[-1].mem_writes.extend(pending_mem_writes)
            pending_mem_writes.clear()

    if error_msg:
        exit_reason = "error"
    elif hit_return or final_regs.get("rip") == RETURN_SENTINEL or final_regs.get("eip") == RETURN_SENTINEL or final_regs.get("pc") == RETURN_SENTINEL:
        exit_reason = "returned"
    elif hit_max:
        exit_reason = "max_instructions"
    else:
        exit_reason = "end_addr"

    buffer_snapshots: dict[str, dict[str, str]] = {}
    for reg_name, buf_addr, buf_len in mapped_input_buffers:
        try:
            final_buf = bytes(mu.mem_read(buf_addr, buf_len))
            ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in final_buf.rstrip(b"\x00"))
            buffer_snapshots[reg_name] = {
                "addr_hex": hex(buf_addr),
                "hex": final_buf.hex(),
                "ascii": ascii_preview,
            }
        except Exception:
            continue

    return EmulateResponse(
        binary_id=binary_id,
        start_hex=hex(req.start_addr),
        exit_reason=exit_reason,
        error=error_msg,
        steps_executed=len(trace),
        initial_registers={k: hex(v) for k, v in initial_regs.items()},
        final_registers={k: hex(v) for k, v in final_regs.items()},
        executed_addresses=list(dict.fromkeys(executed_addrs)),
        buffer_snapshots=buffer_snapshots,
        trace=trace,
    )
