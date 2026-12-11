"""Sandboxed CPU Micro-Emulator & Time-Travel Delta Trace Recorder (Unicorn Engine 2)."""

from __future__ import annotations

import struct
import time
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ARCH_MIPS,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_INSN,
    UC_HOOK_INTR,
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
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)
from unicorn.mips_const import (
    UC_MIPS_REG_A0,
    UC_MIPS_REG_A1,
    UC_MIPS_REG_A2,
    UC_MIPS_REG_A3,
    UC_MIPS_REG_PC,
    UC_MIPS_REG_RA,
    UC_MIPS_REG_SP,
    UC_MIPS_REG_T0,
    UC_MIPS_REG_T1,
    UC_MIPS_REG_V0,
    UC_MIPS_REG_V1,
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
    UC_X86_INS_SYSCALL,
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
from app.engines.syscalls import SyscallState, handle_syscall
from app.models.schemas import EmulateRequest, EmulateResponse, MemoryWriteEvent, TraceStep

MAX_TOTAL_MAPPED_BYTES = 64 * 1024 * 1024  # 64 MB sandbox memory cap
STACK_SIZE = 0x10000  # 64 KB synthetic stack

X64_REGS = {
    "rax": UC_X86_REG_RAX, "rbx": UC_X86_REG_RBX, "rcx": UC_X86_REG_RCX,
    "rdx": UC_X86_REG_RDX, "rsi": UC_X86_REG_RSI, "rdi": UC_X86_REG_RDI,
    "rbp": UC_X86_REG_RBP, "rsp": UC_X86_REG_RSP, "r8": UC_X86_REG_R8,
    "r9": UC_X86_REG_R9, "r10": UC_X86_REG_R10, "r11": UC_X86_REG_R11,
    "rip": UC_X86_REG_RIP, "eflags": UC_X86_REG_EFLAGS,
}

X86_REGS = {
    "eax": UC_X86_REG_EAX, "ebx": UC_X86_REG_EBX, "ecx": UC_X86_REG_ECX,
    "edx": UC_X86_REG_EDX, "esi": UC_X86_REG_ESI, "edi": UC_X86_REG_EDI,
    "ebp": UC_X86_REG_EBP, "esp": UC_X86_REG_ESP, "eip": UC_X86_REG_EIP,
    "eflags": UC_X86_REG_EFLAGS,
}

ARM64_REGS = {
    "x0": UC_ARM64_REG_X0, "x1": UC_ARM64_REG_X1, "x2": UC_ARM64_REG_X2,
    "x3": UC_ARM64_REG_X3, "x4": UC_ARM64_REG_X4, "x5": UC_ARM64_REG_X5,
    "x6": UC_ARM64_REG_X6, "x7": UC_ARM64_REG_X7, "x8": UC_ARM64_REG_X8,
    "sp": UC_ARM64_REG_SP, "lr": UC_ARM64_REG_LR, "pc": UC_ARM64_REG_PC,
}

ARM32_REGS = {
    "r0": UC_ARM_REG_R0, "r1": UC_ARM_REG_R1, "r2": UC_ARM_REG_R2,
    "r3": UC_ARM_REG_R3, "r4": UC_ARM_REG_R4, "r5": UC_ARM_REG_R5,
    "r6": UC_ARM_REG_R6, "r7": UC_ARM_REG_R7, "sp": UC_ARM_REG_SP,
    "lr": UC_ARM_REG_LR, "pc": UC_ARM_REG_PC, "cpsr": UC_ARM_REG_CPSR,
}

MIPS32_REGS = {
    "v0": UC_MIPS_REG_V0, "v1": UC_MIPS_REG_V1, "a0": UC_MIPS_REG_A0,
    "a1": UC_MIPS_REG_A1, "a2": UC_MIPS_REG_A2, "a3": UC_MIPS_REG_A3,
    "t0": UC_MIPS_REG_T0, "t1": UC_MIPS_REG_T1, "sp": UC_MIPS_REG_SP,
    "ra": UC_MIPS_REG_RA, "pc": UC_MIPS_REG_PC,
}


def _align_down(addr: int, page: int = 0x1000) -> int:
    return addr & ~(page - 1)


def _align_up(size: int, page: int = 0x1000) -> int:
    return (size + page - 1) & ~(page - 1)


def _merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ordered = sorted(ranges)
    merged = [ordered[0]]
    for start, end in ordered[1:]:
        prev_s, prev_e = merged[-1]
        if start <= prev_e:
            merged[-1] = (prev_s, max(prev_e, end))
        else:
            merged.append((start, end))
    return merged


def _find_free_region(occupied: list[tuple[int, int]], preferred: int, size: int) -> int:
    """Return a page-aligned region of `size` bytes that does not overlap `occupied`."""
    candidates = [preferred, 0x68000000, 0x58000000, 0x48000000, 0x38000000, 0x28000000, 0x18000000]
    for base in candidates:
        end = base + size
        if all(end <= s or base >= e for s, e in occupied):
            occupied.append((base, end))
            return base
    highest = max((e for _, e in occupied), default=preferred)
    base = _align_up(highest + 0x10000)
    occupied.append((base, base + size))
    return base


def _create_uc(arch: str, endian: str = "little") -> tuple[Uc, dict[str, int]]:
    end = UC_MODE_BIG_ENDIAN if endian == "big" else UC_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        return Uc(UC_ARCH_X86, UC_MODE_64), X64_REGS
    if arch == "x86":
        return Uc(UC_ARCH_X86, UC_MODE_32), X86_REGS
    if arch == "arm64":
        return Uc(UC_ARCH_ARM64, UC_MODE_ARM | end), ARM64_REGS
    if arch == "arm":
        return Uc(UC_ARCH_ARM, UC_MODE_ARM | end), ARM32_REGS
    if arch == "mips":
        return Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | end), MIPS32_REGS
    return Uc(UC_ARCH_X86, UC_MODE_64), X64_REGS


def _error_response(binary_id: str, start_addr: int, message: str) -> EmulateResponse:
    return EmulateResponse(
        binary_id=binary_id,
        start_hex=hex(start_addr),
        exit_reason="error",
        error=message,
        steps_executed=0,
        initial_registers={},
        final_registers={},
        executed_addresses=[],
        buffer_snapshots={},
        trace=[],
    )


def emulate_function(
    binary_id: str,
    arch: str,
    endian: str,
    mapped_sections: list[tuple[int, bytes, int]] | list[tuple[int, bytes]],
    req: EmulateRequest,
) -> EmulateResponse:
    """Safely micro-emulate a function in Unicorn 2 and record a delta time-travel trace."""
    if arch not in ("x86_64", "x86", "arm64", "arm", "mips"):
        return _error_response(
            binary_id,
            req.start_addr,
            f"Micro-emulation for architecture '{arch}' is not supported (supported: x86_64, x86, arm64, arm, mips).",
        )

    try:
        mu, reg_map = _create_uc(arch, endian)
        md = get_capstone(arch, endian)

        # Normalize section tuples to (vaddr, data, virtual_size)
        norm_sections: list[tuple[int, bytes, int]] = []
        raw_ranges: list[tuple[int, int]] = []
        for item in mapped_sections:
            if len(item) == 3:
                vaddr, data, vsize = item  # type: ignore[misc]
            else:
                vaddr, data = item  # type: ignore[misc]
                vsize = len(data)
            eff_size = max(len(data), vsize)
            if vaddr <= 0 or eff_size <= 0:
                continue
            norm_sections.append((vaddr, data, eff_size))
            raw_ranges.append((_align_down(vaddr), _align_up(vaddr + eff_size)))

        merged_ranges = _merge_ranges(raw_ranges)
        total_mapped = sum(e - s for s, e in merged_ranges)
        if total_mapped > MAX_TOTAL_MAPPED_BYTES:
            return _error_response(
                binary_id,
                req.start_addr,
                f"Binary virtual footprint ({total_mapped // (1024 * 1024)} MB) exceeds 64 MB sandbox limit.",
            )

        occupied: list[tuple[int, int]] = []
        for start, end in merged_ranges:
            mu.mem_map(start, end - start, UC_PROT_ALL)
            occupied.append((start, end))

        for vaddr, data, _ in norm_sections:
            if data:
                mu.mem_write(vaddr, data)

        # Dynamically place non-overlapping stack & return sentinel regions
        stack_base = _find_free_region(occupied, 0x7FFF0000, STACK_SIZE)
        sentinel_addr = _find_free_region(occupied, 0xDEAD0000, 0x1000)

        mu.mem_map(stack_base, STACK_SIZE, UC_PROT_ALL)
        mu.mem_map(sentinel_addr, 0x1000, UC_PROT_ALL)
        mu.mem_write(sentinel_addr, b"\x1f\x20\x03\xd5" * 4 if arch == "arm64" else b"\x90" * 16)

        if arch == "x86_64":
            sp = stack_base + STACK_SIZE - 0x100
            mu.mem_write(sp, struct.pack("<Q", sentinel_addr))
            mu.reg_write(UC_X86_REG_RSP, sp)
            mu.reg_write(UC_X86_REG_RBP, sp + 0x40)
        elif arch == "x86":
            sp = stack_base + STACK_SIZE - 0x100
            mu.mem_write(sp, struct.pack("<I", sentinel_addr))
            mu.reg_write(UC_X86_REG_ESP, sp)
            mu.reg_write(UC_X86_REG_EBP, sp + 0x40)
        elif arch == "arm64":
            sp = stack_base + STACK_SIZE - 0x100
            mu.reg_write(UC_ARM64_REG_SP, sp)
            mu.reg_write(UC_ARM64_REG_LR, sentinel_addr)
        elif arch == "arm":
            sp = stack_base + STACK_SIZE - 0x100
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_LR, sentinel_addr)
        elif arch == "mips":
            sp = stack_base + STACK_SIZE - 0x100
            mu.reg_write(UC_MIPS_REG_SP, sp)
            mu.reg_write(UC_MIPS_REG_RA, sentinel_addr)

        # Apply caller-provided register values
        mask = 0xFFFFFFFF if arch in ("x86", "arm", "mips") else 0xFFFFFFFFFFFFFFFF
        for name, val in req.registers.items():
            reg_const = reg_map.get(name.lower())
            if reg_const is not None:
                mu.reg_write(reg_const, int(val) & mask)

        # Map dynamic heap region for caller-provided memory buffer inputs
        mapped_input_buffers: list[tuple[str, int, int]] = []
        if req.memory_inputs:
            prepared: list[tuple[str, bytes, int]] = []
            total_heap = 0
            for spec in req.memory_inputs[:16]:
                if spec.hex_bytes:
                    payload = bytes.fromhex(spec.hex_bytes)
                elif spec.utf8 is not None:
                    payload = spec.utf8.encode("utf-8") + b"\x00"
                else:
                    payload = b"\x00" * 16
                slot_size = max(64, _align_up(len(payload), 16))
                prepared.append((spec.reg.lower(), payload, slot_size))
                total_heap += slot_size

            heap_map_size = max(0x10000, _align_up(total_heap))
            heap_base = _find_free_region(occupied, 0x60000000, heap_map_size)
            mu.mem_map(heap_base, heap_map_size, UC_PROT_ALL)
            cursor = heap_base
            for reg_name, payload, slot_size in prepared:
                mu.mem_write(cursor, payload)
                reg_const = reg_map.get(reg_name)
                if reg_const is not None:
                    mu.reg_write(reg_const, cursor & mask)
                mapped_input_buffers.append((reg_name, cursor, len(payload)))
                cursor += slot_size
    except (UcError, ValueError, OverflowError) as exc:
        return _error_response(binary_id, req.start_addr, f"Emulator setup failed: {exc}")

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
    hit_interrupt = False
    interrupt_num: int | None = None
    stopped_in_hook = False
    syscall_state = SyscallState(arch=arch, stdin_bytes=req.stdin_utf8.encode("utf-8"))

    def hook_mem_write(uc: Uc, access: int, address: int, size: int, value: int, user_data: object) -> None:
        if len(pending_mem_writes) >= 16:
            return
        try:
            old_bytes = bytes(uc.mem_read(address, size))
        except Exception:
            old_bytes = b""
        byte_ord = "big" if endian == "big" else "little"
        new_bytes = int(value & ((1 << (size * 8)) - 1)).to_bytes(size, byteorder=byte_ord)
        pending_mem_writes.append(
            MemoryWriteEvent(
                addr=address,
                addr_hex=hex(address),
                size=size,
                old_hex=old_bytes.hex(),
                new_hex=new_bytes.hex(),
            )
        )

    def hook_syscall_x64(uc: Uc, user_data: object) -> None:
        nonlocal stopped_in_hook
        if req.enable_syscalls:
            handle_syscall(uc, syscall_state, max(0, step_counter - 1))
            if syscall_state.exited:
                stopped_in_hook = True
        else:
            nonlocal hit_interrupt, interrupt_num
            hit_interrupt = True
            interrupt_num = 0x80
            uc.emu_stop()

    def hook_intr(uc: Uc, intno: int, user_data: object) -> None:
        nonlocal hit_interrupt, interrupt_num, stopped_in_hook
        if req.enable_syscalls and ((arch == "x86" and intno == 0x80) or (arch == "arm64" and intno == 2)):
            handle_syscall(uc, syscall_state, max(0, step_counter - 1))
            if syscall_state.exited:
                stopped_in_hook = True
            return
        hit_interrupt = True
        interrupt_num = intno
        uc.emu_stop()

    def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        nonlocal step_counter, prev_regs, hit_max, hit_return, stopped_in_hook

        if trace:
            curr = snapshot_regs()
            deltas = {k: hex(v) for k, v in curr.items() if prev_regs.get(k) != v}
            trace[-1].reg_deltas = deltas
            if pending_mem_writes:
                trace[-1].mem_writes.extend(pending_mem_writes)
                pending_mem_writes.clear()
            prev_regs = curr

        if address == sentinel_addr:
            hit_return = True
            stopped_in_hook = True
            uc.emu_stop()
            return

        if step_counter >= req.max_instructions:
            hit_max = True
            stopped_in_hook = True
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
    mu.hook_add(UC_HOOK_INTR, hook_intr)
    if arch == "x86_64":
        mu.hook_add(UC_HOOK_INSN, hook_syscall_x64, None, 1, 0, UC_X86_INS_SYSCALL)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    stop_addr = req.end_addr if req.end_addr is not None else sentinel_addr
    error_msg: str | None = None
    t0 = time.monotonic()
    try:
        mu.emu_start(
            req.start_addr,
            stop_addr,
            timeout=req.timeout_ms * 1000,
            count=req.max_instructions + 2,
        )
    except UcError as exc:
        error_msg = str(exc)
    elapsed_ms = (time.monotonic() - t0) * 1000.0

    final_regs = snapshot_regs()
    if trace and not stopped_in_hook:
        deltas = {k: hex(v) for k, v in final_regs.items() if prev_regs.get(k) != v}
        trace[-1].reg_deltas = deltas
        if pending_mem_writes:
            trace[-1].mem_writes.extend(pending_mem_writes)
            pending_mem_writes.clear()

    final_pc = final_regs.get("rip") or final_regs.get("eip") or final_regs.get("pc") or 0

    if error_msg:
        exit_reason = "error"
    elif syscall_state.exited:
        exit_reason = "exited"
    elif hit_interrupt:
        exit_reason = "interrupt"
        error_msg = f"Stopped at software interrupt / syscall #{interrupt_num}"
    elif hit_return or final_pc == sentinel_addr:
        exit_reason = "returned"
    elif hit_max or step_counter >= req.max_instructions:
        exit_reason = "max_instructions"
    elif req.end_addr is not None and final_pc == req.end_addr:
        exit_reason = "end_addr"
    elif elapsed_ms >= req.timeout_ms * 0.85:
        exit_reason = "timeout"
        error_msg = f"Emulation timed out after {req.timeout_ms}ms."
    else:
        exit_reason = "timeout"
        error_msg = "Emulation stopped before reaching return address."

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
        exit_code=syscall_state.exit_code,
        steps_executed=len(trace),
        initial_registers={k: hex(v) for k, v in initial_regs.items()},
        final_registers={k: hex(v) for k, v in final_regs.items()},
        executed_addresses=list(dict.fromkeys(executed_addrs)),
        buffer_snapshots=buffer_snapshots,
        stdout=syscall_state.stdout_text,
        stderr=syscall_state.stderr_text,
        syscalls=syscall_state.events,
        trace=trace,
    )
