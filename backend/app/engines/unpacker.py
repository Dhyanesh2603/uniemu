"""Automated Write-then-Execute (W^X) OEP Unpacker powered by Unicorn Engine 2.

Monitors memory writes during emulation; the instant execution transfers to a
previously-written virtual address (Original Entry Point / OEP), stops cleanly
and dumps the decrypted in-memory payload so it can be loaded directly into the workbench.
"""

from __future__ import annotations

import struct
from typing import Any

from unicorn import (
    UC_ARCH_ARM64,
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_SP
from unicorn.x86_const import UC_X86_REG_EBP, UC_X86_REG_ESP, UC_X86_REG_RBP, UC_X86_REG_RSP

from app.engines.emulator import _align_down, _align_up, _find_free_region, _merge_ranges


def detect_oep_and_unpack(
    arch: str,
    mapped_sections: list[tuple[int, bytes, int]],
    start_addr: int,
    max_instructions: int = 50_000,
) -> dict[str, Any]:
    """Run unpacker stub in Unicorn 2 until PC enters freshly written memory (OEP)."""
    if arch == "x86_64":
        mu = Uc(UC_ARCH_X86, UC_MODE_64)
    elif arch == "x86":
        mu = Uc(UC_ARCH_X86, UC_MODE_32)
    elif arch == "arm64":
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    else:
        return {"unpacked": False, "error": f"Unpacker does not support arch '{arch}'."}

    raw_ranges = [
        (_align_down(vaddr), _align_up(vaddr + max(len(data), vsize)))
        for vaddr, data, vsize in mapped_sections
        if vaddr > 0 and max(len(data), vsize) > 0
    ]
    merged = _merge_ranges(raw_ranges)
    occupied: list[tuple[int, int]] = []

    try:
        for s, e in merged:
            mu.mem_map(s, e - s, UC_PROT_ALL)
            occupied.append((s, e))
        for vaddr, data, _ in mapped_sections:
            if vaddr > 0 and data:
                mu.mem_write(vaddr, data)

        stack_base = _find_free_region(occupied, 0x7FFF0000, 0x10000)
        sentinel = _find_free_region(occupied, 0xDEAD0000, 0x1000)
        mu.mem_map(stack_base, 0x10000, UC_PROT_ALL)
        mu.mem_map(sentinel, 0x1000, UC_PROT_ALL)
        sp = stack_base + 0xFF00
        if arch == "x86_64":
            mu.mem_write(sp, struct.pack("<Q", sentinel))
            mu.reg_write(UC_X86_REG_RSP, sp)
            mu.reg_write(UC_X86_REG_RBP, sp + 0x40)
        elif arch == "x86":
            mu.mem_write(sp, struct.pack("<I", sentinel))
            mu.reg_write(UC_X86_REG_ESP, sp)
            mu.reg_write(UC_X86_REG_EBP, sp + 0x40)
        elif arch == "arm64":
            mu.reg_write(UC_ARM64_REG_SP, sp)
            mu.reg_write(UC_ARM64_REG_LR, sentinel)
    except UcError as exc:
        return {"unpacked": False, "error": f"Unpacker init error: {exc}"}

    written_addrs: set[int] = set()
    stack_range = (stack_base, stack_base + 0x10000)
    oep_addr: int | None = None
    steps = 0

    def hook_write(uc: Uc, access: int, address: int, size: int, value: int, user_data: object) -> None:
        # Ignore normal stack pushes/locals; track non-stack code/data decryption writes
        if stack_range[0] <= address < stack_range[1]:
            return
        for b in range(min(size, 16)):
            written_addrs.add(address + b)

    def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        nonlocal oep_addr, steps
        steps += 1
        if address in written_addrs:
            oep_addr = address
            uc.emu_stop()
            return
        if address == sentinel or steps >= max_instructions:
            uc.emu_stop()

    mu.hook_add(UC_HOOK_MEM_WRITE, hook_write)
    mu.hook_add(UC_HOOK_CODE, hook_code)

    err: str | None = None
    try:
        mu.emu_start(start_addr, sentinel, timeout=3_000_000, count=max_instructions + 2)
    except UcError as exc:
        err = str(exc)

    if oep_addr is None:
        return {
            "unpacked": False,
            "oep_addr": None,
            "oep_hex": None,
            "steps_executed": steps,
            "written_byte_count": len(written_addrs),
            "error": err or "No write-then-execute (OEP) transition detected.",
        }

    min_w = min(written_addrs)
    max_w = max(written_addrs)
    dump_size = min(max(64, (max_w - min_w) + 1), 65536)
    dumped = bytes(mu.mem_read(min_w, dump_size))

    return {
        "unpacked": True,
        "oep_addr": oep_addr,
        "oep_hex": hex(oep_addr),
        "dump_start_addr": min_w,
        "dump_start_hex": hex(min_w),
        "dump_size": len(dumped),
        "steps_executed": steps,
        "written_byte_count": len(written_addrs),
        "payload_bytes": dumped,
    }
