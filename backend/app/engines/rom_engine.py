"""Game Boy Advance (ARM7TDMI / ARM32) Hardware & Mode 3 VRAM Emulator (Unicorn Engine 2).

Maps real GBA memory regions:
- 0x02000000: EWRAM (256 KB)
- 0x03000000: IWRAM (32 KB, stack top 0x03007F00)
- 0x04000000: I/O Registers (DISPCNT @ 0x04000000, KEYINPUT @ 0x04000130)
- 0x06000000: VRAM (96 KB, Mode 3 = 240x160 16-bit RGB555 framebuffer)
- 0x08000000: Game Pak ROM
"""

from __future__ import annotations

import base64
import struct
from typing import Any

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_MODE_ARM,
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
    UC_ARM_REG_SP,
)

GBA_EWRAM_BASE = 0x02000000
GBA_EWRAM_SIZE = 0x00040000  # 256 KB
GBA_IWRAM_BASE = 0x03000000
GBA_IWRAM_SIZE = 0x00008000  # 32 KB
GBA_IO_BASE = 0x04000000
GBA_IO_SIZE = 0x00001000     # 4 KB
GBA_VRAM_BASE = 0x06000000
GBA_VRAM_SIZE = 0x00018000   # 96 KB
GBA_ROM_BASE = 0x08000000

GBA_WIDTH = 240
GBA_HEIGHT = 160
GBA_FRAME_BYTES = GBA_WIDTH * GBA_HEIGHT * 2  # 76,800 bytes RGB555


def _align_up(n: int, page: int = 0x1000) -> int:
    return (n + page - 1) & ~(page - 1)


def rgb555_to_rgba(vram_bytes: bytes) -> bytes:
    """Decode 240x160 16-bit little-endian RGB555 (0bbbbbgggggrrrrr) to RGBA8888."""
    pixel_count = GBA_WIDTH * GBA_HEIGHT
    out = bytearray(pixel_count * 4)
    limit = min(pixel_count, len(vram_bytes) // 2)
    for i in range(limit):
        px = vram_bytes[i * 2] | (vram_bytes[i * 2 + 1] << 8)
        r = (px & 0x1F) << 3
        g = ((px >> 5) & 0x1F) << 3
        b = ((px >> 10) & 0x1F) << 3
        off = i * 4
        out[off] = r | (r >> 5)
        out[off + 1] = g | (g >> 5)
        out[off + 2] = b | (b >> 5)
        out[off + 3] = 255
    return bytes(out)


def run_gba_rom_frame(
    rom_bytes: bytes,
    max_instructions: int = 150_000,
    key_mask: int = 0x03FF,
) -> dict[str, Any]:
    """Execute a GBA ARM32 ROM inside Unicorn and return decoded Mode 3 RGBA framebuffer + I/O state."""
    if not rom_bytes:
        return {"ok": False, "error": "Empty ROM."}

    rom_map_size = max(0x10000, _align_up(min(len(rom_bytes), 32 * 1024 * 1024)))
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    try:
        mu.mem_map(GBA_EWRAM_BASE, GBA_EWRAM_SIZE, UC_PROT_ALL)
        mu.mem_map(GBA_IWRAM_BASE, GBA_IWRAM_SIZE, UC_PROT_ALL)
        mu.mem_map(GBA_IO_BASE, GBA_IO_SIZE, UC_PROT_ALL)
        mu.mem_map(GBA_VRAM_BASE, GBA_VRAM_SIZE, UC_PROT_ALL)
        mu.mem_map(GBA_ROM_BASE, rom_map_size, UC_PROT_ALL)

        mu.mem_write(GBA_ROM_BASE, rom_bytes[:rom_map_size])
        # Initialize KEYINPUT (0x04000130): 0x03FF means all buttons released (active-low)
        mu.mem_write(GBA_IO_BASE + 0x130, struct.pack("<H", key_mask & 0x03FF))

        mu.reg_write(UC_ARM_REG_SP, GBA_IWRAM_BASE + 0x7F00)
        mu.reg_write(UC_ARM_REG_LR, GBA_ROM_BASE)
    except UcError as exc:
        return {"ok": False, "error": f"GBA memory init failed: {exc}"}

    steps = 0
    prev_pc = -1
    halted_loop = False

    def hook_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        nonlocal steps, prev_pc, halted_loop
        steps += 1
        # Detect classic GBA `b .` (infinite frame-wait loop) to exit immediately once frame is drawn!
        if address == prev_pc:
            halted_loop = True
            uc.emu_stop()
            return
        prev_pc = address
        if steps >= max_instructions:
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code)

    error: str | None = None
    try:
        mu.emu_start(GBA_ROM_BASE, GBA_ROM_BASE + rom_map_size, timeout=3_000_000, count=max_instructions + 4)
    except UcError as exc:
        error = str(exc)

    dispcnt = struct.unpack("<H", bytes(mu.mem_read(GBA_IO_BASE, 2)))[0]
    vram_raw = bytes(mu.mem_read(GBA_VRAM_BASE, GBA_FRAME_BYTES))
    rgba = rgb555_to_rgba(vram_raw)
    non_black_pixels = sum(1 for i in range(0, len(vram_raw), 2) if (vram_raw[i] | vram_raw[i + 1]) != 0)

    regs = {
        "r0": hex(mu.reg_read(UC_ARM_REG_R0)),
        "r1": hex(mu.reg_read(UC_ARM_REG_R1)),
        "r2": hex(mu.reg_read(UC_ARM_REG_R2)),
        "r3": hex(mu.reg_read(UC_ARM_REG_R3)),
        "r4": hex(mu.reg_read(UC_ARM_REG_R4)),
        "r5": hex(mu.reg_read(UC_ARM_REG_R5)),
        "sp": hex(mu.reg_read(UC_ARM_REG_SP)),
        "lr": hex(mu.reg_read(UC_ARM_REG_LR)),
        "pc": hex(mu.reg_read(UC_ARM_REG_PC)),
        "cpsr": hex(mu.reg_read(UC_ARM_REG_CPSR)),
    }

    return {
        "ok": error is None,
        "error": error,
        "width": GBA_WIDTH,
        "height": GBA_HEIGHT,
        "steps_executed": steps,
        "halted_at_vblank_loop": halted_loop,
        "dispcnt_hex": hex(dispcnt),
        "video_mode": dispcnt & 0x7,
        "non_black_pixels": non_black_pixels,
        "rgba_base64": base64.b64encode(rgba).decode("ascii"),
        "registers": regs,
        "memory_map": [
            {"region": "EWRAM", "start": "0x02000000", "size": "256 KB"},
            {"region": "IWRAM", "start": "0x03000000", "size": "32 KB"},
            {"region": "I/O Registers", "start": "0x04000000", "size": "4 KB"},
            {"region": "VRAM (Mode 3 Framebuffer)", "start": "0x06000000", "size": "96 KB"},
            {"region": "Game Pak ROM", "start": "0x08000000", "size": f"{len(rom_bytes)} B"},
        ],
    }
