"""Deterministic multi-architecture assembly patcher (Keystone Engine)."""

from __future__ import annotations

from keystone import (
    KS_ARCH_ARM,
    KS_ARCH_ARM64,
    KS_ARCH_MIPS,
    KS_ARCH_X86,
    KS_MODE_32,
    KS_MODE_64,
    KS_MODE_ARM,
    KS_MODE_BIG_ENDIAN,
    KS_MODE_LITTLE_ENDIAN,
    KS_MODE_MIPS32,
    Ks,
    KsError,
)

from app.engines.disasm import get_capstone
from app.models.schemas import PatchPreviewResponse


def _get_keystone(arch: str, endian: str = "little") -> tuple[Ks, bytes]:
    end = KS_MODE_BIG_ENDIAN if endian == "big" else KS_MODE_LITTLE_ENDIAN
    if arch == "x86_64":
        return Ks(KS_ARCH_X86, KS_MODE_64), b"\x90"
    if arch == "x86":
        return Ks(KS_ARCH_X86, KS_MODE_32), b"\x90"
    if arch == "arm64":
        return Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN), b"\x1f\x20\x03\xd5"
    if arch == "arm":
        nop = b"\xe3\x20\xf0\x00" if endian == "big" else b"\x00\xf0\x20\xe3"
        return Ks(KS_ARCH_ARM, KS_MODE_ARM | end), nop
    if arch == "mips":
        return Ks(KS_ARCH_MIPS, KS_MODE_MIPS32 | end), b"\x00\x00\x00\x00"
    return Ks(KS_ARCH_X86, KS_MODE_64), b"\x90"


def find_section_for_vaddr(
    vaddr: int, sections: list[tuple[int, int, int]]
) -> tuple[int, int, int] | None:
    """Locate allocated (sec_vaddr, sec_offset, sec_size) containing vaddr."""
    for sec_vaddr, sec_offset, sec_size in sections:
        if sec_vaddr == 0 or sec_size == 0:
            continue
        if sec_vaddr <= vaddr < sec_vaddr + sec_size:
            return sec_vaddr, sec_offset, sec_size
    return None


def vaddr_to_file_offset(
    vaddr: int, sections: list[tuple[int, int, int]]
) -> int | None:
    """Convert virtual address to file offset using allocated (sec_vaddr, sec_offset, sec_size)."""
    sec = find_section_for_vaddr(vaddr, sections)
    if sec is None:
        return None
    sec_vaddr, sec_offset, _ = sec
    return sec_offset + (vaddr - sec_vaddr)


def preview_patch(
    arch: str,
    endian: str,
    binary_bytes: bytes,
    section_map: list[tuple[int, int, int]],
    addr: int,
    asm_code: str,
) -> PatchPreviewResponse:
    sec = find_section_for_vaddr(addr, section_map)
    if sec is None:
        return PatchPreviewResponse(
            addr=addr,
            addr_hex=hex(addr),
            asm=asm_code,
            original_bytes_hex="",
            assembled_bytes_hex="",
            padded_bytes_hex="",
            original_size=0,
            assembled_size=0,
            nop_pad_bytes=0,
            valid=False,
            warning=f"Address {hex(addr)} does not map to any allocated file section.",
        )

    sec_vaddr, sec_offset, sec_size = sec
    file_off = sec_offset + (addr - sec_vaddr)
    max_sec_remaining = min((sec_vaddr + sec_size) - addr, len(binary_bytes) - file_off)
    if file_off < 0 or max_sec_remaining <= 0:
        return PatchPreviewResponse(
            addr=addr,
            addr_hex=hex(addr),
            asm=asm_code,
            original_bytes_hex="",
            assembled_bytes_hex="",
            padded_bytes_hex="",
            original_size=0,
            assembled_size=0,
            nop_pad_bytes=0,
            valid=False,
            warning=f"Address {hex(addr)} is out of binary file bounds.",
        )

    # Disassemble the single original instruction at addr from baseline bytes
    md = get_capstone(arch, endian)
    orig_insns = list(md.disasm(binary_bytes[file_off : file_off + min(16, max_sec_remaining)], addr, count=1))
    orig_size = orig_insns[0].size if orig_insns else 1
    orig_bytes = binary_bytes[file_off : file_off + orig_size]

    ks, nop_unit = _get_keystone(arch, endian)
    try:
        encoding, _ = ks.asm(asm_code, addr=addr)
    except KsError as exc:
        return PatchPreviewResponse(
            addr=addr,
            addr_hex=hex(addr),
            asm=asm_code,
            original_bytes_hex=orig_bytes.hex(),
            assembled_bytes_hex="",
            padded_bytes_hex="",
            original_size=orig_size,
            assembled_size=0,
            nop_pad_bytes=0,
            valid=False,
            warning=f"Assembly syntax error: {exc}",
        )

    if not encoding:
        return PatchPreviewResponse(
            addr=addr,
            addr_hex=hex(addr),
            asm=asm_code,
            original_bytes_hex=orig_bytes.hex(),
            assembled_bytes_hex="",
            padded_bytes_hex="",
            original_size=orig_size,
            assembled_size=0,
            nop_pad_bytes=0,
            valid=False,
            warning="Keystone returned empty bytes.",
        )

    assembled = bytes(encoding)
    warning: str | None = None
    nop_pad_bytes = 0
    padded = assembled

    if len(assembled) < orig_size:
        diff = orig_size - len(assembled)
        if diff % len(nop_unit) == 0:
            padded = assembled + nop_unit * (diff // len(nop_unit))
            nop_pad_bytes = diff
    elif len(assembled) > max_sec_remaining:
        return PatchPreviewResponse(
            addr=addr,
            addr_hex=hex(addr),
            asm=asm_code,
            original_bytes_hex=orig_bytes.hex(),
            assembled_bytes_hex=assembled.hex(),
            padded_bytes_hex="",
            original_size=orig_size,
            assembled_size=len(assembled),
            nop_pad_bytes=0,
            valid=False,
            warning=f"Patch ({len(assembled)}B) exceeds remaining section space ({max_sec_remaining}B).",
        )
    elif len(assembled) > orig_size:
        warning = (
            f"Patch is {len(assembled)} bytes vs original instruction {orig_size} bytes; "
            f"applying will overwrite {len(assembled) - orig_size} byte(s) of the following instruction."
        )

    return PatchPreviewResponse(
        addr=addr,
        addr_hex=hex(addr),
        asm=asm_code,
        original_bytes_hex=orig_bytes.hex(),
        assembled_bytes_hex=assembled.hex(),
        padded_bytes_hex=padded.hex(),
        original_size=orig_size,
        assembled_size=len(assembled),
        nop_pad_bytes=nop_pad_bytes,
        valid=True,
        warning=warning,
    )


def apply_patch_overlay(
    raw_bytes: bytes,
    section_map: list[tuple[int, int, int]],
    patches: list[tuple[int, bytes]],
) -> bytes:
    """Apply ordered (vaddr, patched_bytes) overlays onto a copy of raw_bytes."""
    buf = bytearray(raw_bytes)
    for vaddr, pbytes in patches:
        sec = find_section_for_vaddr(vaddr, section_map)
        if sec is None:
            continue
        sec_vaddr, sec_offset, sec_size = sec
        off = sec_offset + (vaddr - sec_vaddr)
        if off >= 0 and (vaddr - sec_vaddr) + len(pbytes) <= sec_size and off + len(pbytes) <= len(buf):
            buf[off : off + len(pbytes)] = pbytes
    return bytes(buf)
