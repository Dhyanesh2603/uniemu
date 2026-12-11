"""Deterministic binary ingestion & fingerprinting engine powered by LIEF."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Literal

import lief

from app.models.schemas import (
    BinaryOverview,
    MitigationsInfo,
    SectionInfo,
    StringInfo,
    SymbolInfo,
)

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")


@dataclass
class ParsedBinary:
    overview: BinaryOverview
    raw_bytes: bytes
    symbols: list[SymbolInfo]
    section_bytes: dict[str, tuple[int, int, bytes]]  # name -> (vaddr, offset, bytes)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return round(ent, 3)


def extract_strings(
    section_name: str, vaddr: int, offset: int, data: bytes, limit: int = 200
) -> list[StringInfo]:
    results: list[StringInfo] = []
    for match in PRINTABLE_RE.finditer(data):
        if len(results) >= limit:
            break
        rel = match.start()
        val = match.group().decode("ascii", errors="ignore").strip()
        if len(val) < 4:
            continue
        addr = vaddr + rel
        results.append(
            StringInfo(
                vaddr=addr,
                vaddr_hex=hex(addr),
                offset=offset + rel,
                value=val[:256],
                section=section_name,
                encoding="ascii",
            )
        )
    return results


def _detect_elf_arch(binary: lief.ELF.Binary) -> tuple[Literal["x86_64", "x86", "arm64", "arm", "mips", "unknown"], int]:
    arch = binary.header.machine_type
    if arch == lief.ELF.ARCH.X86_64:
        return "x86_64", 64
    if arch == lief.ELF.ARCH.I386:
        return "x86", 32
    if arch == lief.ELF.ARCH.AARCH64:
        return "arm64", 64
    if arch == lief.ELF.ARCH.ARM:
        return "arm", 32
    if arch == lief.ELF.ARCH.MIPS:
        return "mips", 32
    return "unknown", 64


def _detect_pe_arch(binary: lief.PE.Binary) -> tuple[Literal["x86_64", "x86", "arm64", "arm", "mips", "unknown"], int]:
    machine = binary.header.machine
    if machine == lief.PE.Header.MACHINE_TYPES.AMD64:
        return "x86_64", 64
    if machine == lief.PE.Header.MACHINE_TYPES.I386:
        return "x86", 32
    if machine == lief.PE.Header.MACHINE_TYPES.ARM64:
        return "arm64", 64
    if machine == lief.PE.Header.MACHINE_TYPES.ARM:
        return "arm", 32
    return "unknown", 64


def _detect_macho_arch(binary: lief.MachO.Binary) -> tuple[Literal["x86_64", "x86", "arm64", "arm", "mips", "unknown"], int]:
    cpu = binary.header.cpu_type
    if cpu == lief.MachO.Header.CPU_TYPE.X86_64:
        return "x86_64", 64
    if cpu == lief.MachO.Header.CPU_TYPE.X86:
        return "x86", 32
    if cpu == lief.MachO.Header.CPU_TYPE.ARM64:
        return "arm64", 64
    if cpu == lief.MachO.Header.CPU_TYPE.ARM:
        return "arm", 32
    return "unknown", 64


def ingest_binary(binary_id: str, filename: str, raw_bytes: bytes) -> ParsedBinary:
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    lief_bin = lief.parse(raw_bytes)
    if isinstance(lief_bin, lief.MachO.FatBinary) and len(lief_bin) > 0:
        lief_bin = lief_bin.at(0)

    sections: list[SectionInfo] = []
    section_bytes: dict[str, tuple[int, int, bytes]] = {}
    symbols: list[SymbolInfo] = []
    seen_sym_addrs: set[int] = set()
    imports: list[str] = []
    exports: list[SymbolInfo] = []
    strings: list[StringInfo] = []
    mitigations = MitigationsInfo()

    fmt: Literal["ELF", "PE", "MACHO", "RAW"] = "RAW"
    arch: Literal["x86_64", "x86", "arm64", "arm", "mips", "unknown"] = "x86_64"
    bits = 64
    endian: Literal["little", "big"] = "little"
    entry_point = 0x401000
    image_base = 0x400000

    if isinstance(lief_bin, lief.ELF.Binary):
        fmt = "ELF"
        arch, bits = _detect_elf_arch(lief_bin)
        endian = "big" if lief_bin.header.identity_data == lief.ELF.Header.ELF_DATA.MSB else "little"
        entry_point = int(lief_bin.entrypoint)
        image_base = int(lief_bin.imagebase or 0x400000)
        mitigations = MitigationsInfo(
            nx=bool(lief_bin.has_nx),
            pie=bool(lief_bin.is_pie),
            relro=None,
        )

        for sec in lief_bin.sections:
            if not sec.name or (sec.size == 0 and len(sec.content) == 0):
                continue
            data = bytes(sec.content)
            ent = shannon_entropy(data)
            flags = sec.flags
            is_exec = bool(flags & int(lief.ELF.Section.FLAGS.EXECINSTR))
            is_write = bool(flags & int(lief.ELF.Section.FLAGS.WRITE))
            is_alloc = bool(flags & int(lief.ELF.Section.FLAGS.ALLOC))
            perms = ("r" if is_alloc else "-") + ("w" if is_write else "-") + ("x" if is_exec else "-")
            vaddr = int(sec.virtual_address)
            off = int(sec.file_offset)
            vsize = max(len(data), int(sec.size))
            sections.append(
                SectionInfo(
                    name=sec.name,
                    vaddr=vaddr,
                    vaddr_hex=hex(vaddr),
                    offset=off,
                    size=len(data),
                    virtual_size=vsize,
                    permissions=perms,
                    entropy=ent,
                    is_executable=is_exec,
                    is_packed_suspect=ent >= 7.2,
                )
            )
            section_bytes[sec.name] = (vaddr, off, data)
            if not is_exec and is_alloc and len(strings) < 300:
                strings.extend(extract_strings(sec.name, vaddr, off, data))

        # Fallback to PT_LOAD segments if section headers were stripped
        if not sections:
            for idx, seg in enumerate(lief_bin.segments):
                if seg.type != lief.ELF.Segment.TYPE.LOAD:
                    continue
                data = bytes(seg.content)
                name = f"PT_LOAD_{idx}"
                vaddr = int(seg.virtual_address)
                off = int(seg.file_offset)
                vsize = max(len(data), int(seg.virtual_size))
                is_exec = bool(int(seg.flags) & int(lief.ELF.Segment.FLAGS.X))
                is_write = bool(int(seg.flags) & int(lief.ELF.Segment.FLAGS.W))
                is_read = bool(int(seg.flags) & int(lief.ELF.Segment.FLAGS.R))
                perms = ("r" if is_read else "-") + ("w" if is_write else "-") + ("x" if is_exec else "-")
                ent = shannon_entropy(data)
                sections.append(
                    SectionInfo(
                        name=name,
                        vaddr=vaddr,
                        vaddr_hex=hex(vaddr),
                        offset=off,
                        size=len(data),
                        virtual_size=vsize,
                        permissions=perms,
                        entropy=ent,
                        is_executable=is_exec,
                        is_packed_suspect=ent >= 7.2,
                    )
                )
                section_bytes[name] = (vaddr, off, data)

        for sym in list(lief_bin.symtab_symbols) + list(lief_bin.dynamic_symbols):
            if sym.name and sym.value and sym.type == lief.ELF.Symbol.TYPE.FUNC:
                addr = int(sym.value)
                if addr not in seen_sym_addrs:
                    seen_sym_addrs.add(addr)
                    symbols.append(
                        SymbolInfo(
                            name=sym.name,
                            vaddr=addr,
                            vaddr_hex=hex(addr),
                            size=int(sym.size),
                            kind="function",
                        )
                    )
        for imp in lief_bin.imported_functions:
            if imp.name:
                imports.append(imp.name)
        for exp in lief_bin.exported_functions:
            if exp.name and exp.address:
                addr = int(exp.address)
                exports.append(
                    SymbolInfo(name=exp.name, vaddr=addr, vaddr_hex=hex(addr), kind="export")
                )
                if addr not in seen_sym_addrs:
                    seen_sym_addrs.add(addr)
                    symbols.append(
                        SymbolInfo(name=exp.name, vaddr=addr, vaddr_hex=hex(addr), kind="function")
                    )

    elif isinstance(lief_bin, lief.PE.Binary):
        fmt = "PE"
        arch, bits = _detect_pe_arch(lief_bin)
        image_base = int(lief_bin.optional_header.imagebase)
        entry_rva = int(lief_bin.optional_header.addressof_entrypoint)
        entry_point = (image_base + entry_rva) if entry_rva else 0
        mitigations = MitigationsInfo(
            nx=bool(lief_bin.has_nx),
            aslr=bool(lief_bin.optional_header.has(lief.PE.OptionalHeader.DLL_CHARACTERISTICS.DYNAMIC_BASE)),
        )

        for idx, sec in enumerate(lief_bin.sections):
            data = bytes(sec.content)
            sec_name = sec.name.strip("\x00") or f".sec{idx}"
            ent = shannon_entropy(data)
            is_exec = bool(sec.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE))
            is_write = bool(sec.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_WRITE))
            is_read = bool(sec.has_characteristic(lief.PE.Section.CHARACTERISTICS.MEM_READ))
            perms = ("r" if is_read else "-") + ("w" if is_write else "-") + ("x" if is_exec else "-")
            vaddr = image_base + int(sec.virtual_address)
            off = int(sec.pointerto_raw_data)
            vsize = max(len(data), int(sec.virtual_size))
            sections.append(
                SectionInfo(
                    name=sec_name,
                    vaddr=vaddr,
                    vaddr_hex=hex(vaddr),
                    offset=off,
                    size=len(data),
                    virtual_size=vsize,
                    permissions=perms,
                    entropy=ent,
                    is_executable=is_exec,
                    is_packed_suspect=ent >= 7.2,
                )
            )
            section_bytes[sec_name] = (vaddr, off, data)
            if not is_exec and len(strings) < 300:
                strings.extend(extract_strings(sec_name, vaddr, off, data))

        for imp in lief_bin.imports:
            for entry in imp.entries:
                if entry.name:
                    imports.append(f"{imp.name}!{entry.name}")
        if lief_bin.has_exports:
            for exp in lief_bin.get_export().entries:
                if exp.is_forwarded or not exp.address or not exp.name:
                    continue
                addr = image_base + int(exp.address)
                exports.append(
                    SymbolInfo(name=exp.name, vaddr=addr, vaddr_hex=hex(addr), kind="export")
                )
                if addr not in seen_sym_addrs:
                    seen_sym_addrs.add(addr)
                    symbols.append(
                        SymbolInfo(name=exp.name, vaddr=addr, vaddr_hex=hex(addr), kind="function")
                    )

    elif isinstance(lief_bin, lief.MachO.Binary):
        fmt = "MACHO"
        arch, bits = _detect_macho_arch(lief_bin)
        image_base = int(lief_bin.imagebase or 0x100000000)
        entry_point = int(lief_bin.entrypoint or 0)
        mitigations = MitigationsInfo(nx=bool(lief_bin.has_nx), pie=bool(lief_bin.is_pie))

        for idx, sec in enumerate(lief_bin.sections):
            data = bytes(sec.content)
            sec_name = sec.name or f"__sec{idx}"
            ent = shannon_entropy(data)
            vaddr = int(sec.virtual_address)
            off = int(sec.offset)
            vsize = max(len(data), int(sec.size))
            is_exec = bool(sec.name == "__text" or (sec.segment_name == "__TEXT" and "text" in sec.name.lower()))
            perms = "r-x" if is_exec else "r--"
            sections.append(
                SectionInfo(
                    name=sec_name,
                    vaddr=vaddr,
                    vaddr_hex=hex(vaddr),
                    offset=off,
                    size=len(data),
                    virtual_size=vsize,
                    permissions=perms,
                    entropy=ent,
                    is_executable=is_exec,
                    is_packed_suspect=ent >= 7.2,
                )
            )
            section_bytes[sec_name] = (vaddr, off, data)
            if not is_exec and len(strings) < 300:
                strings.extend(extract_strings(sec_name, vaddr, off, data))

        for sym in lief_bin.symbols:
            if sym.name and sym.value and sym.value not in seen_sym_addrs:
                addr = int(sym.value)
                seen_sym_addrs.add(addr)
                symbols.append(SymbolInfo(name=sym.name, vaddr=addr, vaddr_hex=hex(addr), kind="function"))

    else:
        fmt = "RAW"
        ent = shannon_entropy(raw_bytes)
        if filename.lower().endswith(".gba") and len(raw_bytes) >= 0xC0:
            arch = "arm"
            bits = 32
            image_base = 0x08000000
            entry_point = 0x08000000
            sec_name = ".gba_rom"
        else:
            sec_name = ".raw"
        sections.append(
            SectionInfo(
                name=sec_name,
                vaddr=entry_point,
                vaddr_hex=hex(entry_point),
                offset=0,
                size=len(raw_bytes),
                virtual_size=len(raw_bytes),
                permissions="rwx",
                entropy=ent,
                is_executable=True,
                is_packed_suspect=ent >= 7.2,
            )
        )
        section_bytes[sec_name] = (entry_point, 0, raw_bytes)
        strings.extend(extract_strings(sec_name, entry_point, 0, raw_bytes))

    if entry_point and entry_point not in seen_sym_addrs:
        symbols.insert(
            0,
            SymbolInfo(
                name="entry_point",
                vaddr=entry_point,
                vaddr_hex=hex(entry_point),
                size=0,
                kind="function",
            ),
        )

    overview = BinaryOverview(
        id=binary_id,
        filename=filename,
        sha256=sha256,
        size=len(raw_bytes),
        format=fmt,
        arch=arch,
        bits=bits,
        endian=endian,
        entry_point=entry_point,
        entry_point_hex=hex(entry_point),
        image_base=image_base,
        mitigations=mitigations,
        sections=sections,
        imports=sorted(set(imports))[:300],
        exports=exports[:200],
        strings=strings[:300],
        function_count=len(symbols),
        patch_count=0,
    )
    return ParsedBinary(
        overview=overview,
        raw_bytes=raw_bytes,
        symbols=symbols,
        section_bytes=section_bytes,
    )
