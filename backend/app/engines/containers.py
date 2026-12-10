"""Deterministic Container, Firmware (Mini-Binwalk), APK & Game ROM Inspector (Zero-AI)."""

from __future__ import annotations

import io
import struct
import zipfile
from typing import Any

# Magic signatures for embedded firmware / archive carving
EMBEDDED_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF Executable"),
    (b"MZ", "PE / DOS Executable"),
    (b"hsqs", "SquashFS Filesystem (LE)"),
    (b"sqsh", "SquashFS Filesystem (BE)"),
    (b"\x1f\x8b\x08", "GZIP Compressed Stream"),
    (b"PK\x03\x04", "ZIP / APK Archive"),
    (b"\x27\x05\x19\x56", "U-Boot Legacy uImage"),
    (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (DTB)"),
    (b"-----BEGIN ", "PEM Key / Certificate"),
    (b"dex\n035\x00", "Android DEX Bytecode (v035)"),
    (b"dex\n039\x00", "Android DEX Bytecode (v039)"),
]


def scan_embedded_signatures(raw_bytes: bytes, limit: int = 100) -> list[dict[str, Any]]:
    """Mini-Binwalk deterministic signature scanner for firmware & composite binaries."""
    hits: list[dict[str, Any]] = []
    for sig, label in EMBEDDED_SIGNATURES:
        start = 0
        while len(hits) < limit:
            idx = raw_bytes.find(sig, start)
            if idx == -1:
                break
            # Skip offset 0 if it's just the outer file's own header for MZ/ELF
            if idx > 0 or label not in ("PE / DOS Executable", "ELF Executable"):
                # Reduce false positives on 2-byte MZ by checking PE signature nearby
                if sig == b"MZ":
                    if idx + 0x40 > len(raw_bytes):
                        start = idx + 2
                        continue
                    e_lfanew = struct.unpack_from("<I", raw_bytes, idx + 0x3C)[0]
                    if not (0x40 <= e_lfanew <= 0x400 and idx + e_lfanew + 4 <= len(raw_bytes) and raw_bytes[idx + e_lfanew : idx + e_lfanew + 4] == b"PE\x00\x00"):
                        start = idx + 2
                        continue
                hits.append(
                    {
                        "offset": idx,
                        "offset_hex": f"0x{idx:08x}",
                        "signature": label,
                        "magic_hex": sig.hex(),
                    }
                )
            start = idx + len(sig)
    hits.sort(key=lambda h: h["offset"])
    return hits[:limit]


def inspect_apk_archive(raw_bytes: bytes) -> dict[str, Any] | None:
    """Inspect Android APK (ZIP) archives deterministically."""
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" not in names and not any(n.endswith(".dex") for n in names):
                return None
            native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            dex_files = [n for n in names if n.endswith(".dex")]
            return {
                "kind": "ANDROID_APK",
                "total_entries": len(names),
                "has_manifest": "AndroidManifest.xml" in names,
                "dex_files": dex_files,
                "native_libs": native_libs[:50],
                "sample_entries": names[:30],
            }
    except zipfile.BadZipFile:
        return None


def extract_apk_entry(raw_bytes: bytes, entry_path: str) -> bytes | None:
    """Safely extract a single file (e.g. lib/arm64-v8a/libnative.so) from an APK archive."""
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            if entry_path not in zf.namelist():
                return None
            info = zf.getinfo(entry_path)
            if info.file_size > 25 * 1024 * 1024:
                return None
            return zf.read(entry_path)
    except zipfile.BadZipFile:
        return None


def carve_embedded_binary(raw_bytes: bytes, offset: int) -> tuple[str, bytes] | None:
    """Carve an embedded ELF or PE binary starting at a firmware byte offset."""
    if offset < 0 or offset >= len(raw_bytes):
        return None
    sliced = raw_bytes[offset:]
    if sliced.startswith(b"\x7fELF"):
        return f"carved_{offset:x}.elf", sliced
    if sliced.startswith(b"MZ"):
        return f"carved_{offset:x}.exe", sliced
    return f"carved_{offset:x}.bin", sliced


def inspect_game_rom(filename: str, raw_bytes: bytes) -> dict[str, Any] | None:
    """Deterministically parse Game Boy Advance (.gba) and iNES (.nes) ROM headers."""
    lower = filename.lower()

    # iNES (.nes) header: "NES\x1a"
    if raw_bytes.startswith(b"NES\x1a") and len(raw_bytes) >= 16:
        prg_banks = raw_bytes[4]
        chr_banks = raw_bytes[5]
        flags6 = raw_bytes[6]
        flags7 = raw_bytes[7]
        mapper = ((flags7 & 0xF0) | (flags6 >> 4))
        return {
            "kind": "NES_ROM",
            "system": "Nintendo Entertainment System (6502)",
            "prg_rom_kb": prg_banks * 16,
            "chr_rom_kb": chr_banks * 8,
            "mapper_id": mapper,
            "mirroring": "vertical" if (flags6 & 1) else "horizontal",
            "battery_ram": bool(flags6 & 2),
        }

    # Game Boy Advance (.gba) header (at least 192 bytes; 0xB2 fixed byte == 0x96)
    if (lower.endswith(".gba") or (len(raw_bytes) >= 0xC0 and raw_bytes[0xB2] == 0x96)) and len(raw_bytes) >= 0xC0:
        title = raw_bytes[0xA0:0xAC].split(b"\x00")[0].decode("ascii", errors="ignore").strip()
        game_code = raw_bytes[0xAC:0xB0].decode("ascii", errors="ignore").strip()
        maker_code = raw_bytes[0xB0:0xB2].decode("ascii", errors="ignore").strip()
        header_valid = raw_bytes[0xB2] == 0x96
        if header_valid or lower.endswith(".gba"):
            return {
                "kind": "GBA_ROM",
                "system": "Game Boy Advance (ARM7TDMI / ARM32)",
                "title": title or "UNTITLED",
                "game_code": game_code,
                "maker_code": maker_code,
                "rom_size_bytes": len(raw_bytes),
                "header_checksum_valid": header_valid,
            }

    return None
