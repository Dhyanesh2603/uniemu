"""Deterministic Container, Firmware (Mini-Binwalk), APK & Game ROM Inspector (Zero-AI)."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import Any

MAX_APK_ENTRIES = 10_000
MAX_APK_EXTRACT_BYTES = 25 * 1024 * 1024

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
    """Mini-Binwalk deterministic signature scanner with per-signature fairness cap."""
    hits: list[dict[str, Any]] = []
    per_sig_cap = max(10, limit // len(EMBEDDED_SIGNATURES) + 4)

    for sig, label in EMBEDDED_SIGNATURES:
        start = 0
        found_for_sig = 0
        while found_for_sig < per_sig_cap:
            idx = raw_bytes.find(sig, start)
            if idx == -1:
                break
            if idx > 0 or label not in ("PE / DOS Executable", "ELF Executable"):
                if sig == b"MZ":
                    if idx + 0x40 > len(raw_bytes):
                        start = idx + 2
                        continue
                    e_lfanew = struct.unpack_from("<I", raw_bytes, idx + 0x3C)[0]
                    if not (
                        0x40 <= e_lfanew <= 0x400
                        and idx + e_lfanew + 4 <= len(raw_bytes)
                        and raw_bytes[idx + e_lfanew : idx + e_lfanew + 4] == b"PE\x00\x00"
                    ):
                        start = idx + 2
                        continue
                hits.append(
                    {
                        "offset": idx,
                        "offset_hex": f"0x{idx:08x}",
                        "signature": label,
                        "magic_hex": sig.hex(),
                        "carvable": label in ("ELF Executable", "PE / DOS Executable"),
                    }
                )
                found_for_sig += 1
            start = idx + len(sig)

    hits.sort(key=lambda h: h["offset"])
    return hits[:limit]


def inspect_apk_archive(raw_bytes: bytes) -> dict[str, Any] | None:
    """Inspect Android APK (ZIP) archives deterministically with entry caps."""
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = zf.namelist()[:MAX_APK_ENTRIES]
            if "AndroidManifest.xml" not in names and not any(n.endswith(".dex") for n in names):
                return None
            native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            dex_files = [n for n in names if n.endswith(".dex")]
            return {
                "kind": "ANDROID_APK",
                "total_entries": len(names),
                "has_manifest": "AndroidManifest.xml" in names,
                "dex_files": dex_files[:50],
                "native_libs": native_libs[:50],
                "sample_entries": names[:30],
            }
    except (zipfile.BadZipFile, zlib.error, RuntimeError, EOFError):
        return None


def extract_apk_entry(raw_bytes: bytes, entry_path: str) -> bytes | None:
    """Stream-extract a single APK file with hard decompressed byte cap (ZIP bomb safe)."""
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            info = zf.getinfo(entry_path)
            if info.is_dir():
                return None
            chunks: list[bytes] = []
            total = 0
            with zf.open(info, "r") as fp:
                while True:
                    chunk = fp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_APK_EXTRACT_BYTES:
                        return None
                    chunks.append(chunk)
            return b"".join(chunks)
    except (zipfile.BadZipFile, KeyError, zlib.error, RuntimeError, EOFError):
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


def _gba_checksum_valid(raw_bytes: bytes) -> bool:
    if len(raw_bytes) < 0xBE:
        return False
    chk = 0
    for i in range(0xA0, 0xBD):
        chk = (chk - raw_bytes[i]) & 0xFF
    expected = (chk - 0x19) & 0xFF
    return raw_bytes[0xBD] == expected


def inspect_game_rom(filename: str, raw_bytes: bytes) -> dict[str, Any] | None:
    """Deterministically parse Game Boy Advance (.gba) and iNES (.nes) ROM headers."""
    lower = filename.lower()

    # Reject standard executable/archive containers from accidental ROM false-positives
    if raw_bytes.startswith((b"\x7fELF", b"MZ", b"PK\x03\x04")):
        return None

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

    # Game Boy Advance (.gba) header (>= 192 bytes; fixed byte 0x96 @ 0xB2 + complement checksum @ 0xBD)
    if len(raw_bytes) >= 0xC0:
        fixed_ok = raw_bytes[0xB2] == 0x96
        checksum_ok = _gba_checksum_valid(raw_bytes)
        if lower.endswith(".gba") or (fixed_ok and checksum_ok):
            title = raw_bytes[0xA0:0xAC].split(b"\x00")[0].decode("ascii", errors="ignore").strip()
            game_code = raw_bytes[0xAC:0xB0].decode("ascii", errors="ignore").strip()
            maker_code = raw_bytes[0xB0:0xB2].decode("ascii", errors="ignore").strip()
            return {
                "kind": "GBA_ROM",
                "system": "Game Boy Advance (ARM7TDMI / ARM32)",
                "title": title or "UNTITLED",
                "game_code": game_code,
                "maker_code": maker_code,
                "rom_size_bytes": len(raw_bytes),
                "header_checksum_valid": fixed_ok and checksum_ok,
            }

    return None
