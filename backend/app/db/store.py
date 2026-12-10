"""SQLite-backed .ueproj Binary World-Model & Patch/Workspace Store."""

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.engines.disasm import DisasmAnalysis, analyze_disassembly
from app.engines.ingest import ParsedBinary, ingest_binary
from app.engines.patcher import apply_patch_overlay
from app.models.schemas import BinaryOverview, PatchRecord, SymbolInfo


@dataclass
class BinarySession:
    parsed: ParsedBinary
    disasm: DisasmAnalysis
    patches: list[PatchRecord]
    patched_bytes: bytes


class WorkspaceStore:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (Path(__file__).resolve().parents[2] / "data" / "workspace.ueproj")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._cache: dict[str, BinarySession] = {}

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS binaries (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    raw_bytes BLOB NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS patches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    binary_id TEXT NOT NULL,
                    addr INTEGER NOT NULL,
                    asm TEXT NOT NULL,
                    original_bytes_hex TEXT NOT NULL,
                    patched_bytes_hex TEXT NOT NULL,
                    note TEXT DEFAULT '',
                    verified INTEGER,
                    verify_summary TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (binary_id) REFERENCES binaries(id) ON DELETE CASCADE
                );
                """
            )

    def _build_session(self, binary_id: str, filename: str, raw_bytes: bytes) -> BinarySession:
        parsed = ingest_binary(binary_id, filename, raw_bytes)
        patches = self.list_patches(binary_id)
        section_map = [(s.vaddr, s.offset, s.size) for s in parsed.overview.sections]
        overlay_list = [(p.addr, bytes.fromhex(p.patched_bytes_hex)) for p in patches]
        patched_bytes = apply_patch_overlay(raw_bytes, section_map, overlay_list)

        # Build executable sections from patched_bytes so disassembly reflects active patches
        exec_sections: list[tuple[int, bytes]] = []
        for s in parsed.overview.sections:
            if s.is_executable:
                chunk = patched_bytes[s.offset : s.offset + s.size]
                exec_sections.append((s.vaddr, chunk))

        patched_addrs = {p.addr for p in patches}
        disasm = analyze_disassembly(
            binary_id=binary_id,
            arch=parsed.overview.arch,
            endian=parsed.overview.endian,
            entry_point=parsed.overview.entry_point,
            symbols=parsed.symbols,
            exec_sections=exec_sections,
            patched_addrs=patched_addrs,
        )
        parsed.overview.function_count = len(disasm.functions)
        parsed.overview.patch_count = len(patches)

        session = BinarySession(
            parsed=parsed,
            disasm=disasm,
            patches=patches,
            patched_bytes=patched_bytes,
        )
        self._cache[binary_id] = session
        return session

    def add_binary(self, filename: str, raw_bytes: bytes) -> BinarySession:
        binary_id = uuid.uuid4().hex[:12]
        parsed_preview = ingest_binary(binary_id, filename, raw_bytes)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO binaries (id, filename, sha256, raw_bytes) VALUES (?, ?, ?, ?)",
                (binary_id, filename, parsed_preview.overview.sha256, raw_bytes),
            )
        return self._build_session(binary_id, filename, raw_bytes)

    def get_session(self, binary_id: str) -> BinarySession | None:
        if binary_id in self._cache:
            return self._cache[binary_id]
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, filename, raw_bytes FROM binaries WHERE id = ?", (binary_id,)
            ).fetchone()
        if not row:
            return None
        return self._build_session(row["id"], row["filename"], bytes(row["raw_bytes"]))

    def list_binaries(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, filename, sha256, created_at FROM binaries ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_patches(self, binary_id: str) -> list[PatchRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, addr, asm, original_bytes_hex, patched_bytes_hex, note, verified, verify_summary
                FROM patches WHERE binary_id = ? ORDER BY id ASC
                """,
                (binary_id,),
            ).fetchall()
        return [
            PatchRecord(
                id=r["id"],
                addr=r["addr"],
                addr_hex=hex(r["addr"]),
                asm=r["asm"],
                original_bytes_hex=r["original_bytes_hex"],
                patched_bytes_hex=r["patched_bytes_hex"],
                note=r["note"] or "",
                verified=(None if r["verified"] is None else bool(r["verified"])),
                verify_summary=r["verify_summary"],
            )
            for r in rows
        ]

    def save_patch(
        self,
        binary_id: str,
        addr: int,
        asm: str,
        original_bytes_hex: str,
        patched_bytes_hex: str,
        note: str = "",
        verified: bool | None = None,
        verify_summary: str | None = None,
    ) -> tuple[PatchRecord, BinarySession]:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO patches (binary_id, addr, asm, original_bytes_hex, patched_bytes_hex, note, verified, verify_summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    binary_id,
                    addr,
                    asm,
                    original_bytes_hex,
                    patched_bytes_hex,
                    note,
                    None if verified is None else int(verified),
                    verify_summary,
                ),
            )
            patch_id = int(cur.lastrowid)

        # Invalidate cache and rebuild session so CFG & disassembly reflect patch
        self._cache.pop(binary_id, None)
        session = self.get_session(binary_id)
        assert session is not None
        record = next(p for p in session.patches if p.id == patch_id)
        return record, session

    def delete_patch(self, binary_id: str, patch_id: int) -> BinarySession | None:
        with self._connect() as conn:
            conn.execute("DELETE FROM patches WHERE id = ? AND binary_id = ?", (patch_id, binary_id))
        self._cache.pop(binary_id, None)
        return self.get_session(binary_id)
