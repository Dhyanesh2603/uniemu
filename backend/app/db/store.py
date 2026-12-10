"""Thread-safe SQLite-backed .ueproj Binary World-Model & Patch/Workspace Store."""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from app.engines.disasm import DisasmAnalysis, analyze_disassembly
from app.engines.ingest import ParsedBinary, ingest_binary
from app.engines.patcher import apply_patch_overlay
from app.models.schemas import PatchRecord

MAX_CACHED_SESSIONS = 16


@dataclass
class BinarySession:
    parsed: ParsedBinary
    disasm: DisasmAnalysis
    patches: list[PatchRecord]
    patched_bytes: bytes


class WorkspaceStore:
    def __init__(self, db_path: Path | None = None) -> None:
        env_data = os.environ.get("UE_DATA_DIR")
        default_dir = Path(env_data) if env_data else (Path(__file__).resolve().parents[2] / "data")
        self.db_path = db_path or (default_dir / "workspace.ueproj")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._cache: OrderedDict[str, BinarySession] = OrderedDict()
        self._init_db()

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._db() as conn:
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

    def _cache_put(self, binary_id: str, session: BinarySession) -> None:
        self._cache[binary_id] = session
        self._cache.move_to_end(binary_id)
        while len(self._cache) > MAX_CACHED_SESSIONS:
            self._cache.popitem(last=False)

    def _build_session(self, binary_id: str, filename: str, raw_bytes: bytes) -> BinarySession:
        parsed = ingest_binary(binary_id, filename, raw_bytes)
        patches = self.list_patches(binary_id)
        section_map = [(s.vaddr, s.offset, s.size) for s in parsed.overview.sections]
        overlay_list = [(p.addr, bytes.fromhex(p.patched_bytes_hex)) for p in patches]
        patched_bytes = apply_patch_overlay(raw_bytes, section_map, overlay_list)

        exec_sections: list[tuple[int, bytes]] = []
        for s in parsed.overview.sections:
            if s.is_executable and s.size > 0:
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
        self._cache_put(binary_id, session)
        return session

    def add_binary(self, filename: str, raw_bytes: bytes) -> BinarySession:
        binary_id = uuid.uuid4().hex[:12]
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        with self._lock:
            with self._db() as conn:
                conn.execute(
                    "INSERT INTO binaries (id, filename, sha256, raw_bytes) VALUES (?, ?, ?, ?)",
                    (binary_id, filename, sha256, raw_bytes),
                )
            return self._build_session(binary_id, filename, raw_bytes)

    def get_session(self, binary_id: str) -> BinarySession | None:
        with self._lock:
            if binary_id in self._cache:
                self._cache.move_to_end(binary_id)
                return self._cache[binary_id]
            with self._db() as conn:
                row = conn.execute(
                    "SELECT id, filename, raw_bytes FROM binaries WHERE id = ?", (binary_id,)
                ).fetchone()
            if not row:
                return None
            return self._build_session(row["id"], row["filename"], bytes(row["raw_bytes"]))

    def list_binaries(self) -> list[dict[str, str]]:
        with self._lock, self._db() as conn:
            rows = conn.execute(
                "SELECT id, filename, sha256, created_at FROM binaries ORDER BY created_at DESC LIMIT 200"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_patches(self, binary_id: str) -> list[PatchRecord]:
        with self._lock, self._db() as conn:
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
        with self._lock:
            with self._db() as conn:
                # Supersede any prior patch at the exact same address so reverting never corrupts bytes
                conn.execute(
                    "DELETE FROM patches WHERE binary_id = ? AND addr = ?",
                    (binary_id, addr),
                )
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

            self._cache.pop(binary_id, None)
            session = self.get_session(binary_id)
            assert session is not None
            record = next(p for p in session.patches if p.id == patch_id)
            return record, session

    def update_patch_verification(
        self, binary_id: str, patch_id: int, verified: bool, verify_summary: str
    ) -> None:
        with self._lock:
            with self._db() as conn:
                conn.execute(
                    "UPDATE patches SET verified = ?, verify_summary = ? WHERE id = ? AND binary_id = ?",
                    (int(verified), verify_summary, patch_id, binary_id),
                )
            self._cache.pop(binary_id, None)

    def delete_patch(self, binary_id: str, patch_id: int) -> tuple[bool, BinarySession | None]:
        with self._lock:
            with self._db() as conn:
                cur = conn.execute(
                    "DELETE FROM patches WHERE id = ? AND binary_id = ?",
                    (patch_id, binary_id),
                )
                deleted = cur.rowcount > 0
            if deleted:
                self._cache.pop(binary_id, None)
            session = self.get_session(binary_id)
            return deleted, session
