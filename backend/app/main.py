"""FastAPI entrypoint for Universal Emulator (Zero-AI Deterministic Edition)."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from fastapi import FastAPI, File, HTTPException, Query, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.db.store import WorkspaceStore
from app.engines.containers import (
    carve_embedded_binary,
    extract_apk_entry,
    inspect_apk_archive,
    inspect_game_rom,
    scan_embedded_signatures,
)
from app.engines.emulator import emulate_function
from app.engines.lifter import lift_function_pseudocode
from app.engines.patcher import preview_patch
from app.engines.rom_engine import run_gba_rom_frame
from app.engines.solver import solve_function_input
from app.engines.symbolic import symbolic_solve_function
from app.engines.unpacker import detect_oep_and_unpack
from app.models.schemas import (
    BinaryOverview,
    CallGraphResponse,
    EmulateRequest,
    EmulateResponse,
    FunctionCFGResponse,
    FunctionSummary,
    PatchApplyRequest,
    PatchApplyResponse,
    PatchPreviewRequest,
    PatchPreviewResponse,
    PatchRecord,
)

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB
SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def sanitize_filename(name: str | None) -> str:
    base = Path(name or "binary.bin").name
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    if not cleaned:
        return "binary.bin"
    return cleaned[:128]


def parse_address(raw: str) -> int:
    try:
        val = int(raw.strip(), 0)
        if val < 0:
            raise ValueError("negative")
        return val
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid address format: '{raw}'.") from exc


def create_app(db_path: Path | None = None, dist_dir_override: Path | None = None) -> FastAPI:
    app = FastAPI(
        title="Universal Emulator API",
        version="1.0.0",
        description="100% Pure Deterministic Binary Analysis, Time-Travel Emulation & Live Patching Engine",
    )

    env_origins = os.environ.get("UE_ALLOWED_ORIGINS")
    allowed_origins = (
        [o.strip() for o in env_origins.split(",") if o.strip()]
        if env_origins is not None
        else ["http://127.0.0.1:5173", "http://localhost:5173"]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    store = WorkspaceStore(db_path=db_path)
    app.state.store = store

    def _mapped_sections(session_obj: object, use_patched: bool = True) -> list[tuple[int, bytes, int]]:
        src = session_obj.patched_bytes if use_patched else session_obj.parsed.raw_bytes  # type: ignore[attr-defined]
        return [
            (s.vaddr, src[s.offset : s.offset + s.size], s.virtual_size or s.size)
            for s in session_obj.parsed.overview.sections  # type: ignore[attr-defined]
            if s.vaddr > 0 and (s.size > 0 or s.virtual_size > 0)
        ]

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "engine": "deterministic-zero-ai-v2", "version": "2.0.0"}

    @app.get("/api/binaries")
    def list_binaries() -> list[dict[str, str]]:
        return store.list_binaries()

    @app.post("/api/binaries/upload", response_model=BinaryOverview)
    async def upload_binary(file: UploadFile = File(...)) -> BinaryOverview:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Binary exceeds 50 MB V1 limit.")
            chunks.append(chunk)
        raw = b"".join(chunks)
        if not raw:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        safe_name = sanitize_filename(file.filename)
        session = store.add_binary(safe_name, raw)
        return session.parsed.overview

    @app.post("/api/binaries/demo", response_model=BinaryOverview)
    def load_demo_binary(name: str = Query(default="crackme_x64.elf")) -> BinaryOverview:
        allowed = {
            "crackme_x64.elf",
            "vault_x64.exe",
            "arm64_demo.elf",
            "hello_syscall_x64.elf",
            "packed_stub_x64.elf",
            "router_fw.bin",
            "demo_rom.gba",
            "sample_app.apk",
        }
        if name not in allowed:
            raise HTTPException(status_code=400, detail=f"Unknown demo binary. Choose from {sorted(allowed)}")
        env_fixtures = os.environ.get("UE_FIXTURES_DIR")
        fixtures_dir = Path(env_fixtures) if env_fixtures else (Path(__file__).resolve().parents[1] / "fixtures")
        fixture_path = fixtures_dir / name
        if not fixture_path.exists():
            from fixtures.build_fixtures import build_all_fixtures
            build_all_fixtures(fixtures_dir)
        session = store.add_binary(fixture_path.name, fixture_path.read_bytes())
        return session.parsed.overview

    @app.get("/api/binaries/{binary_id}/overview", response_model=BinaryOverview)
    def get_overview(binary_id: str) -> BinaryOverview:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return session.parsed.overview

    @app.get("/api/binaries/{binary_id}/functions", response_model=list[FunctionSummary])
    def list_functions(binary_id: str) -> list[FunctionSummary]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return [
            session.disasm.functions[addr].function
            for addr in sorted(session.disasm.functions.keys())
        ]

    @app.get("/api/binaries/{binary_id}/functions/{addr}/cfg", response_model=FunctionCFGResponse)
    def get_function_cfg(binary_id: str, addr: str) -> FunctionCFGResponse:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        int_addr = parse_address(addr)
        cfg = session.disasm.functions.get(int_addr)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Function at {hex(int_addr)} not found.")
        return cfg

    @app.get("/api/binaries/{binary_id}/functions/{addr}/pseudocode")
    def get_function_pseudocode(binary_id: str, addr: str) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        int_addr = parse_address(addr)
        cfg = session.disasm.functions.get(int_addr)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Function at {hex(int_addr)} not found.")
        return {
            "binary_id": binary_id,
            "function_name": cfg.function.name,
            "lines": lift_function_pseudocode(cfg.function.name, cfg.blocks),
        }

    @app.get("/api/binaries/{binary_id}/callgraph", response_model=CallGraphResponse)
    def get_callgraph(binary_id: str) -> CallGraphResponse:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return session.disasm.call_graph

    @app.post("/api/binaries/{binary_id}/emulate", response_model=EmulateResponse)
    def run_emulation(binary_id: str, req: EmulateRequest) -> EmulateResponse:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return emulate_function(
            binary_id=binary_id,
            arch=session.parsed.overview.arch,
            endian=session.parsed.overview.endian,
            mapped_sections=_mapped_sections(session, use_patched=req.use_patched),
            req=req,
        )

    @app.get("/api/binaries/{binary_id}/patches", response_model=list[PatchRecord])
    def list_patches(binary_id: str) -> list[PatchRecord]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return session.patches

    @app.post("/api/binaries/{binary_id}/patch/preview", response_model=PatchPreviewResponse)
    def patch_preview(binary_id: str, req: PatchPreviewRequest) -> PatchPreviewResponse:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        section_map = [(s.vaddr, s.offset, s.size) for s in session.parsed.overview.sections]
        # Compute against raw_bytes so re-patching the same address preserves original instruction slot size
        return preview_patch(
            arch=session.parsed.overview.arch,
            endian=session.parsed.overview.endian,
            binary_bytes=session.parsed.raw_bytes,
            section_map=section_map,
            addr=req.addr,
            asm_code=req.asm,
        )

    @app.post("/api/binaries/{binary_id}/patch/apply", response_model=PatchApplyResponse)
    def patch_apply(binary_id: str, req: PatchApplyRequest) -> PatchApplyResponse:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        section_map = [(s.vaddr, s.offset, s.size) for s in session.parsed.overview.sections]
        prev = preview_patch(
            arch=session.parsed.overview.arch,
            endian=session.parsed.overview.endian,
            binary_bytes=session.parsed.raw_bytes,
            section_map=section_map,
            addr=req.addr,
            asm_code=req.asm,
        )
        if not prev.valid:
            raise HTTPException(status_code=400, detail=prev.warning or "Invalid patch.")

        record, updated_session = store.save_patch(
            binary_id=binary_id,
            addr=req.addr,
            asm=req.asm,
            original_bytes_hex=prev.original_bytes_hex,
            patched_bytes_hex=prev.padded_bytes_hex,
            note=req.note,
        )

        emu_result: EmulateResponse | None = None
        if req.verify_emulate is not None:
            emu_result = emulate_function(
                binary_id=binary_id,
                arch=updated_session.parsed.overview.arch,
                endian=updated_session.parsed.overview.endian,
                mapped_sections=_mapped_sections(updated_session, use_patched=True),
                req=req.verify_emulate,
            )
            verified = emu_result.exit_reason in ("returned", "end_addr")
            arch = updated_session.parsed.overview.arch
            ret_reg = "x0" if arch == "arm64" else ("eax" if arch == "x86" else "rax")
            summary = f"exit={emu_result.exit_reason}, steps={emu_result.steps_executed}, {ret_reg}={emu_result.final_registers.get(ret_reg, 'n/a')}"
            store.update_patch_verification(binary_id, record.id, verified, summary)
            record.verified = verified
            record.verify_summary = summary

        return PatchApplyResponse(patch=record, emulation=emu_result)

    @app.delete("/api/binaries/{binary_id}/patches/{patch_id}")
    def delete_patch(binary_id: str, patch_id: int) -> dict[str, str]:
        deleted, updated = store.delete_patch(binary_id, patch_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Binary not found.")
        if not deleted:
            raise HTTPException(status_code=404, detail="Patch not found.")
        return {"status": "deleted", "patch_id": str(patch_id)}

    @app.get("/api/binaries/{binary_id}/hex")
    def get_hex_dump(
        binary_id: str,
        offset: int = Query(default=0, ge=0),
        length: int = Query(default=512, ge=16, le=4096),
    ) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        raw = session.parsed.raw_bytes
        patched = session.patched_bytes
        end = min(len(patched), offset + length)
        rows = []
        for row_off in range(offset, end, 16):
            chunk = patched[row_off : min(end, row_off + 16)]
            orig_chunk = raw[row_off : min(end, row_off + 16)]
            changed_cols = [i for i in range(len(chunk)) if chunk[i] != orig_chunk[i]]
            ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            rows.append(
                {
                    "offset": row_off,
                    "offset_hex": f"0x{row_off:08x}",
                    "bytes": [f"{b:02x}" for b in chunk],
                    "changed_cols": changed_cols,
                    "ascii": ascii_str,
                }
            )
        return {"binary_id": binary_id, "total_size": len(patched), "offset": offset, "rows": rows}

    @app.get("/api/binaries/{binary_id}/diff")
    def get_binary_diff(binary_id: str) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        raw = session.parsed.raw_bytes
        patched = session.patched_bytes
        diffs = []
        for idx in range(min(len(raw), len(patched))):
            if raw[idx] != patched[idx]:
                diffs.append(
                    {
                        "offset": idx,
                        "offset_hex": f"0x{idx:08x}",
                        "original": f"{raw[idx]:02x}",
                        "patched": f"{patched[idx]:02x}",
                    }
                )
        return {
            "binary_id": binary_id,
            "changed_byte_count": len(diffs),
            "diffs": diffs[:500],
        }

    @app.get("/api/binaries/{binary_id}/artifacts")
    def get_container_artifacts(binary_id: str) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        raw = session.parsed.raw_bytes
        return {
            "binary_id": binary_id,
            "embedded_signatures": scan_embedded_signatures(raw),
            "apk": inspect_apk_archive(raw),
            "game_rom": inspect_game_rom(session.parsed.overview.filename, raw),
        }

    @app.post("/api/binaries/{binary_id}/carve", response_model=BinaryOverview)
    def carve_from_binary(binary_id: str, offset: int = Query(..., ge=0)) -> BinaryOverview:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        carved = carve_embedded_binary(session.parsed.raw_bytes, offset)
        if not carved:
            raise HTTPException(status_code=400, detail="Invalid carve offset.")
        filename, payload = carved
        new_session = store.add_binary(sanitize_filename(filename), payload)
        return new_session.parsed.overview

    @app.post("/api/binaries/{binary_id}/extract-apk-lib", response_model=BinaryOverview)
    def extract_apk_native_lib(binary_id: str, entry: str = Query(...)) -> BinaryOverview:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        payload = extract_apk_entry(session.parsed.raw_bytes, entry)
        if not payload:
            raise HTTPException(status_code=404, detail=f"APK entry '{entry}' not found or exceeded size limit.")
        lib_name = sanitize_filename(Path(entry).name or "extracted.so")
        new_session = store.add_binary(lib_name, payload)
        return new_session.parsed.overview

    @app.post("/api/binaries/{binary_id}/solve")
    def auto_solve_input(
        binary_id: str,
        start_addr: str = Query(...),
        target_return: int | None = Query(default=None),
        input_register: str | None = Query(default=None),
    ) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        int_start = parse_address(start_addr)
        cfg = session.disasm.functions.get(int_start)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Function at {hex(int_start)} not found.")
        return solve_function_input(
            binary_id=binary_id,
            arch=session.parsed.overview.arch,
            endian=session.parsed.overview.endian,
            fmt=session.parsed.overview.format,
            mapped_sections=_mapped_sections(session, use_patched=True),
            start_addr=int_start,
            blocks=cfg.blocks,
            target_return=target_return,
            input_register=input_register,
        )

    @app.post("/api/binaries/{binary_id}/symbolic-solve")
    def symbolic_solve_input(
        binary_id: str,
        start_addr: str = Query(...),
        target_return: int | None = Query(default=None),
        target_block: str | None = Query(default=None),
        input_register: str | None = Query(default=None),
    ) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        int_start = parse_address(start_addr)
        int_block = parse_address(target_block) if target_block else None
        cfg = session.disasm.functions.get(int_start)
        if not cfg:
            raise HTTPException(status_code=404, detail=f"Function at {hex(int_start)} not found.")
        return symbolic_solve_function(
            binary_id=binary_id,
            arch=session.parsed.overview.arch,
            endian=session.parsed.overview.endian,
            fmt=session.parsed.overview.format,
            mapped_sections=_mapped_sections(session, use_patched=True),
            start_addr=int_start,
            blocks=cfg.blocks,
            target_return=target_return,
            target_block_addr=int_block,
            input_register=input_register,
        )

    @app.post("/api/binaries/{binary_id}/unpack")
    def unpack_binary_oep(
        binary_id: str,
        start_addr: str | None = Query(default=None),
        save_payload: bool = Query(default=True),
    ) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        entry = parse_address(start_addr) if start_addr else session.parsed.overview.entry_point
        result = detect_oep_and_unpack(
            arch=session.parsed.overview.arch,
            mapped_sections=_mapped_sections(session, use_patched=True),
            start_addr=entry,
        )
        payload = result.pop("payload_bytes", None)
        unpacked_overview = None
        if result.get("unpacked") and payload and save_payload:
            name = sanitize_filename(f"unpacked_{session.parsed.overview.filename}.bin")
            new_sess = store.add_binary(name, payload)
            unpacked_overview = new_sess.parsed.overview.model_dump()
        return {**result, "unpacked_binary": unpacked_overview}

    @app.post("/api/binaries/{binary_id}/gba/run")
    def run_gba_frame_endpoint(
        binary_id: str,
        max_instructions: int = Query(default=150_000, ge=100, le=500_000),
        key_mask: int = Query(default=0x03FF, ge=0, le=0x03FF),
    ) -> dict[str, object]:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        return run_gba_rom_frame(
            rom_bytes=session.patched_bytes,
            max_instructions=max_instructions,
            key_mask=key_mask,
        )

    @app.post("/api/binaries/compare")
    def compare_binaries(
        base_id: str = Query(...),
        target_id: str = Query(...),
    ) -> dict[str, object]:
        base = store.get_session(base_id)
        target = store.get_session(target_id)
        if not base or not target:
            raise HTTPException(status_code=404, detail="One or both binaries not found.")

        def fn_hash(cfg_obj: FunctionCFGResponse) -> str:
            h = hashlib.sha256()
            for bb in cfg_obj.blocks:
                for ins in bb.instructions:
                    h.update(ins.bytes_hex.encode("ascii"))
            return h.hexdigest()

        base_fns = {f.function.name: (f.function, fn_hash(f)) for f in base.disasm.functions.values()}
        target_fns = {f.function.name: (f.function, fn_hash(f)) for f in target.disasm.functions.values()}
        added = sorted(set(target_fns) - set(base_fns))
        removed = sorted(set(base_fns) - set(target_fns))
        changed = [
            {
                "name": name,
                "base_size": base_fns[name][0].size,
                "target_size": target_fns[name][0].size,
                "base_insns": base_fns[name][0].instruction_count,
                "target_insns": target_fns[name][0].instruction_count,
            }
            for name in sorted(set(base_fns) & set(target_fns))
            if base_fns[name][0].size != target_fns[name][0].size
            or base_fns[name][0].instruction_count != target_fns[name][0].instruction_count
            or base_fns[name][1] != target_fns[name][1]
        ]
        return {
            "base": {"id": base_id, "filename": base.parsed.overview.filename, "sha256": base.parsed.overview.sha256},
            "target": {"id": target_id, "filename": target.parsed.overview.filename, "sha256": target.parsed.overview.sha256},
            "added_functions": added,
            "removed_functions": removed,
            "changed_functions": changed,
        }

    @app.get("/api/binaries/{binary_id}/report")
    def export_audit_report(binary_id: str) -> Response:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        ov = session.parsed.overview
        safe_fn = sanitize_filename(ov.filename)
        sigs = scan_embedded_signatures(session.parsed.raw_bytes)
        lines = [
            f"# Binary Audit Report: `{safe_fn}`",
            "",
            f"- **SHA-256:** `{ov.sha256}`",
            f"- **Format / Arch:** `{ov.format}` / `{ov.arch}` ({ov.bits}-bit, {ov.endian}-endian)",
            f"- **Entry Point:** `{ov.entry_point_hex}`",
            f"- **Size:** {ov.size} bytes",
            f"- **Functions:** {ov.function_count} | **Applied Patches:** {ov.patch_count}",
            "",
            "## Sections & Entropy",
            "| Section | VAddr | Size | Perms | Entropy | Packed Suspect |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for s in ov.sections:
            lines.append(f"| `{s.name}` | `{s.vaddr_hex}` | {s.size} | `{s.permissions}` | {s.entropy} | {'YES' if s.is_packed_suspect else 'No'} |")
        if session.patches:
            lines += ["", "## Applied & Verified Patches", "| Addr | Assembly | Bytes | Verified |", "| :--- | :--- | :--- | :--- |"]
            for p in session.patches:
                lines.append(f"| `{p.addr_hex}` | `{p.asm}` | `{p.original_bytes_hex}` -> `{p.patched_bytes_hex}` | {p.verify_summary or p.verified} |")
        if sigs:
            lines += ["", "## Embedded Signatures (Mini-Binwalk)", "| Offset | Signature |", "| :--- | :--- |"]
            for sg in sigs:
                lines.append(f"| `{sg['offset_hex']}` | {sg['signature']} |")
        md = "\n".join(lines) + "\n"
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="audit_{safe_fn}.md"'},
        )

    @app.get("/api/binaries/{binary_id}/export")
    def export_patched_binary(binary_id: str) -> Response:
        session = store.get_session(binary_id)
        if not session:
            raise HTTPException(status_code=404, detail="Binary not found.")
        safe_fn = sanitize_filename(session.parsed.overview.filename)
        out_name = f"patched_{safe_fn}"
        return Response(
            content=session.patched_bytes,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{out_name}"'},
        )

    # Single-port production serving of React 19 SPA with strict path-traversal protection
    env_dist = os.environ.get("UE_FRONTEND_DIST")
    dist_dir = dist_dir_override or (Path(env_dist) if env_dist else (Path(__file__).resolve().parents[2] / "frontend" / "dist"))
    if (dist_dir / "index.html").exists():
        dist_root = dist_dir.resolve()
        assets_dir = dist_root / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str) -> FileResponse:
            if full_path == "api" or full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found.")
            if full_path and not full_path.startswith("/") and "\\" not in full_path:
                candidate = (dist_root / full_path).resolve()
                if candidate.is_relative_to(dist_root) and candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(dist_root / "index.html")

    return app


app = create_app()
