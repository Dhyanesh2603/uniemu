"""Comprehensive deterministic test suite for Universal Emulator."""

from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

from app.main import create_app
from fixtures.build_fixtures import (
    build_arm64_elf,
    build_crackme_elf,
    build_firmware_bin,
    build_gba_rom,
    build_hello_syscall_elf,
    build_packed_stub_elf,
    build_sample_apk,
    build_vault_pe,
)


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=tmp_path / "test.ueproj")
    return TestClient(app)


def test_elf64_parse_disasm_lift_emulate_patch_verify_diff_export(tmp_path: Path) -> None:
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    raw = elf_path.read_bytes()
    client = _make_client(tmp_path)

    res = client.post(
        "/api/binaries/upload",
        files={"file": ("crackme_x64.elf", raw, "application/octet-stream")},
    )
    assert res.status_code == 200, res.text
    overview = res.json()
    binary_id = overview["id"]

    assert overview["format"] == "ELF"
    assert overview["arch"] == "x86_64"
    assert overview["function_count"] == 4
    assert any("LICENSE_OK" in s["value"] for s in overview["strings"])

    # Call Graph & CFG
    cg = client.get(f"/api/binaries/{binary_id}/callgraph").json()
    assert len(cg["nodes"]) == 4
    assert len(cg["edges"]) == 2

    cfg = client.get(f"/api/binaries/{binary_id}/functions/0x401040/cfg").json()
    assert cfg["function"]["name"] == "check_license"
    assert len(cfg["blocks"]) >= 3

    # Deterministic Pseudocode Lifter
    pseudo = client.get(f"/api/binaries/{binary_id}/functions/0x401040/pseudocode").json()
    assert pseudo["function_name"] == "check_license"
    assert any("if (" in line["code"] for line in pseudo["lines"])

    # Hex Dump
    hex_dump = client.get(f"/api/binaries/{binary_id}/hex?offset=4096&length=128").json()
    assert len(hex_dump["rows"]) == 8

    jne_addr = next(
        ins["addr"]
        for bb in cfg["blocks"]
        for ins in bb["instructions"]
        if ins["mnemonic"] == "jne"
    )

    # Unicorn Emulation (wrong key -> 0, right key -> 1, loop -> 20+ steps)
    emu_fail = client.post(
        f"/api/binaries/{binary_id}/emulate",
        json={"start_addr": 0x401040, "registers": {"rdi": 10}},
    ).json()
    assert emu_fail["exit_reason"] == "returned"
    assert int(emu_fail["final_registers"]["rax"], 16) == 0

    emu_ok = client.post(
        f"/api/binaries/{binary_id}/emulate",
        json={"start_addr": 0x401040, "registers": {"rdi": 42}},
    ).json()
    assert int(emu_ok["final_registers"]["rax"], 16) == 1

    emu_loop = client.post(
        f"/api/binaries/{binary_id}/emulate",
        json={"start_addr": 0x401080, "registers": {"rdi": 5}},
    ).json()
    assert emu_loop["steps_executed"] >= 20

    # Keystone Patch + Auto-Verify in Unicorn
    applied = client.post(
        f"/api/binaries/{binary_id}/patch/apply",
        json={
            "addr": jne_addr,
            "asm": "nop",
            "note": "Bypass license check",
            "verify_emulate": {"start_addr": 0x401040, "registers": {"rdi": 10}},
        },
    ).json()
    assert applied["patch"]["verified"] is True
    assert int(applied["emulation"]["final_registers"]["rax"], 16) == 1

    # Original vs Patched Diff & Revert
    diff = client.get(f"/api/binaries/{binary_id}/diff").json()
    assert diff["changed_byte_count"] >= 2

    exported = client.get(f"/api/binaries/{binary_id}/export")
    assert exported.status_code == 200
    assert len(exported.content) == len(raw)
    assert exported.content != raw

    # Revert patch and confirm binary restores to 0 byte diffs
    patch_id = applied["patch"]["id"]
    del_res = client.delete(f"/api/binaries/{binary_id}/patches/{patch_id}")
    assert del_res.status_code == 200
    assert client.get(f"/api/binaries/{binary_id}/diff").json()["changed_byte_count"] == 0


def test_memory_buffer_input_xor_decrypt(tmp_path: Path) -> None:
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    client = _make_client(tmp_path)
    ov = client.post(
        "/api/binaries/upload",
        files={"file": ("crackme_x64.elf", elf_path.read_bytes(), "application/octet-stream")},
    ).json()

    # Pass UTF-8 buffer "HELLO" in rdi, length 5 in rsi -> XOR 0x20 turns "HELLO" into "hello"
    emu = client.post(
        f"/api/binaries/{ov['id']}/emulate",
        json={
            "start_addr": 0x4010C0,
            "registers": {"rsi": 5},
            "memory_inputs": [{"register": "rdi", "utf8": "HELLO"}],
        },
    ).json()
    assert emu["exit_reason"] == "returned"
    assert int(emu["final_registers"]["rax"], 16) == 5
    assert emu["buffer_snapshots"]["rdi"]["ascii"] == "hello"


def test_windows_pe64_parse_emulate_and_autosolve(tmp_path: Path) -> None:
    pe_path = build_vault_pe(tmp_path / "vault_x64.exe")
    client = _make_client(tmp_path)

    res = client.post(
        "/api/binaries/upload",
        files={"file": ("vault_x64.exe", pe_path.read_bytes(), "application/octet-stream")},
    )
    assert res.status_code == 200, res.text
    ov = res.json()
    assert ov["format"] == "PE"
    assert ov["arch"] == "x86_64"
    assert any("VAULT_UNLOCKED" in s["value"] for s in ov["strings"])

    locked = client.post(
        f"/api/binaries/{ov['id']}/emulate",
        json={"start_addr": ov["entry_point"], "registers": {"rcx": 1234}},
    ).json()
    assert int(locked["final_registers"]["rax"], 16) == 0xDEAD

    unlocked = client.post(
        f"/api/binaries/{ov['id']}/emulate",
        json={"start_addr": ov["entry_point"], "registers": {"rcx": 0x7A69}},
    ).json()
    assert int(unlocked["final_registers"]["rax"], 16) == 0xCAFE

    solved = client.post(
        f"/api/binaries/{ov['id']}/solve?start_addr={ov['entry_point']}&target_return={0xCAFE}"
    ).json()
    assert solved["solved"] is True
    assert solved["winning_input"] == 0x7A69


def test_arm64_elf_parse_emulate_and_autosolve(tmp_path: Path) -> None:
    arm_path = build_arm64_elf(tmp_path / "arm64_demo.elf")
    client = _make_client(tmp_path)

    ov = client.post(
        "/api/binaries/upload",
        files={"file": ("arm64_demo.elf", arm_path.read_bytes(), "application/octet-stream")},
    ).json()
    assert ov["format"] == "ELF"
    assert ov["arch"] == "arm64"

    emu = client.post(
        f"/api/binaries/{ov['id']}/emulate",
        json={"start_addr": 0x401000, "registers": {"x0": 10}},
    ).json()
    assert int(emu["final_registers"]["x0"], 16) == ((10 + 7) ^ 0x55)

    solved = client.post(f"/api/binaries/{ov['id']}/solve?start_addr={0x401040}&target_return=1").json()
    assert solved["solved"] is True
    assert solved["winning_input"] == 99


def test_firmware_signature_scan_and_recursive_carving(tmp_path: Path) -> None:
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    fw_path = build_firmware_bin(tmp_path / "router_fw.bin", elf_path)
    client = _make_client(tmp_path)

    fw_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("router_fw.bin", fw_path.read_bytes(), "application/octet-stream")},
    ).json()
    fw_arts = client.get(f"/api/binaries/{fw_ov['id']}/artifacts").json()
    elf_hit = next(s for s in fw_arts["embedded_signatures"] if s["signature"] == "ELF Executable")
    assert elf_hit["offset"] == 0x400

    # Carve embedded ELF straight into workbench and emulate it!
    carved = client.post(f"/api/binaries/{fw_ov['id']}/carve?offset={elf_hit['offset']}").json()
    assert carved["format"] == "ELF"
    assert carved["arch"] == "x86_64"
    assert carved["function_count"] == 4

    emu = client.post(
        f"/api/binaries/{carved['id']}/emulate",
        json={"start_addr": 0x401040, "registers": {"rdi": 42}},
    ).json()
    assert int(emu["final_registers"]["rax"], 16) == 1


def test_android_apk_inspection_and_so_extraction(tmp_path: Path) -> None:
    arm_path = build_arm64_elf(tmp_path / "arm64_demo.elf")
    apk_path = build_sample_apk(tmp_path / "sample_app.apk", arm_path)
    client = _make_client(tmp_path)

    apk_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("sample_app.apk", apk_path.read_bytes(), "application/octet-stream")},
    ).json()
    arts = client.get(f"/api/binaries/{apk_ov['id']}/artifacts").json()
    assert arts["apk"]["kind"] == "ANDROID_APK"
    assert "lib/arm64-v8a/libnative_check.so" in arts["apk"]["native_libs"]

    # Extract native ARM64 .so directly into workbench and solve its PIN!
    lib_ov = client.post(
        f"/api/binaries/{apk_ov['id']}/extract-apk-lib?entry=lib/arm64-v8a/libnative_check.so"
    ).json()
    assert lib_ov["format"] == "ELF"
    assert lib_ov["arch"] == "arm64"
    solved = client.post(f"/api/binaries/{lib_ov['id']}/solve?start_addr={0x401040}&target_return=1").json()
    assert solved["solved"] is True
    assert solved["winning_input"] == 99


def test_gba_rom_compare_audit_report_and_sqlite_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "persist.ueproj"
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    arm_path = build_arm64_elf(tmp_path / "arm64_demo.elf")
    gba_path = build_gba_rom(tmp_path / "demo_rom.gba")

    client1 = TestClient(create_app(db_path=db_file))
    elf_ov = client1.post(
        "/api/binaries/upload",
        files={"file": ("crackme_x64.elf", elf_path.read_bytes(), "application/octet-stream")},
    ).json()
    arm_ov = client1.post(
        "/api/binaries/upload",
        files={"file": ("arm64_demo.elf", arm_path.read_bytes(), "application/octet-stream")},
    ).json()
    gba_ov = client1.post(
        "/api/binaries/upload",
        files={"file": ("demo_rom.gba", gba_path.read_bytes(), "application/octet-stream")},
    ).json()

    gba_arts = client1.get(f"/api/binaries/{gba_ov['id']}/artifacts").json()
    assert gba_arts["game_rom"]["kind"] == "GBA_ROM"
    assert gba_arts["game_rom"]["title"] == "UE_GBA_DEMO"

    cmp_res = client1.post(
        f"/api/binaries/compare?base_id={elf_ov['id']}&target_id={arm_ov['id']}"
    ).json()
    assert "verify_pin" in cmp_res["added_functions"]
    assert "check_license" in cmp_res["removed_functions"]

    report = client1.get(f"/api/binaries/{elf_ov['id']}/report")
    assert report.status_code == 200
    assert "Binary Audit Report" in report.text

    # Reload a brand-new FastAPI app pointing at the same SQLite .ueproj -> verify persistence!
    client2 = TestClient(create_app(db_path=db_file))
    saved_list = client2.get("/api/binaries").json()
    assert len(saved_list) == 3
    reloaded = client2.get(f"/api/binaries/{elf_ov['id']}/overview").json()
    assert reloaded["sha256"] == elf_ov["sha256"]


def test_security_and_engine_regressions(tmp_path: Path) -> None:
    # 1. SPA path traversal protection & unmatched /api/* 404
    fake_dist = tmp_path / "dist"
    fake_dist.mkdir()
    (fake_dist / "index.html").write_text("<html>SPA</html>", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    app = create_app(db_path=tmp_path / "sec.ueproj", dist_dir_override=fake_dist)
    client = TestClient(app)
    assert client.get("/api/nonexistent").status_code == 404
    trav = client.get("/..%2fsecret.txt")
    assert "TOP_SECRET" not in trav.text

    # 2. PE64 CFG must include the `.locked` basic block placed AFTER the first `ret`
    pe_path = build_vault_pe(tmp_path / "vault_x64.exe")
    pe_ov = client.post(
        "/api/binaries/upload",
        files={"file": ('evil";\r\nname.exe', pe_path.read_bytes(), "application/octet-stream")},
    ).json()
    # Filename must be sanitized against Content-Disposition injection
    assert '"' not in pe_ov["filename"] and "\r" not in pe_ov["filename"]
    pe_cfg = client.get(f"/api/binaries/{pe_ov['id']}/functions/{pe_ov['entry_point_hex']}/cfg").json()
    assert len(pe_cfg["blocks"]) >= 3
    assert any(e["kind"] == "branch_true" for e in pe_cfg["edges"])

    # 3. Non-allocated ELF address (0x10) must NOT match .symtab; deleting missing patch -> 404
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    elf_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("crackme_x64.elf", elf_path.read_bytes(), "application/octet-stream")},
    ).json()
    bad_prev = client.post(
        f"/api/binaries/{elf_ov['id']}/patch/preview",
        json={"addr": 0x10, "asm": "nop"},
    ).json()
    assert bad_prev["valid"] is False
    assert client.delete(f"/api/binaries/{elf_ov['id']}/patches/99999").status_code == 404

    # 4. Invalid hex_bytes returns 422 (never HTTP 500)
    bad_hex = client.post(
        f"/api/binaries/{elf_ov['id']}/emulate",
        json={"start_addr": 0x401040, "memory_inputs": [{"register": "rdi", "hex_bytes": "zzzz"}]},
    )
    assert bad_hex.status_code == 422

    # 5. Infinite loop reports `timeout` (not `end_addr`), and max_instructions=1 preserves reg_deltas
    loop_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("loop.bin", b"\xeb\xfe", "application/octet-stream")},
    ).json()
    loop_emu = client.post(
        f"/api/binaries/{loop_ov['id']}/emulate",
        json={"start_addr": loop_ov["entry_point"], "max_instructions": 20000, "timeout_ms": 60},
    ).json()
    assert loop_emu["exit_reason"] in ("timeout", "max_instructions")

    one_step_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("mov.bin", b"\xb8\x37\x13\x00\x00\xc3", "application/octet-stream")},
    ).json()
    one_step = client.post(
        f"/api/binaries/{one_step_ov['id']}/emulate",
        json={"start_addr": one_step_ov["entry_point"], "max_instructions": 1},
    ).json()
    assert one_step["steps_executed"] == 1
    assert one_step["trace"][0]["reg_deltas"].get("rax") == "0x1337"


def test_v2_linux_syscall_sandbox_stdout_and_exit(tmp_path: Path) -> None:
    elf_path = build_hello_syscall_elf(tmp_path / "hello_syscall_x64.elf")
    client = _make_client(tmp_path)

    ov = client.post(
        "/api/binaries/upload",
        files={"file": ("hello_syscall_x64.elf", elf_path.read_bytes(), "application/octet-stream")},
    ).json()
    emu = client.post(
        f"/api/binaries/{ov['id']}/emulate",
        json={"start_addr": ov["entry_point"], "enable_syscalls": True},
    ).json()
    assert emu["exit_reason"] == "exited"
    assert emu["exit_code"] == 0
    assert "Hello from Universal Emulator Linux Syscall Sandbox!" in emu["stdout"]
    syscall_names = [s["name"] for s in emu["syscalls"]]
    assert syscall_names == ["write", "getpid", "exit"]


def test_v2_z3_symbolic_solver_math_and_paths(tmp_path: Path) -> None:
    arm_path = build_arm64_elf(tmp_path / "arm64_demo.elf")
    elf_path = build_crackme_elf(tmp_path / "crackme_x64.elf")
    client = _make_client(tmp_path)

    # 1. Solve `(x0 + 7) ^ 0x55 == 0x44` via Z3 SMT -> must mathematically find x0 = 10 and verify in Unicorn!
    arm_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("arm64_demo.elf", arm_path.read_bytes(), "application/octet-stream")},
    ).json()
    z3_math = client.post(
        f"/api/binaries/{arm_ov['id']}/symbolic-solve?start_addr=0x401000&target_return={0x44}"
    ).json()
    assert z3_math["solved"] is True
    assert z3_math["engine"] == "z3-smt"
    assert z3_math["winning_input"] == 10
    assert z3_math["verified_in_unicorn"] is True

    # 2. Solve `check_license` path in ELF64 via Z3 -> must find rdi = 42 (0x2a)!
    elf_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("crackme_x64.elf", elf_path.read_bytes(), "application/octet-stream")},
    ).json()
    z3_branch = client.post(
        f"/api/binaries/{elf_ov['id']}/symbolic-solve?start_addr=0x401040&target_return=1"
    ).json()
    assert z3_branch["solved"] is True
    assert z3_branch["winning_input"] == 42
    assert z3_branch["verified_in_unicorn"] is True


def test_v2_gba_arm32_vram_framebuffer_and_live_unpacker(tmp_path: Path) -> None:
    gba_path = build_gba_rom(tmp_path / "demo_rom.gba")
    packed_path = build_packed_stub_elf(tmp_path / "packed_stub_x64.elf")
    client = _make_client(tmp_path)

    # 1. GBA ARM32 ROM Mode 3 VRAM rendering (240x160 RGB555 -> RGBA)
    gba_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("demo_rom.gba", gba_path.read_bytes(), "application/octet-stream")},
    ).json()
    assert gba_ov["arch"] == "arm"
    assert gba_ov["entry_point"] == 0x08000000

    frame = client.post(f"/api/binaries/{gba_ov['id']}/gba/run").json()
    assert frame["ok"] is True
    assert frame["width"] == 240
    assert frame["height"] == 160
    assert frame["video_mode"] == 3
    assert frame["non_black_pixels"] == 240 * 160
    assert frame["halted_at_vblank_loop"] is True

    # 2. Automated W^X OEP Unpacker on self-modifying XOR packed stub
    packed_ov = client.post(
        "/api/binaries/upload",
        files={"file": ("packed_stub_x64.elf", packed_path.read_bytes(), "application/octet-stream")},
    ).json()
    unpacked = client.post(f"/api/binaries/{packed_ov['id']}/unpack").json()
    assert unpacked["unpacked"] is True
    assert unpacked["oep_addr"] == 0x401080
    assert unpacked["unpacked_binary"] is not None

    # Emulate the auto-dumped unpacked payload! (mov eax, 0x1337; add rax, rdi; ret)
    dump_id = unpacked["unpacked_binary"]["id"]
    dump_entry = unpacked["unpacked_binary"]["entry_point"]
    emu_dump = client.post(
        f"/api/binaries/{dump_id}/emulate",
        json={"start_addr": dump_entry, "registers": {"rdi": 5}},
    ).json()
    assert emu_dump["exit_reason"] == "returned"
    assert int(emu_dump["final_registers"]["rax"], 16) == 0x1337 + 5


