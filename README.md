# Universal Emulator (v2.0)

**100% Pure Deterministic Binary Analysis, Syscall Sandbox, Z3 Symbolic Solver, GBA ARM32 VRAM Emulator & Time-Travel Patching Workbench (Zero-AI).**

Drop any compiled executable (`ELF`, `PE`, `Mach-O`, `Android APK`, `IoT Firmware .bin`, `GBA/NES ROM`, or raw machine code) to inspect sections & Shannon entropy, disassemble multi-architecture functions (`x86_64`, `x86`, `ARM64`, `ARM32`, `MIPS32`), explore interactive Control-Flow & Call Graphs, lift deterministic pseudocode, emulate functions & Linux syscalls (`write`/`read`/`exit`) safely in **Unicorn Engine 2**, solve algebraic & branch path constraints mathematically via **Z3 SMT**, unpack self-modifying binaries via **W^X OEP detection**, render live **GBA Mode 3 240×160 VRAM** frames, and assemble/verify live binary patches via **Keystone Engine**.

<!-- living-docs:architecture:start -->
## Architecture

```mermaid
flowchart TD
    A["Drop Binary (ELF / PE / Mach-O / ARM64)"] --> B["LIEF Fingerprinter & Shannon Entropy"]
    B --> C["Capstone Disassembler + NetworkX CFG & Call Graph"]
    C --> D["SQLite .ueproj World-Model"]
    D --> E["Unicorn Engine 2 Micro-Emulator + Delta Trace Recorder"]
    D --> F["Deterministic Pseudocode Lifter"]
    D --> G["Keystone Live Patcher -> Overlay -> Re-Emulate Verify -> Export"]
    E --> H["React 19 + React Flow Workbench UI (Ctrl+K, Time-Travel, Hex Diff)"]
    F --> H
    G --> H
```
<!-- living-docs:architecture:end -->

<!-- living-docs:api:start -->
## REST API Surface

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Engine health & version check |
| `GET` | `/api/binaries` | List uploaded binaries in `.ueproj` SQLite store |
| `POST` | `/api/binaries/upload` | Ingest binary (`ELF`, `PE`, `Mach-O`, `RAW`) via LIEF + Capstone |
| `POST` | `/api/binaries/demo` | Load golden demo (`crackme_x64.elf`, `vault_x64.exe`, `arm64_demo.elf`, `hello_syscall_x64.elf`, `packed_stub_x64.elf`, `demo_rom.gba`, `router_fw.bin`, `sample_app.apk`) |
| `GET` | `/api/binaries/{binary_id}/overview` | Metadata, mitigations, sections + entropy, imports, strings |
| `GET` | `/api/binaries/{binary_id}/functions` | Discovered functions & caller/callee metadata |
| `GET` | `/api/binaries/{binary_id}/functions/{addr}/cfg` | Basic blocks, instructions, and CFG edges |
| `GET` | `/api/binaries/{binary_id}/functions/{addr}/pseudocode` | Deterministic lifted C-like pseudocode |
| `GET` | `/api/binaries/{binary_id}/callgraph` | Full function Call Graph |
| `GET` | `/api/binaries/{binary_id}/hex` | Hex + ASCII dump with patched-byte markers |
| `GET` | `/api/binaries/{binary_id}/diff` | Original vs. Patched byte-level diff |
| `GET` | `/api/binaries/{binary_id}/artifacts` | Mini-Binwalk firmware signatures, APK & GBA/NES ROM inspection |
| `POST` | `/api/binaries/{binary_id}/carve` | Carve embedded ELF/PE binary from firmware offset straight into workbench |
| `POST` | `/api/binaries/{binary_id}/extract-apk-lib` | Extract native `.so` library from Android APK straight into workbench |
| `POST` | `/api/binaries/{binary_id}/solve` | Deterministic constant extraction + Unicorn 2 input auto-solver |
| `POST` | `/api/binaries/{binary_id}/symbolic-solve` | Z3 SMT symbolic execution & path constraint solver + Unicorn verification |
| `POST` | `/api/binaries/{binary_id}/unpack` | Automated Write-then-Execute (W^X) OEP unpacker & payload dumper |
| `POST` | `/api/binaries/{binary_id}/gba/run` | Execute GBA ARM32 ROM in Unicorn & render live 240×160 Mode 3 RGB555 VRAM |
| `POST` | `/api/binaries/compare` | Structural function-level binary-to-binary diff |
| `GET` | `/api/binaries/{binary_id}/report` | Download Markdown Binary Audit Report |
| `POST` | `/api/binaries/{binary_id}/emulate` | Run function in Unicorn 2 (with optional memory buffers) & return delta time-travel trace |
| `GET` | `/api/binaries/{binary_id}/patches` | List all applied patches & verification results for a binary |
| `POST` | `/api/binaries/{binary_id}/patch/preview` | Assemble instruction via Keystone & preview hex + NOP padding |
| `POST` | `/api/binaries/{binary_id}/patch/apply` | Apply overlay patch & optionally auto-verify in Unicorn 2 |
| `DELETE` | `/api/binaries/{binary_id}/patches/{patch_id}` | Revert an applied patch |
| `GET` | `/api/binaries/{binary_id}/export` | Download the patched binary executable |
<!-- living-docs:api:end -->

## Quickstart

### Single-Port Production Mode (Recommended)
```powershell
# 1. Build frontend
cd frontend
npm ci
npm run build

# 2. Run unified FastAPI + SPA server on http://127.0.0.1:8000
cd ..\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Docker
```bash
docker compose up -d --build
```

### Automated Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest tests\ -v
```
