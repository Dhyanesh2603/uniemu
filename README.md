# Universal Emulator (v2.0)

Deterministic binary analysis, syscall sandboxing, Z3 symbolic execution, GBA ARM32 VRAM emulation, and live patching workbench. Operates without LLM or ML dependencies.

Supports `ELF`, `PE`, `Mach-O`, Android `APK`, firmware `.bin` images, GBA/NES ROMs, and raw machine code across `x86_64`, `x86`, `ARM64`, `ARM32`, and `MIPS32`. Capabilities include section and Shannon entropy inspection, Control-Flow and Call Graph generation, deterministic pseudocode lifting, Unicorn Engine 2 function and Linux syscall (`write`/`read`/`exit`) emulation with delta time-travel traces, Z3 SMT path-constraint solving, W^X OEP unpacking, GBA Mode 3 (240x160 RGB555) VRAM rendering, and Keystone Engine binary patching with re-emulation verification.

<!-- living-docs:architecture:start -->
## Architecture

```mermaid
flowchart TD
    A["Binary Input (ELF / PE / Mach-O / ARM64 / Firmware / ROM)"] --> B["LIEF Fingerprinter & Shannon Entropy"]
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
## REST API

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Engine health and version check |
| `GET` | `/api/binaries` | List binaries stored in `.ueproj` SQLite database |
| `POST` | `/api/binaries/upload` | Ingest binary (`ELF`, `PE`, `Mach-O`, `RAW`) via LIEF + Capstone |
| `POST` | `/api/binaries/demo` | Load bundled sample (`crackme_x64.elf`, `vault_x64.exe`, `arm64_demo.elf`, `hello_syscall_x64.elf`, `packed_stub_x64.elf`, `demo_rom.gba`, `router_fw.bin`, `sample_app.apk`) |
| `GET` | `/api/binaries/{binary_id}/overview` | Metadata, mitigations, sections, entropy, imports, and strings |
| `GET` | `/api/binaries/{binary_id}/functions` | Discovered functions and caller/callee metadata |
| `GET` | `/api/binaries/{binary_id}/functions/{addr}/cfg` | Basic blocks, instructions, and CFG edges |
| `GET` | `/api/binaries/{binary_id}/functions/{addr}/pseudocode` | Deterministic lifted C-like pseudocode |
| `GET` | `/api/binaries/{binary_id}/callgraph` | Full function call graph |
| `GET` | `/api/binaries/{binary_id}/hex` | Hex and ASCII dump with patched-byte markers |
| `GET` | `/api/binaries/{binary_id}/diff` | Original vs. patched byte-level diff |
| `GET` | `/api/binaries/{binary_id}/artifacts` | Firmware signature scan, APK, and GBA/NES ROM inspection |
| `POST` | `/api/binaries/{binary_id}/carve` | Carve embedded ELF/PE binary from firmware offset into workbench |
| `POST` | `/api/binaries/{binary_id}/extract-apk-lib` | Extract native `.so` library from Android APK into workbench |
| `POST` | `/api/binaries/{binary_id}/solve` | Deterministic constant extraction and Unicorn 2 input solver |
| `POST` | `/api/binaries/{binary_id}/symbolic-solve` | Z3 SMT symbolic execution and path-constraint solver with Unicorn verification |
| `POST` | `/api/binaries/{binary_id}/unpack` | Automated Write-then-Execute (W^X) OEP unpacker and payload dumper |
| `POST` | `/api/binaries/{binary_id}/gba/run` | Execute GBA ARM32 ROM in Unicorn and render 240x160 Mode 3 RGB555 VRAM |
| `POST` | `/api/binaries/compare` | Structural function-level binary-to-binary diff |
| `GET` | `/api/binaries/{binary_id}/report` | Download Markdown binary audit report |
| `POST` | `/api/binaries/{binary_id}/emulate` | Emulate function in Unicorn 2 (with optional memory buffers) and return delta trace |
| `GET` | `/api/binaries/{binary_id}/patches` | List applied patches and verification results |
| `POST` | `/api/binaries/{binary_id}/patch/preview` | Assemble instruction via Keystone and preview hex + NOP padding |
| `POST` | `/api/binaries/{binary_id}/patch/apply` | Apply overlay patch with optional Unicorn 2 verification |
| `DELETE` | `/api/binaries/{binary_id}/patches/{patch_id}` | Revert an applied patch |
| `GET` | `/api/binaries/{binary_id}/export` | Download patched binary executable |
<!-- living-docs:api:end -->

## Quickstart

### Single-Port Production Mode

```powershell
# 1. Build frontend
cd frontend
npm ci
npm run build

# 2. Start unified FastAPI + SPA server on http://127.0.0.1:8000
cd ..\backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Docker

```bash
docker compose up -d --build
```

### Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest tests\ -v
```
