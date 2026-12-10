"""Pydantic v2 data contracts for Universal Emulator."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


class SectionInfo(BaseModel):
    name: str
    vaddr: int
    vaddr_hex: str
    offset: int
    size: int
    permissions: str
    entropy: float
    is_executable: bool
    is_packed_suspect: bool = False


class SymbolInfo(BaseModel):
    name: str
    vaddr: int
    vaddr_hex: str
    size: int = 0
    kind: Literal["function", "import", "export", "symbol"] = "function"


class StringInfo(BaseModel):
    vaddr: int
    vaddr_hex: str
    offset: int
    value: str
    section: str
    encoding: Literal["ascii", "utf16le"] = "ascii"


class MitigationsInfo(BaseModel):
    nx: bool | None = None
    pie: bool | None = None
    aslr: bool | None = None
    relro: str | None = None
    canary: bool | None = None


class BinaryOverview(BaseModel):
    id: str
    filename: str
    sha256: str
    size: int
    format: Literal["ELF", "PE", "MACHO", "RAW"]
    arch: Literal["x86_64", "x86", "arm64", "arm", "mips", "unknown"]
    bits: int
    endian: Literal["little", "big"]
    entry_point: int
    entry_point_hex: str
    image_base: int
    mitigations: MitigationsInfo
    sections: list[SectionInfo]
    imports: list[str]
    exports: list[SymbolInfo]
    strings: list[StringInfo]
    function_count: int
    patch_count: int = 0


class InstructionItem(BaseModel):
    addr: int
    addr_hex: str
    size: int
    bytes_hex: str
    mnemonic: str
    op_str: str
    is_patched: bool = False


class BasicBlockItem(BaseModel):
    id: str
    start_addr: int
    start_hex: str
    end_addr: int
    instructions: list[InstructionItem]
    targets: list[str] = Field(default_factory=list)


class CFGEdge(BaseModel):
    source: str
    target: str
    kind: Literal["jump", "branch_true", "branch_false", "fallthrough", "call"]


class FunctionSummary(BaseModel):
    addr: int
    addr_hex: str
    name: str
    size: int
    block_count: int
    instruction_count: int
    callees: list[str] = Field(default_factory=list)
    callers: list[str] = Field(default_factory=list)


class FunctionCFGResponse(BaseModel):
    binary_id: str
    function: FunctionSummary
    blocks: list[BasicBlockItem]
    edges: list[CFGEdge]


class CallGraphNode(BaseModel):
    id: str
    addr: int
    addr_hex: str
    name: str
    instruction_count: int
    is_entry: bool = False


class CallGraphEdge(BaseModel):
    source: str
    target: str


class CallGraphResponse(BaseModel):
    binary_id: str
    nodes: list[CallGraphNode]
    edges: list[CallGraphEdge]


class MemoryInputSpec(BaseModel):
    register: str
    utf8: str | None = None
    hex_bytes: str | None = None


class EmulateRequest(BaseModel):
    start_addr: int
    end_addr: int | None = None
    registers: dict[str, int] = Field(default_factory=dict)
    memory_inputs: list[MemoryInputSpec] = Field(default_factory=list)
    max_instructions: int = Field(default=5000, ge=1, le=100_000)
    timeout_ms: int = Field(default=3000, ge=100, le=10_000)
    use_patched: bool = True


class MemoryWriteEvent(BaseModel):
    addr: int
    addr_hex: str
    size: int
    old_hex: str
    new_hex: str


class TraceStep(BaseModel):
    step: int
    pc: int
    pc_hex: str
    mnemonic: str
    op_str: str
    reg_deltas: dict[str, str] = Field(default_factory=dict)
    mem_writes: list[MemoryWriteEvent] = Field(default_factory=list)


class EmulateResponse(BaseModel):
    binary_id: str
    start_hex: str
    exit_reason: Literal["returned", "end_addr", "max_instructions", "error"]
    error: str | None = None
    steps_executed: int
    initial_registers: dict[str, str]
    final_registers: dict[str, str]
    executed_addresses: list[str]
    buffer_snapshots: dict[str, dict[str, str]] = Field(default_factory=dict)
    trace: list[TraceStep]


class PatchPreviewRequest(BaseModel):
    addr: int
    asm: str


class PatchPreviewResponse(BaseModel):
    addr: int
    addr_hex: str
    asm: str
    original_bytes_hex: str
    assembled_bytes_hex: str
    padded_bytes_hex: str
    original_size: int
    assembled_size: int
    nop_pad_bytes: int
    valid: bool
    warning: str | None = None


class PatchApplyRequest(BaseModel):
    addr: int
    asm: str
    note: str = ""
    verify_emulate: EmulateRequest | None = None


class PatchRecord(BaseModel):
    id: int
    addr: int
    addr_hex: str
    asm: str
    original_bytes_hex: str
    patched_bytes_hex: str
    note: str
    verified: bool | None = None
    verify_summary: str | None = None


class PatchApplyResponse(BaseModel):
    patch: PatchRecord
    emulation: EmulateResponse | None = None
