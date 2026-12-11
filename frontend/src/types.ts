export interface SectionInfo {
  name: string;
  vaddr: number;
  vaddr_hex: string;
  offset: number;
  size: number;
  virtual_size?: number;
  permissions: string;
  entropy: number;
  is_executable: boolean;
  is_packed_suspect: boolean;
}

export interface SymbolInfo {
  name: string;
  vaddr: number;
  vaddr_hex: string;
  size: number;
  kind: 'function' | 'import' | 'export' | 'symbol';
}

export interface StringInfo {
  vaddr: number;
  vaddr_hex: string;
  offset: number;
  value: string;
  section: string;
  encoding: string;
}

export interface BinaryOverview {
  id: string;
  filename: string;
  sha256: string;
  size: number;
  format: 'ELF' | 'PE' | 'MACHO' | 'RAW';
  arch: string;
  bits: number;
  endian: 'little' | 'big';
  entry_point: number;
  entry_point_hex: string;
  image_base: number;
  mitigations: {
    nx?: boolean | null;
    pie?: boolean | null;
    aslr?: boolean | null;
    relro?: string | null;
    canary?: boolean | null;
  };
  sections: SectionInfo[];
  imports: string[];
  exports: SymbolInfo[];
  strings: StringInfo[];
  function_count: number;
  patch_count: number;
}

export interface InstructionItem {
  addr: number;
  addr_hex: string;
  size: number;
  bytes_hex: string;
  mnemonic: string;
  op_str: string;
  is_patched: boolean;
}

export interface BasicBlockItem {
  id: string;
  start_addr: number;
  start_hex: string;
  end_addr: number;
  instructions: InstructionItem[];
  targets: string[];
}

export interface CFGEdge {
  source: string;
  target: string;
  kind: 'jump' | 'branch_true' | 'branch_false' | 'fallthrough' | 'call';
}

export interface FunctionSummary {
  addr: number;
  addr_hex: string;
  name: string;
  size: number;
  block_count: number;
  instruction_count: number;
  callees: string[];
  callers: string[];
}

export interface FunctionCFGResponse {
  binary_id: string;
  function: FunctionSummary;
  blocks: BasicBlockItem[];
  edges: CFGEdge[];
}

export interface CallGraphNode {
  id: string;
  addr: number;
  addr_hex: string;
  name: string;
  instruction_count: number;
  is_entry: boolean;
}

export interface CallGraphEdge {
  source: string;
  target: string;
}

export interface CallGraphResponse {
  binary_id: string;
  nodes: CallGraphNode[];
  edges: CallGraphEdge[];
}

export interface MemoryWriteEvent {
  addr: number;
  addr_hex: string;
  size: number;
  old_hex: string;
  new_hex: string;
}

export interface TraceStep {
  step: number;
  pc: number;
  pc_hex: string;
  mnemonic: string;
  op_str: string;
  reg_deltas: Record<string, string>;
  mem_writes: MemoryWriteEvent[];
}

export interface SyscallEvent {
  step: number;
  number: number;
  name: string;
  args: string[];
  return_value: string;
  detail: string;
}

export interface EmulateResponse {
  binary_id: string;
  start_hex: string;
  exit_reason: 'returned' | 'exited' | 'end_addr' | 'max_instructions' | 'timeout' | 'interrupt' | 'error';
  error?: string | null;
  exit_code?: number | null;
  steps_executed: number;
  initial_registers: Record<string, string>;
  final_registers: Record<string, string>;
  executed_addresses: string[];
  buffer_snapshots?: Record<string, { addr_hex: string; hex: string; ascii: string }>;
  stdout?: string;
  stderr?: string;
  syscalls?: SyscallEvent[];
  trace: TraceStep[];
}

export interface PatchPreviewResponse {
  addr: number;
  addr_hex: string;
  asm: string;
  original_bytes_hex: string;
  assembled_bytes_hex: string;
  padded_bytes_hex: string;
  original_size: number;
  assembled_size: number;
  nop_pad_bytes: number;
  valid: boolean;
  warning?: string | null;
}

export interface PatchRecord {
  id: number;
  addr: number;
  addr_hex: string;
  asm: string;
  original_bytes_hex: string;
  patched_bytes_hex: string;
  note: string;
  verified?: boolean | null;
  verify_summary?: string | null;
}

export interface PseudocodeLine {
  addr: number;
  addr_hex: string;
  code: string;
  is_label: boolean;
}

export interface HexRow {
  offset: number;
  offset_hex: string;
  bytes: string[];
  changed_cols: number[];
  ascii: string;
}

export interface HexDumpResponse {
  binary_id: string;
  total_size: number;
  offset: number;
  rows: HexRow[];
}

export interface BinaryDiffResponse {
  binary_id: string;
  changed_byte_count: number;
  diffs: {
    offset: number;
    offset_hex: string;
    original: string;
    patched: string;
  }[];
}

export interface ArtifactsResponse {
  binary_id: string;
  embedded_signatures: {
    offset: number;
    offset_hex: string;
    signature: string;
    magic_hex: string;
    carvable?: boolean;
  }[];
  apk: {
    kind: string;
    total_entries: number;
    has_manifest: boolean;
    dex_files: string[];
    native_libs: string[];
  } | null;
  game_rom: Record<string, string | number | boolean> | null;
}

export interface SolveResponse {
  solved: boolean;
  input_register: string;
  return_register: string;
  winning_input: number | null;
  winning_input_hex: string | null;
  candidates_tested: number;
  emulation: EmulateResponse | null;
}

export interface BinaryListEntry {
  id: string;
  filename: string;
  sha256: string;
  created_at: string;
}

export interface CompareResponse {
  base: { id: string; filename: string; sha256: string };
  target: { id: string; filename: string; sha256: string };
  added_functions: string[];
  removed_functions: string[];
  changed_functions: {
    name: string;
    base_size: number;
    target_size: number;
    base_insns: number;
    target_insns: number;
  }[];
}

export interface SymbolicSolveResponse {
  solved: boolean;
  engine: string;
  input_register: string;
  return_register: string;
  paths_explored: number;
  path_blocks?: string[];
  constraints: string[];
  winning_input: number | null;
  winning_input_hex: string | null;
  verified_in_unicorn: boolean;
  emulation: EmulateResponse | null;
}

export interface UnpackResponse {
  unpacked: boolean;
  oep_addr: number | null;
  oep_hex: string | null;
  dump_start_hex?: string;
  dump_size?: number;
  steps_executed: number;
  written_byte_count: number;
  error?: string | null;
  unpacked_binary?: BinaryOverview | null;
}

export interface GbaFrameResponse {
  ok: boolean;
  error?: string | null;
  width: number;
  height: number;
  steps_executed: number;
  halted_at_vblank_loop: boolean;
  dispcnt_hex: string;
  video_mode: number;
  non_black_pixels: number;
  rgba_base64: string;
  registers: Record<string, string>;
  memory_map: { region: string; start: string; size: string }[];
}
