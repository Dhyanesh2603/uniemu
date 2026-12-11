import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Binary,
  Command,
  Cpu,
  Download,
  FileCode2,
  FileText,
  FolderOpen,
  Gamepad2,
  GitBranch,
  GitCompare,
  History,
  PackageOpen,
  Pause,
  Play,
  Scissors,
  Search,
  Shield,
  Sigma,
  Sparkles,
  StepBack,
  StepForward,
  Terminal,
  Trash2,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import { GbaScreen } from './components/GbaScreen';
import { GraphCanvas } from './components/GraphCanvas';
import { api, type EmulatePayload } from './services/api';
import type {
  ArtifactsResponse,
  BinaryDiffResponse,
  BinaryListEntry,
  BinaryOverview,
  CallGraphResponse,
  CompareResponse,
  EmulateResponse,
  FunctionCFGResponse,
  FunctionSummary,
  GbaFrameResponse,
  HexDumpResponse,
  PatchPreviewResponse,
  PatchRecord,
  PseudocodeLine,
} from './types';

function reconstructRegistersAtStep(
  emu: EmulateResponse | null,
  stepIdx: number
): { regs: Record<string, string>; changed: Set<string> } {
  if (!emu) return { regs: {}, changed: new Set() };
  const regs: Record<string, string> = { ...emu.initial_registers };
  if (emu.trace.length === 0) return { regs, changed: new Set() };
  let changed = new Set<string>();
  const limit = Math.max(0, Math.min(stepIdx, emu.trace.length - 1));
  for (let i = 0; i <= limit; i++) {
    const deltas = emu.trace[i]?.reg_deltas ?? {};
    for (const [k, v] of Object.entries(deltas)) {
      regs[k] = v;
    }
    if (i === limit) {
      changed = new Set(Object.keys(deltas));
    }
  }
  return { regs, changed };
}

function parseStrictInt(raw: string, label: string): number {
  const t = raw.trim();
  if (!t) return 0;
  if (/^[+-]?0x[0-9a-f]+$/i.test(t)) {
    const val = parseInt(t, 16);
    if (!Number.isSafeInteger(val)) throw new Error(`${label} is out of safe integer range.`);
    return val;
  }
  if (/^[+-]?\d+$/.test(t)) {
    const val = parseInt(t, 10);
    if (!Number.isSafeInteger(val)) throw new Error(`${label} is out of safe integer range.`);
    return val;
  }
  throw new Error(`Invalid integer for ${label}: "${raw}". Use decimal (42) or hex (0x2a).`);
}

export default function App() {
  const [overview, setOverview] = useState<BinaryOverview | null>(null);
  const [functions, setFunctions] = useState<FunctionSummary[]>([]);
  const [selectedFn, setSelectedFn] = useState<string | null>(null);
  const [cfg, setCfg] = useState<FunctionCFGResponse | null>(null);
  const [pseudoLines, setPseudoLines] = useState<PseudocodeLine[]>([]);
  const [callGraph, setCallGraph] = useState<CallGraphResponse | null>(null);
  const [patches, setPatches] = useState<PatchRecord[]>([]);
  const [hexDump, setHexDump] = useState<HexDumpResponse | null>(null);
  const [hexOffset, setHexOffset] = useState(0);
  const [diffData, setDiffData] = useState<BinaryDiffResponse | null>(null);
  const [artifacts, setArtifacts] = useState<ArtifactsResponse | null>(null);
  const [solveBanner, setSolveBanner] = useState<string | null>(null);

  const [leftTab, setLeftTab] = useState<'functions' | 'sections' | 'strings' | 'patches' | 'artifacts'>('functions');
  const [centerTab, setCenterTab] = useState<'cfg' | 'synced' | 'callgraph' | 'hex' | 'gba'>('cfg');
  const [loading, setLoading] = useState(false);
  const [emulating, setEmulating] = useState(false);
  const [solving, setSolving] = useState(false);
  const [applyingPatch, setApplyingPatch] = useState(false);
  const [unpacking, setUnpacking] = useState(false);
  const [gbaRunning, setGbaRunning] = useState(false);
  const [gbaFrame, setGbaFrame] = useState<GbaFrameResponse | null>(null);
  const [z3TargetRet, setZ3TargetRet] = useState('');
  const [z3Constraints, setZ3Constraints] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  // Command Palette (Ctrl+K) & Workspace/Compare Modal
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [wsOpen, setWsOpen] = useState(false);
  const [savedBinaries, setSavedBinaries] = useState<BinaryListEntry[]>([]);
  const [compareResult, setCompareResult] = useState<CompareResponse | null>(null);

  // Emulator & Time-Travel state
  const [arg1Input, setArg1Input] = useState('10');
  const [arg2Input, setArg2Input] = useState('0');
  const [bufInput, setBufInput] = useState('');
  const [emulation, setEmulation] = useState<EmulateResponse | null>(null);
  const [traceStep, setTraceStep] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);

  // Keystone Live Patcher state
  const [patchAddr, setPatchAddr] = useState<number | null>(null);
  const [patchOrigText, setPatchOrigText] = useState('');
  const [patchAsm, setPatchAsm] = useState('nop');
  const [patchNote, setPatchNote] = useState('Bypass branch');
  const [patchPreview, setPatchPreview] = useState<PatchPreviewResponse | null>(null);

  // Monotonic sequence counters to eliminate async race conditions
  const hydrateSeqRef = useRef(0);
  const cfgSeqRef = useRef(0);
  const hexSeqRef = useRef(0);
  const previewSeqRef = useRef(0);
  const patchAsmRef = useRef(patchAsm);
  patchAsmRef.current = patchAsm;

  const resetWorkspaceState = useCallback(() => {
    hydrateSeqRef.current += 1;
    cfgSeqRef.current += 1;
    hexSeqRef.current += 1;
    previewSeqRef.current += 1;
    setOverview(null);
    setFunctions([]);
    setSelectedFn(null);
    setCfg(null);
    setPseudoLines([]);
    setCallGraph(null);
    setPatches([]);
    setHexDump(null);
    setHexOffset(0);
    setDiffData(null);
    setArtifacts(null);
    setSolveBanner(null);
    setEmulation(null);
    setTraceStep(0);
    setIsPlaying(false);
    setBufInput('');
    setPatchAddr(null);
    setPatchOrigText('');
    setPatchPreview(null);
    setCmdOpen(false);
    setWsOpen(false);
    setCompareResult(null);
    setGbaFrame(null);
    setCenterTab('cfg');
    setZ3Constraints([]);
    setZ3TargetRet('');
    setError(null);
  }, []);

  // Ctrl+K and Escape shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (!overview) return;
        e.preventDefault();
        setCmdOpen((o) => !o);
        setCmdQuery('');
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setWsOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [overview]);

  // Auto-play time-travel scrubber (pure timer + separate end-stop effect)
  useEffect(() => {
    if (!isPlaying || !emulation || emulation.trace.length === 0) return;
    const timer = window.setInterval(() => {
      setTraceStep((s) => Math.min(emulation.trace.length - 1, s + 1));
    }, 280);
    return () => window.clearInterval(timer);
  }, [isPlaying, emulation]);

  useEffect(() => {
    if (isPlaying && (!emulation || emulation.trace.length === 0 || traceStep >= emulation.trace.length - 1)) {
      setIsPlaying(false);
    }
  }, [isPlaying, traceStep, emulation]);

  const loadHexAndDiff = useCallback(async (binaryId: string, offset: number) => {
    const seq = ++hexSeqRef.current;
    try {
      const [hx, df] = await Promise.all([
        api.getHexDump(binaryId, offset, 512),
        api.getDiff(binaryId),
      ]);
      if (seq !== hexSeqRef.current) return;
      setHexOffset(offset);
      setHexDump(hx);
      setDiffData(df);
    } catch (e) {
      if (seq !== hexSeqRef.current) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const loadFunctionCFG = useCallback(async (binaryId: string, addrHex: string) => {
    const seq = ++cfgSeqRef.current;
    try {
      const [data, pseudo] = await Promise.all([
        api.getFunctionCFG(binaryId, addrHex),
        api.getPseudocode(binaryId, addrHex),
      ]);
      if (seq !== cfgSeqRef.current) return;
      setSelectedFn(addrHex);
      setCfg(data);
      setPseudoLines(pseudo.lines);
    } catch (e) {
      if (seq !== cfgSeqRef.current) return;
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const hydrateBinary = useCallback(
    async (ov: BinaryOverview) => {
      const seq = ++hydrateSeqRef.current;
      cfgSeqRef.current += 1;
      hexSeqRef.current += 1;
      previewSeqRef.current += 1;

      setOverview(ov);
      setFunctions([]);
      setSelectedFn(null);
      setCfg(null);
      setPseudoLines([]);
      setCallGraph(null);
      setPatches([]);
      setHexDump(null);
      setDiffData(null);
      setArtifacts(null);
      setEmulation(null);
      setTraceStep(0);
      setIsPlaying(false);
      setPatchAddr(null);
      setPatchOrigText('');
      setPatchPreview(null);
      setBufInput('');
      setCompareResult(null);
      setGbaFrame(null);
      setZ3Constraints([]);
      setZ3TargetRet(ov.filename === 'arm64_demo.elf' ? '0x44' : '');
      setError(null);
      setSolveBanner(null);
      setArg1Input(ov.format === 'PE' ? '0x7a69' : ov.arch === 'arm64' ? '99' : '10');
      setArg2Input('0');

      const [fns, cg, plist, arts] = await Promise.all([
        api.getFunctions(ov.id),
        api.getCallGraph(ov.id),
        api.listPatches(ov.id),
        api.getArtifacts(ov.id),
      ]);
      if (seq !== hydrateSeqRef.current) return;

      setFunctions(fns);
      setCallGraph(cg);
      setPatches(plist);
      setArtifacts(arts);
      if (arts.game_rom?.kind === 'GBA_ROM') {
        setLeftTab('artifacts');
        setCenterTab('gba');
      } else if (arts.game_rom || arts.embedded_signatures.length > 0 || arts.apk) {
        setLeftTab('artifacts');
        setCenterTab((prev) => (prev === 'gba' ? 'cfg' : prev));
      } else {
        setLeftTab('functions');
        setCenterTab((prev) => (prev === 'gba' ? 'cfg' : prev));
      }

      const firstExec = ov.sections.find((s) => s.is_executable);
      await loadHexAndDiff(ov.id, firstExec?.offset ?? 0);
      if (seq !== hydrateSeqRef.current) return;

      if (fns.length > 0) {
        const preferred =
          fns.find((f) => f.name === 'check_license' || f.name === 'verify_pin') ?? fns[0];
        await loadFunctionCFG(ov.id, preferred.addr_hex);
      }
    },
    [loadFunctionCFG, loadHexAndDiff]
  );

  const handleLoadDemo = async (name: string) => {
    try {
      setLoading(true);
      setError(null);
      const ov = await api.loadDemo(name);
      await hydrateBinary(ov);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (file: File) => {
    try {
      setLoading(true);
      setError(null);
      const ov = await api.uploadBinary(file);
      await hydrateBinary(ov);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const primaryArgNames = useMemo((): [string, string] => {
    if (!overview) return ['rdi', 'rsi'];
    if (overview.arch === 'arm64') return ['x0', 'x1'];
    if (overview.arch === 'x86') return overview.format === 'PE' ? ['ecx', 'edx'] : ['edi', 'esi'];
    if (overview.format === 'PE') return ['rcx', 'rdx'];
    return ['rdi', 'rsi'];
  }, [overview]);

  const patchPresets = useMemo((): string[] => {
    if (!overview) return ['nop'];
    if (overview.arch === 'arm64') return ['nop', 'mov x0, #1', 'ret'];
    if (overview.arch === 'x86_64' || overview.arch === 'x86') {
      return ['nop', 'mov eax, 1', 'xor eax, eax', 'ret'];
    }
    return ['nop'];
  }, [overview]);

  const buildEmulatePayload = useCallback(
    (startAddr: number): EmulatePayload => {
      const [reg1, reg2] = primaryArgNames;
      const regs: Record<string, number> = {};
      const memory_inputs: { register: string; utf8?: string }[] = [];

      if (bufInput) {
        const byteLen = new TextEncoder().encode(bufInput).length;
        memory_inputs.push({ register: reg1, utf8: bufInput });
        regs[reg2] = byteLen;
      } else {
        regs[reg1] = parseStrictInt(arg1Input, reg1);
        regs[reg2] = parseStrictInt(arg2Input, reg2);
      }

      return {
        start_addr: startAddr,
        registers: regs,
        memory_inputs,
        max_instructions: 5000,
        use_patched: true,
      };
    },
    [primaryArgNames, arg1Input, arg2Input, bufInput]
  );

  const handleRunEmulate = async () => {
    if (!overview || !cfg || emulating) return;
    try {
      setEmulating(true);
      setError(null);
      setIsPlaying(false);
      const payload = buildEmulatePayload(cfg.function.addr);
      const res = await api.emulate(overview.id, payload);
      setEmulation(res);
      setTraceStep(Math.max(0, res.trace.length - 1));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setEmulating(false);
    }
  };

  const handleOpenWorkspaces = async () => {
    try {
      setError(null);
      setCompareResult(null);
      const list = await api.listBinaries();
      setSavedBinaries(list);
      setWsOpen(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleSwitchBinary = async (id: string) => {
    try {
      setLoading(true);
      setError(null);
      const ov = await api.getOverview(id);
      setWsOpen(false);
      await hydrateBinary(ov);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleCompareWith = async (targetId: string) => {
    if (!overview) return;
    try {
      setError(null);
      const cmp = await api.compareBinaries(overview.id, targetId);
      setCompareResult(cmp);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleCarveEmbedded = async (offset: number) => {
    if (!overview) return;
    try {
      setLoading(true);
      setError(null);
      const carvedOv = await api.carveEmbedded(overview.id, offset);
      await hydrateBinary(carvedOv);
      setCenterTab('cfg');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleExtractApkLib = async (entry: string) => {
    if (!overview) return;
    try {
      setLoading(true);
      setError(null);
      const libOv = await api.extractApkLib(overview.id, entry);
      await hydrateBinary(libOv);
      setCenterTab('cfg');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const handleSymbolicSolve = async () => {
    if (!overview || !cfg || solving) return;
    try {
      setSolving(true);
      setError(null);
      setSolveBanner(null);
      setZ3Constraints([]);
      setIsPlaying(false);
      const targetVal = z3TargetRet.trim() ? parseStrictInt(z3TargetRet, 'target_return') : undefined;
      const res = await api.symbolicSolve(overview.id, cfg.function.addr, targetVal);
      setZ3Constraints(res.constraints);
      if (res.solved && res.winning_input_hex) {
        setBufInput('');
        setArg1Input(res.winning_input_hex);
        setSolveBanner(
          `Z3 SMT SOLVED (${res.paths_explored} paths): ${res.input_register}=${res.winning_input_hex} (${res.winning_input}) · Unicorn ${res.verified_in_unicorn ? 'VERIFIED' : 'checked'}`
        );
        if (res.emulation) {
          setEmulation(res.emulation);
          setTraceStep(Math.max(0, res.emulation.trace.length - 1));
        }
      } else {
        setSolveBanner(`Z3 UNSAT across ${res.paths_explored} symbolic paths.`);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSolving(false);
    }
  };

  const handleUnpackOep = async () => {
    if (!overview || unpacking) return;
    try {
      setUnpacking(true);
      setError(null);
      const res = await api.unpackOep(overview.id);
      if (res.unpacked && res.unpacked_binary) {
        setSolveBanner(
          `UNPACKED OEP @ ${res.oep_hex} (${res.dump_size}B decrypted in ${res.steps_executed} steps)`
        );
        await hydrateBinary(res.unpacked_binary);
        setCenterTab('cfg');
      } else {
        setError(res.error || 'No Write-then-Execute (OEP) transition detected.');
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setUnpacking(false);
    }
  };

  const handleRunGbaFrame = async () => {
    if (!overview || gbaRunning) return;
    try {
      setGbaRunning(true);
      setError(null);
      const frame = await api.runGbaFrame(overview.id);
      setGbaFrame(frame);
      if (!frame.ok && frame.error) setError(frame.error);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setGbaRunning(false);
    }
  };

  const handleAutoSolve = async () => {
    if (!overview || !cfg || solving) return;
    try {
      setSolving(true);
      setError(null);
      setSolveBanner(null);
      setIsPlaying(false);
      const res = await api.autoSolve(overview.id, cfg.function.addr);
      if (res.solved && res.winning_input_hex) {
        setBufInput('');
        setArg1Input(res.winning_input_hex);
        setSolveBanner(
          `SOLVED in ${res.candidates_tested} Unicorn runs: ${res.input_register}=${res.winning_input_hex} (${res.winning_input})`
        );
        if (res.emulation) {
          setEmulation(res.emulation);
          setTraceStep(Math.max(0, res.emulation.trace.length - 1));
        }
      } else {
        setSolveBanner(`No non-zero return found across ${res.candidates_tested} extracted constants.`);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSolving(false);
    }
  };

  const runPreview = useCallback(async (binaryId: string, addr: number, asmText: string) => {
    const seq = ++previewSeqRef.current;
    if (!asmText.trim()) {
      setPatchPreview(null);
      return;
    }
    try {
      const prev = await api.previewPatch(binaryId, addr, asmText);
      if (seq !== previewSeqRef.current) return;
      setPatchPreview(prev);
    } catch {
      if (seq !== previewSeqRef.current) return;
      setPatchPreview(null);
    }
  }, []);

  const handleSelectInstruction = useCallback(
    (addr: number, mnemonic: string, opStr: string) => {
      setPatchAddr(addr);
      setPatchOrigText(`${mnemonic} ${opStr}`.trim());
      if (overview) {
        void runPreview(overview.id, addr, patchAsmRef.current);
      }
    },
    [overview, runPreview]
  );

  const handleSelectGraphFunction = useCallback(
    (addrHex: string) => {
      if (!overview) return;
      void loadFunctionCFG(overview.id, addrHex);
      setCenterTab('cfg');
    },
    [overview, loadFunctionCFG]
  );

  const handlePreviewPatch = (asmText: string) => {
    setPatchAsm(asmText);
    if (!overview || patchAddr === null) return;
    void runPreview(overview.id, patchAddr, asmText);
  };

  const handleApplyPatch = async () => {
    if (!overview || !cfg || patchAddr === null || applyingPatch || !patchAsm.trim()) return;
    try {
      setApplyingPatch(true);
      setError(null);
      setIsPlaying(false);
      const verifyPayload = buildEmulatePayload(cfg.function.addr);
      const res = await api.applyPatch(overview.id, {
        addr: patchAddr,
        asm: patchAsm,
        note: patchNote,
        verify_emulate: verifyPayload,
      });
      if (res.emulation) {
        setEmulation(res.emulation);
        setTraceStep(Math.max(0, res.emulation.trace.length - 1));
      }
      const [ov, fns, cg, plist] = await Promise.all([
        api.getOverview(overview.id),
        api.getFunctions(overview.id),
        api.getCallGraph(overview.id),
        api.listPatches(overview.id),
      ]);
      setOverview(ov);
      setFunctions(fns);
      setCallGraph(cg);
      setPatches(plist);
      await loadHexAndDiff(overview.id, hexOffset);
      if (selectedFn) {
        await loadFunctionCFG(overview.id, selectedFn);
      }
      void runPreview(overview.id, patchAddr, patchAsm);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setApplyingPatch(false);
    }
  };

  const handleDeletePatch = async (patchId: number) => {
    if (!overview) return;
    try {
      setError(null);
      setIsPlaying(false);
      await api.deletePatch(overview.id, patchId);
      setEmulation(null);
      setTraceStep(0);
      const [ov, fns, cg, plist] = await Promise.all([
        api.getOverview(overview.id),
        api.getFunctions(overview.id),
        api.getCallGraph(overview.id),
        api.listPatches(overview.id),
      ]);
      setOverview(ov);
      setFunctions(fns);
      setCallGraph(cg);
      setPatches(plist);
      await loadHexAndDiff(overview.id, hexOffset);
      if (selectedFn) await loadFunctionCFG(overview.id, selectedFn);
      if (patchAddr !== null) void runPreview(overview.id, patchAddr, patchAsmRef.current);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const executedAddrs = useMemo(
    () => new Set(emulation?.executed_addresses ?? []),
    [emulation]
  );

  const traceLen = emulation?.trace.length ?? 0;
  const activeStepObj = traceLen > 0 ? (emulation?.trace[Math.min(traceStep, traceLen - 1)] ?? null) : null;
  const { regs: stepRegs, changed: changedRegs } = useMemo(
    () => reconstructRegistersAtStep(emulation, traceStep),
    [emulation, traceStep]
  );

  const cmdMatches = useMemo(() => {
    if (!overview) return [];
    const q = cmdQuery.trim().toLowerCase();
    const fnHits = functions
      .filter((f) => !q || f.name.toLowerCase().includes(q) || f.addr_hex.includes(q))
      .map((f) => ({
        label: `Function: ${f.name} (${f.addr_hex})`,
        action: () => {
          void loadFunctionCFG(overview.id, f.addr_hex);
          setCenterTab((prev) => (prev === 'synced' ? 'synced' : 'cfg'));
          setCmdOpen(false);
        },
      }));
    const strHits = overview.strings
      .filter((s) => q && s.value.toLowerCase().includes(q))
      .slice(0, 8)
      .map((s) => ({
        label: `String @ ${s.vaddr_hex}: "${s.value}"`,
        action: () => {
          setLeftTab('strings');
          setCmdOpen(false);
        },
      }));
    return [...fnHits, ...strHits].slice(0, 12);
  }, [overview, functions, cmdQuery, loadFunctionCFG]);

  if (!overview) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-zinc-950 p-6">
        <div className="w-full max-w-2xl rounded-2xl border border-zinc-800 bg-zinc-900/70 p-8 text-center shadow-2xl">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-emerald-500/15 text-emerald-400">
            <Cpu className="h-7 w-7" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            Universal Emulator
          </h1>
          <p className="mt-2 text-sm text-zinc-400">
            100% Pure Deterministic Binary Workbench · LIEF + Capstone + Unicorn 2 + Keystone
          </p>

          <label
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const f = e.dataTransfer.files[0];
              if (f) void handleFileUpload(f);
            }}
            className="mt-6 flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-zinc-700 bg-zinc-950/60 p-8 transition hover:border-emerald-500/60"
          >
            <Upload className="mb-2 h-6 w-6 text-zinc-400" />
            <span className="text-sm font-medium text-zinc-200">
              Drop any ELF, PE, Mach-O, APK, Firmware, or ROM here
            </span>
            <span className="mt-1 text-xs text-zinc-500">
              Zero AI · Zero Cloud · Sandboxed CPU Emulation · Live Keystone Patching
            </span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleFileUpload(f);
              }}
            />
          </label>

          <div className="mt-6">
            <div className="mb-2 text-xs font-medium text-zinc-500">
              OR LAUNCH A BUILT-IN GOLDEN DEMO BINARY
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
              <button
                onClick={() => void handleLoadDemo('crackme_x64.elf')}
                disabled={loading}
                className="rounded-lg bg-emerald-500 px-3 py-2.5 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                Linux ELF64
                <div className="font-mono text-[10px] opacity-80">crackme_x64.elf</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('vault_x64.exe')}
                disabled={loading}
                className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-2.5 text-xs font-semibold text-sky-200 transition hover:bg-sky-500/25 disabled:opacity-50"
              >
                Windows PE64
                <div className="font-mono text-[10px] opacity-80">vault_x64.exe</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('arm64_demo.elf')}
                disabled={loading}
                className="rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-2.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/25 disabled:opacity-50"
              >
                ARM64 (Z3 Math)
                <div className="font-mono text-[10px] opacity-80">arm64_demo.elf</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('hello_syscall_x64.elf')}
                disabled={loading}
                className="rounded-lg border border-lime-500/40 bg-lime-500/15 px-3 py-2.5 text-xs font-semibold text-lime-200 transition hover:bg-lime-500/25 disabled:opacity-50"
              >
                Linux Syscalls
                <div className="font-mono text-[10px] opacity-80">hello_syscall.elf</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('packed_stub_x64.elf')}
                disabled={loading}
                className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
              >
                Packed XOR (OEP)
                <div className="font-mono text-[10px] opacity-80">packed_stub.elf</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('demo_rom.gba')}
                disabled={loading}
                className="rounded-lg border border-violet-500/40 bg-violet-500/15 px-3 py-2.5 text-xs font-semibold text-violet-200 transition hover:bg-violet-500/25 disabled:opacity-50"
              >
                GBA Mode3 ROM
                <div className="font-mono text-[10px] opacity-80">demo_rom.gba</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('router_fw.bin')}
                disabled={loading}
                className="rounded-lg border border-fuchsia-500/40 bg-fuchsia-500/15 px-3 py-2.5 text-xs font-semibold text-fuchsia-200 transition hover:bg-fuchsia-500/25 disabled:opacity-50"
              >
                IoT Firmware
                <div className="font-mono text-[10px] opacity-80">router_fw.bin</div>
              </button>
              <button
                onClick={() => void handleLoadDemo('sample_app.apk')}
                disabled={loading}
                className="rounded-lg border border-teal-500/40 bg-teal-500/15 px-3 py-2.5 text-xs font-semibold text-teal-200 transition hover:bg-teal-500/25 disabled:opacity-50"
              >
                Android APK (.so)
                <div className="font-mono text-[10px] opacity-80">sample_app.apk</div>
              </button>
            </div>
          </div>

          {error && (
            <div className="mt-4 flex items-center justify-between rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-left text-xs text-red-300">
              <span>{error}</span>
              <button onClick={() => setError(null)} className="ml-2 text-red-400 hover:text-red-200">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-zinc-950 text-zinc-100">
      {/* Omni-Command Palette Modal (Ctrl+K) */}
      {cmdOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-24 backdrop-blur-xs"
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2 border-b border-zinc-800 px-3 py-2.5">
              <Search className="h-4 w-4 text-zinc-400" />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Jump to function, address (0x401040), or string..."
                className="flex-1 bg-transparent text-sm text-zinc-100 focus:outline-none"
              />
              <button onClick={() => setCmdOpen(false)} className="text-zinc-500 hover:text-zinc-200">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-72 overflow-y-auto p-2">
              {cmdMatches.length === 0 ? (
                <div className="p-3 text-xs text-zinc-500">No matches found.</div>
              ) : (
                cmdMatches.map((m, idx) => (
                  <button
                    key={idx}
                    onClick={m.action}
                    className="flex w-full items-center rounded-lg px-3 py-2 text-left font-mono text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    {m.label}
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Workspace Switcher & Binary Compare Modal */}
      {wsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 pt-20 backdrop-blur-xs"
          onClick={() => setWsOpen(false)}
        >
          <div
            className="w-full max-w-2xl rounded-xl border border-zinc-700 bg-zinc-900 p-4 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-3 flex items-center justify-between border-b border-zinc-800 pb-2">
              <span className="inline-flex items-center gap-2 text-sm font-semibold text-zinc-100">
                <FolderOpen className="h-4 w-4 text-emerald-400" />
                Saved .ueproj Binaries &amp; Structural Compare
              </span>
              <button onClick={() => setWsOpen(false)} className="text-zinc-500 hover:text-zinc-200">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-60 space-y-1.5 overflow-y-auto font-mono text-xs">
              {savedBinaries.map((b) => (
                <div
                  key={b.id}
                  className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-zinc-200">
                      {b.filename}{' '}
                      {b.id === overview.id && (
                        <span className="rounded bg-emerald-500/20 px-1.5 text-[10px] text-emerald-300">
                          ACTIVE
                        </span>
                      )}
                    </div>
                    <div className="text-[10px] text-zinc-500">{b.sha256.slice(0, 24)}...</div>
                  </div>
                  <div className="flex shrink-0 gap-2">
                    {b.id !== overview.id && (
                      <>
                        <button
                          onClick={() => void handleSwitchBinary(b.id)}
                          className="rounded border border-zinc-700 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                        >
                          Open
                        </button>
                        <button
                          onClick={() => void handleCompareWith(b.id)}
                          className="inline-flex items-center gap-1 rounded bg-sky-500/20 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-500/30"
                        >
                          <GitCompare className="h-3 w-3" /> Compare
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
            {compareResult && (
              <div className="mt-4 rounded-lg border border-sky-500/30 bg-zinc-950 p-3 font-mono text-xs">
                <div className="mb-2 font-semibold text-sky-300">
                  DIFF: {compareResult.base.filename} vs {compareResult.target.filename}
                </div>
                <div className="text-emerald-300">
                  + Added functions: {compareResult.added_functions.join(', ') || 'none'}
                </div>
                <div className="mt-1 text-red-300">
                  - Removed functions: {compareResult.removed_functions.join(', ') || 'none'}
                </div>
                <div className="mt-1 text-amber-300">
                  ~ Changed functions:{' '}
                  {compareResult.changed_functions.length
                    ? compareResult.changed_functions
                        .map((c) => `${c.name} (${c.base_size}B -> ${c.target_size}B)`)
                        .join(', ')
                    : 'none'}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Top Bar */}
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-900/90 px-4 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <Cpu className="h-5 w-5 text-emerald-400" />
          <span className="text-sm font-semibold">{overview.filename}</span>
          <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-emerald-300">
            {overview.format} · {overview.arch}
          </span>
          <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300">
            entry {overview.entry_point_hex}
          </span>
          {overview.mitigations.nx && (
            <span className="inline-flex items-center gap-1 rounded bg-sky-500/15 px-2 py-0.5 text-[11px] text-sky-300">
              <Shield className="h-3 w-3" /> NX
            </span>
          )}
          {overview.mitigations.aslr && (
            <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-300">
              ASLR
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => void handleUnpackOep()}
            disabled={unpacking}
            className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1.5 text-xs text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
            title="Detect Write-then-Execute Original Entry Point (OEP) and dump unpacked payload"
          >
            <PackageOpen className="h-3.5 w-3.5" /> {unpacking ? 'Unpacking...' : 'Auto-Unpack (OEP)'}
          </button>
          <button
            onClick={() => void handleOpenWorkspaces()}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            <FolderOpen className="h-3.5 w-3.5" /> Workspaces
          </button>
          <button
            onClick={() => setCmdOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-400 hover:text-zinc-200"
          >
            <Command className="h-3.5 w-3.5" /> Ctrl+K
          </button>
          <a
            href={api.reportUrl(overview.id)}
            className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            <FileText className="h-3.5 w-3.5" /> Audit Report
          </a>
          <a
            href={api.exportUrl(overview.id)}
            className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/20 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/30"
          >
            <Download className="h-3.5 w-3.5" /> Export Patched ({overview.patch_count})
          </a>
          <button
            onClick={resetWorkspaceState}
            className="rounded-md border border-zinc-700 px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800"
          >
            Open New
          </button>
        </div>
      </header>

      {/* Section & Shannon Entropy Strip */}
      <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-950 px-4 py-1.5 text-[11px]">
        <span className="shrink-0 font-medium text-zinc-500">ENTROPY:</span>
        <div className="flex flex-1 gap-1 overflow-x-auto">
          {overview.sections.map((sec, idx) => {
            const color =
              sec.entropy >= 7.2
                ? 'bg-red-500/25 border-red-500/50 text-red-200'
                : sec.is_executable
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                  : 'bg-zinc-900 border-zinc-700 text-zinc-300';
            return (
              <button
                key={`${sec.name}-${sec.vaddr}-${sec.offset}-${idx}`}
                onClick={() => {
                  void loadHexAndDiff(overview.id, sec.offset);
                  setCenterTab('hex');
                }}
                className={`flex shrink-0 items-center gap-1.5 rounded border px-2 py-0.5 font-mono hover:brightness-125 ${color}`}
                title={`Click to inspect ${sec.name} hex @ ${sec.vaddr_hex} (${sec.size}B) perms=${sec.permissions}`}
              >
                <span>{sec.name}</span>
                <span className="opacity-70">{sec.entropy.toFixed(2)}</span>
              </button>
            );
          })}
        </div>
      </div>

      {error && (
        <div className="flex items-center justify-between border-b border-red-500/40 bg-red-500/10 px-4 py-1.5 text-xs text-red-300">
          <span>{error}</span>
          <button onClick={() => setError(null)} className="ml-3 text-red-400 hover:text-red-200">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Main 3-Column Workbench */}
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left Sidebar */}
        <aside className="flex w-64 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/50">
          <div className="grid grid-cols-5 border-b border-zinc-800 text-[10px] font-medium">
            {(['functions', 'sections', 'strings', 'patches', 'artifacts'] as const).map((tab) => (
              <button
                key={tab}
                onClick={() => setLeftTab(tab)}
                className={`truncate px-1 py-2 capitalize transition ${
                  leftTab === tab
                    ? 'border-b-2 border-emerald-400 text-emerald-300'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {tab === 'artifacts' ? 'ROM/FW' : tab}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-2">
            {leftTab === 'functions' &&
              (functions.length === 0 ? (
                <p className="p-3 text-xs text-zinc-500">
                  No functions discovered. Check ROM/FW tab for embedded executables or inspect Hex.
                </p>
              ) : (
                functions.map((fn) => (
                  <button
                    key={fn.addr}
                    onClick={() => void loadFunctionCFG(overview.id, fn.addr_hex)}
                    className={`mb-1 flex w-full flex-col rounded-lg px-2.5 py-2 text-left transition ${
                      selectedFn === fn.addr_hex
                        ? 'bg-emerald-500/15 text-emerald-200 ring-1 ring-emerald-500/40'
                        : 'hover:bg-zinc-800/70'
                    }`}
                  >
                    <span className="truncate font-mono text-xs font-semibold">{fn.name}</span>
                    <span className="font-mono text-[11px] text-zinc-400">
                      {fn.addr_hex} · {fn.block_count} BBs · {fn.instruction_count} insns
                    </span>
                  </button>
                ))
              ))}

            {leftTab === 'sections' &&
              overview.sections.map((s, idx) => (
                <button
                  key={`${s.name}-${s.vaddr}-${s.offset}-${idx}`}
                  onClick={() => {
                    void loadHexAndDiff(overview.id, s.offset);
                    setCenterTab('hex');
                  }}
                  className="mb-1.5 w-full rounded-lg border border-zinc-800 bg-zinc-950/60 p-2 text-left font-mono text-xs hover:border-zinc-600"
                >
                  <div className="flex justify-between">
                    <span className="font-semibold text-zinc-200">{s.name}</span>
                    <span className="text-emerald-400">{s.permissions}</span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-zinc-400">
                    {s.vaddr_hex} · {s.size}B · H={s.entropy}
                  </div>
                </button>
              ))}

            {leftTab === 'strings' &&
              overview.strings.map((st, idx) => (
                <div
                  key={`${st.offset}-${idx}`}
                  className="mb-1.5 rounded border border-zinc-800 bg-zinc-950/60 p-2 font-mono text-[11px]"
                >
                  <div className="text-zinc-500">
                    {st.vaddr_hex} ({st.section})
                  </div>
                  <div className="mt-0.5 break-all text-amber-200">&quot;{st.value}&quot;</div>
                </div>
              ))}

            {leftTab === 'patches' &&
              (patches.length === 0 ? (
                <p className="p-3 text-xs text-zinc-500">
                  No patches applied yet. Click any instruction to patch via Keystone.
                </p>
              ) : (
                patches.map((p) => (
                  <div
                    key={p.id}
                    className="mb-2 rounded-lg border border-fuchsia-500/30 bg-fuchsia-500/10 p-2 font-mono text-[11px]"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-fuchsia-300">{p.addr_hex}</span>
                      <button
                        onClick={() => void handleDeletePatch(p.id)}
                        className="text-zinc-400 hover:text-red-400"
                        title="Revert patch"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="text-zinc-200">{p.asm}</div>
                    <div className="mt-1 text-[10px] text-zinc-400">
                      {p.original_bytes_hex} → {p.patched_bytes_hex}
                    </div>
                    {typeof p.verified === 'boolean' && (
                      <div
                        className={`mt-1 text-[10px] ${
                          p.verified ? 'text-emerald-300' : 'text-red-300'
                        }`}
                      >
                        {p.verified ? '✓' : '✗'} {p.verify_summary}
                      </div>
                    )}
                  </div>
                ))
              ))}

            {leftTab === 'artifacts' && (
              <div className="space-y-2 font-mono text-[11px]">
                {artifacts?.game_rom && (
                  <div className="rounded-lg border border-violet-500/40 bg-violet-500/10 p-2.5">
                    <div className="mb-1 font-semibold text-violet-300">GAME ROM HEADER</div>
                    {Object.entries(artifacts.game_rom).map(([k, v]) => (
                      <div key={k} className="text-zinc-300">
                        <span className="text-zinc-500">{k}: </span>
                        {String(v)}
                      </div>
                    ))}
                  </div>
                )}
                {artifacts?.apk && (
                  <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-2.5">
                    <div className="mb-1 font-semibold text-emerald-300">ANDROID APK</div>
                    <div>Entries: {artifacts.apk.total_entries}</div>
                    <div>DEX: {artifacts.apk.dex_files.join(', ') || 'none'}</div>
                    <div className="mt-1.5 text-zinc-400">Native .so Libraries:</div>
                    {artifacts.apk.native_libs.map((lib) => (
                      <div
                        key={lib}
                        className="mt-1 flex items-center justify-between gap-1 rounded bg-zinc-950 px-1.5 py-1"
                      >
                        <span className="truncate text-[10px] text-zinc-200">{lib}</span>
                        <button
                          onClick={() => void handleExtractApkLib(lib)}
                          disabled={loading}
                          className="shrink-0 rounded bg-emerald-500/25 px-1.5 py-0.5 text-[10px] text-emerald-200 hover:bg-emerald-500/40 disabled:opacity-40"
                        >
                          Extract
                        </button>
                      </div>
                    ))}
                  </div>
                )}
                <div className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-2.5">
                  <div className="mb-1 font-semibold text-fuchsia-300">
                    EMBEDDED SIGNATURES ({artifacts?.embedded_signatures.length ?? 0})
                  </div>
                  {!artifacts?.embedded_signatures.length ? (
                    <div className="text-zinc-500">No nested firmware/archive signatures detected.</div>
                  ) : (
                    artifacts.embedded_signatures.map((sg, idx) => {
                      const canCarve =
                        sg.carvable ??
                        (sg.signature.startsWith('ELF') || sg.signature.startsWith('PE '));
                      return (
                        <div
                          key={`${sg.offset}-${idx}`}
                          className="mb-1.5 flex items-center justify-between gap-1 rounded bg-zinc-900 px-1.5 py-1"
                        >
                          <button
                            onClick={() => {
                              void loadHexAndDiff(overview.id, sg.offset);
                              setCenterTab('hex');
                            }}
                            className="truncate text-left hover:underline"
                          >
                            <span className="text-zinc-400">{sg.offset_hex}</span>{' '}
                            <span className="text-amber-200">{sg.signature}</span>
                          </button>
                          {canCarve && (
                            <button
                              onClick={() => void handleCarveEmbedded(sg.offset)}
                              disabled={loading}
                              className="inline-flex shrink-0 items-center gap-0.5 rounded bg-fuchsia-500/25 px-1.5 py-0.5 text-[10px] text-fuchsia-200 hover:bg-fuchsia-500/40 disabled:opacity-40"
                              title="Carve embedded binary and open in workbench"
                            >
                              <Scissors className="h-2.5 w-2.5" /> Carve
                            </button>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            )}
          </div>
        </aside>

        {/* Center Canvas */}
        <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
          <div className="flex flex-wrap items-center gap-1.5 border-b border-zinc-800 bg-zinc-900/40 px-3 py-1.5">
            <button
              onClick={() => setCenterTab('cfg')}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                centerTab === 'cfg'
                  ? 'bg-zinc-800 text-emerald-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <GitBranch className="h-3.5 w-3.5" /> Control-Flow Graph
            </button>
            <button
              onClick={() => setCenterTab('synced')}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                centerTab === 'synced'
                  ? 'bg-zinc-800 text-emerald-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5" /> Synced Code (Asm ↔ Pseudocode)
            </button>
            <button
              onClick={() => setCenterTab('callgraph')}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                centerTab === 'callgraph'
                  ? 'bg-zinc-800 text-emerald-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Cpu className="h-3.5 w-3.5" /> Call Graph
            </button>
            <button
              onClick={() => {
                void loadHexAndDiff(overview.id, hexOffset);
                setCenterTab('hex');
              }}
              className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                centerTab === 'hex'
                  ? 'bg-zinc-800 text-emerald-300'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Binary className="h-3.5 w-3.5" /> Hex &amp; Patch Diff
              {diffData && diffData.changed_byte_count > 0 && (
                <span className="rounded bg-fuchsia-500/25 px-1.5 text-[10px] text-fuchsia-300">
                  {diffData.changed_byte_count}B
                </span>
              )}
            </button>
            {artifacts?.game_rom?.kind === 'GBA_ROM' && (
              <button
                onClick={() => setCenterTab('gba')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium ${
                  centerTab === 'gba'
                    ? 'bg-violet-500/25 text-violet-200'
                    : 'text-violet-400 hover:text-violet-200'
                }`}
              >
                <Gamepad2 className="h-3.5 w-3.5" /> GBA VRAM Screen
              </button>
            )}
          </div>

          <div className="min-h-0 flex-1 overflow-hidden">
            {centerTab === 'gba' ? (
              <GbaScreen
                frame={gbaFrame}
                running={gbaRunning}
                onRunFrame={() => void handleRunGbaFrame()}
              />
            ) : centerTab === 'synced' ? (
              !cfg ? (
                <div className="flex h-full items-center justify-center p-6 text-xs text-zinc-500">
                  No function selected or no executable code disassembled for this binary.
                </div>
              ) : (
                <div className="grid h-full grid-cols-2 divide-x divide-zinc-800 overflow-hidden font-mono text-xs">
                  {/* Left Pane: Assembly + Hex */}
                  <div className="overflow-auto p-3">
                    <div className="mb-2 text-[11px] font-semibold text-zinc-500">
                      ASSEMBLY ({overview.arch})
                    </div>
                    {cfg.blocks.map((bb) => (
                      <div key={bb.id} className="mb-3">
                        <div className="mb-0.5 text-[10px] text-zinc-500">; {bb.start_hex}</div>
                        {bb.instructions.map((ins) => {
                          const isActive = activeStepObj?.pc_hex === ins.addr_hex;
                          const isSelected = patchAddr === ins.addr;
                          const wasExec = executedAddrs.has(ins.addr_hex);
                          return (
                            <div
                              key={ins.addr}
                              onClick={() =>
                                handleSelectInstruction(ins.addr, ins.mnemonic, ins.op_str)
                              }
                              className={`grid cursor-pointer grid-cols-[84px_96px_72px_1fr] items-center rounded px-1.5 py-0.5 hover:bg-zinc-800/80 ${
                                isActive
                                  ? 'bg-amber-500/25 text-amber-200'
                                  : isSelected
                                    ? 'bg-fuchsia-500/20 ring-1 ring-fuchsia-500/40'
                                    : wasExec
                                      ? 'bg-emerald-500/10'
                                      : ''
                              }`}
                            >
                              <span className="text-zinc-500">{ins.addr_hex}</span>
                              <span className="truncate text-[11px] text-zinc-500">
                                {ins.bytes_hex}
                              </span>
                              <span
                                className={
                                  ins.is_patched
                                    ? 'font-bold text-fuchsia-300'
                                    : 'font-semibold text-sky-300'
                                }
                              >
                                {ins.mnemonic}
                              </span>
                              <span className="truncate text-zinc-200">{ins.op_str}</span>
                            </div>
                          );
                        })}
                      </div>
                    ))}
                  </div>

                  {/* Right Pane: Deterministic C-like Pseudocode */}
                  <div className="overflow-auto bg-zinc-950/60 p-3">
                    <div className="mb-2 text-[11px] font-semibold text-emerald-400">
                      DETERMINISTIC LIFTER PSEUDOCODE ({cfg.function.name})
                    </div>
                    {pseudoLines.map((line, idx) => {
                      const isActive = !line.is_label && activeStepObj?.pc_hex === line.addr_hex;
                      const isSelected = !line.is_label && patchAddr === line.addr;
                      return (
                        <div
                          key={idx}
                          onClick={() => {
                            if (line.is_label) return;
                            const ins = cfg.blocks
                              .flatMap((b) => b.instructions)
                              .find((i) => i.addr === line.addr);
                            if (ins) handleSelectInstruction(ins.addr, ins.mnemonic, ins.op_str);
                          }}
                          className={`cursor-pointer rounded px-2 py-0.5 whitespace-pre ${
                            line.is_label
                              ? 'mt-2 font-semibold text-amber-300'
                              : isActive
                                ? 'bg-amber-500/25 text-amber-200'
                                : isSelected
                                  ? 'bg-fuchsia-500/20 text-fuchsia-200'
                                  : 'text-zinc-200 hover:bg-zinc-800/60'
                          }`}
                        >
                          {line.code}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )
            ) : centerTab === 'hex' ? (
              !hexDump ? (
                <div className="flex h-full items-center justify-center p-6 text-xs text-zinc-500">
                  Loading hex view...
                </div>
              ) : (
                <div className="grid h-full grid-cols-[1fr_260px] divide-x divide-zinc-800 overflow-hidden font-mono text-xs">
                  <div className="overflow-auto p-4">
                    <div className="mb-3 flex items-center justify-between text-[11px] text-zinc-400">
                      <span>
                        HEX VIEW @ 0x{hexDump.offset.toString(16)} (Total {hexDump.total_size} bytes)
                      </span>
                      <div className="flex gap-2">
                        <button
                          onClick={() =>
                            void loadHexAndDiff(overview.id, Math.max(0, hexOffset - 512))
                          }
                          className="rounded border border-zinc-700 px-2 py-0.5 hover:bg-zinc-800"
                        >
                          Prev 512B
                        </button>
                        <button
                          onClick={() =>
                            void loadHexAndDiff(
                              overview.id,
                              Math.min(Math.max(0, hexDump.total_size - 16), hexOffset + 512)
                            )
                          }
                          className="rounded border border-zinc-700 px-2 py-0.5 hover:bg-zinc-800"
                        >
                          Next 512B
                        </button>
                      </div>
                    </div>
                    {hexDump.rows.map((row) => (
                      <div
                        key={row.offset}
                        className="grid min-w-[620px] grid-cols-[96px_380px_140px] gap-3 whitespace-nowrap py-0.5 hover:bg-zinc-900"
                      >
                        <span className="text-zinc-500">{row.offset_hex}</span>
                        <div className="flex gap-1.5">
                          {row.bytes.map((b, i) => (
                            <span
                              key={i}
                              className={
                                row.changed_cols.includes(i)
                                  ? 'rounded bg-fuchsia-500/30 px-0.5 font-bold text-fuchsia-200'
                                  : 'text-zinc-300'
                              }
                            >
                              {b}
                            </span>
                          ))}
                        </div>
                        <span className="text-emerald-300/80">{row.ascii}</span>
                      </div>
                    ))}
                  </div>

                  <div className="overflow-y-auto bg-zinc-900/40 p-3">
                    <div className="mb-2 text-[11px] font-semibold text-fuchsia-300">
                      ORIGINAL vs PATCHED DIFF ({diffData?.changed_byte_count ?? 0} bytes)
                    </div>
                    {!diffData || diffData.diffs.length === 0 ? (
                      <div className="text-zinc-500">Binary matches original bytes 100%.</div>
                    ) : (
                      diffData.diffs.map((d, idx) => (
                        <div
                          key={idx}
                          className="mb-1 flex justify-between rounded border border-zinc-800 bg-zinc-950 px-2 py-1 text-[11px]"
                        >
                          <span className="text-zinc-500">{d.offset_hex}</span>
                          <span>
                            <span className="text-red-300">{d.original}</span> →{' '}
                            <span className="text-emerald-300">{d.patched}</span>
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )
            ) : (
              <GraphCanvas
                mode={centerTab === 'callgraph' ? 'callgraph' : 'cfg'}
                cfg={cfg}
                callGraph={callGraph}
                executedAddrs={executedAddrs}
                activePcHex={activeStepObj?.pc_hex ?? null}
                onSelectFunction={handleSelectGraphFunction}
                onSelectInstruction={handleSelectInstruction}
              />
            )}
          </div>
        </main>

        {/* Right Sidebar: Keystone Live Patcher & Xrefs */}
        <aside className="flex w-80 shrink-0 flex-col overflow-y-auto border-l border-zinc-800 bg-zinc-900/50 p-3">
          <div className="mb-3 flex items-center gap-2 text-xs font-semibold text-zinc-200">
            <Wrench className="h-4 w-4 text-fuchsia-400" />
            Keystone Live Patcher
          </div>

          {patchAddr === null ? (
            <p className="rounded-lg border border-zinc-800 bg-zinc-950/60 p-3 text-xs text-zinc-400">
              Click any instruction in the CFG or Synced Code view to assemble a live byte patch and
              verify it in Unicorn.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono">
                <div className="text-[11px] text-zinc-500">
                  Target @ {`0x${patchAddr.toString(16)}`}
                </div>
                <div className="mt-1 text-sky-300">{patchOrigText}</div>
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between text-[11px] text-zinc-400">
                  <span>Replacement Assembly ({overview.arch})</span>
                </div>
                <input
                  value={patchAsm}
                  onChange={(e) => handlePreviewPatch(e.target.value)}
                  className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 focus:border-fuchsia-400 focus:outline-none"
                  placeholder="nop"
                />
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {patchPresets.map((preset) => (
                    <button
                      key={preset}
                      onClick={() => handlePreviewPatch(preset)}
                      className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-300 hover:border-fuchsia-400"
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="mb-1 block text-[11px] text-zinc-400">Note</label>
                <input
                  value={patchNote}
                  onChange={(e) => setPatchNote(e.target.value)}
                  className="w-full rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 focus:border-fuchsia-400 focus:outline-none"
                />
              </div>

              {patchPreview && (
                <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px]">
                  <div className="text-zinc-400">
                    Orig ({patchPreview.original_size}B):{' '}
                    <span className="text-red-300">{patchPreview.original_bytes_hex}</span>
                  </div>
                  <div className="mt-1 text-zinc-400">
                    New ({patchPreview.assembled_size}B + {patchPreview.nop_pad_bytes} NOP):{' '}
                    <span className="text-emerald-300">{patchPreview.padded_bytes_hex}</span>
                  </div>
                  {patchPreview.warning && (
                    <div className="mt-1.5 text-amber-300">{patchPreview.warning}</div>
                  )}
                </div>
              )}

              <button
                onClick={() => void handleApplyPatch()}
                disabled={!patchPreview?.valid || !patchAsm.trim() || applyingPatch}
                className="w-full rounded-lg bg-fuchsia-500 px-3 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-fuchsia-400 disabled:opacity-40"
              >
                {applyingPatch ? 'Applying & Verifying...' : 'Apply Patch & Verify in Unicorn'}
              </button>
            </div>
          )}

          {/* Function Xrefs Summary */}
          {cfg && (
            <div className="mt-6 border-t border-zinc-800 pt-3 text-xs">
              <div className="mb-2 font-semibold text-zinc-300">Function Xrefs</div>
              <div className="space-y-1.5 font-mono text-[11px]">
                <div className="text-zinc-400">
                  Callers: {cfg.function.callers.length ? cfg.function.callers.join(', ') : 'none'}
                </div>
                <div className="text-zinc-400">
                  Callees: {cfg.function.callees.length ? cfg.function.callees.join(', ') : 'none'}
                </div>
              </div>
            </div>
          )}
        </aside>
      </div>

      {/* Bottom Dock: Unicorn Micro-Emulator & Time-Travel Scrubber */}
      <section className="flex min-h-56 max-h-72 shrink-0 flex-col border-t border-zinc-800 bg-zinc-900/80">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-4 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
              <History className="h-4 w-4" /> Unicorn 2 Micro-Emulator &amp; Time-Travel
            </span>
            <label className="flex items-center gap-1 font-mono text-xs text-zinc-400">
              {primaryArgNames[0]}=
              <input
                value={bufInput ? 'ptr(buf)' : arg1Input}
                disabled={Boolean(bufInput)}
                onChange={(e) => setArg1Input(e.target.value)}
                className="w-20 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-zinc-100 disabled:opacity-50"
              />
            </label>
            <label className="flex items-center gap-1 font-mono text-xs text-zinc-400">
              {primaryArgNames[1]}=
              <input
                value={bufInput ? String(new TextEncoder().encode(bufInput).length) : arg2Input}
                disabled={Boolean(bufInput)}
                onChange={(e) => setArg2Input(e.target.value)}
                className="w-16 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-zinc-100 disabled:opacity-50"
              />
            </label>
            <label
              className="flex items-center gap-1 font-mono text-xs text-zinc-400"
              title="Optional UTF-8 buffer pointer passed in primary arg (auto-sets length in second arg)"
            >
              buf=
              <input
                value={bufInput}
                onChange={(e) => setBufInput(e.target.value)}
                placeholder="optional str"
                className="w-24 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-zinc-100"
              />
            </label>
            <button
              onClick={() => void handleRunEmulate()}
              disabled={!cfg || emulating || solving}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-40"
            >
              <Play className="h-3.5 w-3.5" />{' '}
              {emulating ? 'Running...' : cfg ? `Emulate ${cfg.function.name}` : 'Emulate'}
            </button>
            <button
              onClick={() => void handleAutoSolve()}
              disabled={!cfg || emulating || solving}
              className="inline-flex items-center gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-500/25 disabled:opacity-40"
              title="Deterministically extract constants & solve input in Unicorn 2"
            >
              <Sparkles className="h-3.5 w-3.5" /> {solving ? 'Solving...' : 'Auto-Solve'}
            </button>
            <label className="flex items-center gap-1 font-mono text-xs text-zinc-400" title="Optional target return value for Z3 SMT solver (e.g. 0x44 or 1)">
              ret=
              <input
                value={z3TargetRet}
                onChange={(e) => setZ3TargetRet(e.target.value)}
                placeholder="any!=0"
                className="w-16 rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-zinc-100"
              />
            </label>
            <button
              onClick={() => void handleSymbolicSolve()}
              disabled={!cfg || emulating || solving}
              className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/15 px-2.5 py-1 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
              title="Solve algebraic & branch path constraints mathematically via Z3 SMT Solver"
            >
              <Sigma className="h-3.5 w-3.5" /> Z3 Symbolic
            </button>
            {solveBanner && (
              <span className="rounded bg-amber-500/20 px-2 py-0.5 font-mono text-[11px] text-amber-200">
                {solveBanner}
              </span>
            )}
          </div>

          {emulation && (
            <div className="flex items-center gap-2 font-mono text-xs">
              <span
                className={`rounded px-2 py-0.5 ${
                  emulation.exit_reason === 'error' || emulation.exit_reason === 'timeout'
                    ? 'bg-red-500/20 text-red-300'
                    : emulation.exit_reason === 'interrupt' ||
                        emulation.exit_reason === 'max_instructions'
                      ? 'bg-amber-500/20 text-amber-300'
                      : 'bg-emerald-500/15 text-emerald-300'
                }`}
              >
                {emulation.exit_reason} · {emulation.steps_executed} steps
              </span>
              <button
                disabled={traceLen === 0}
                onClick={() => {
                  if (traceLen === 0) return;
                  if (traceStep >= traceLen - 1) setTraceStep(0);
                  setIsPlaying((p) => !p);
                }}
                className="rounded border border-zinc-700 p-1 text-amber-300 hover:bg-zinc-800 disabled:opacity-40"
                title={isPlaying ? 'Pause' : 'Play Time-Travel Trace'}
              >
                {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              </button>
              <button
                disabled={traceLen === 0}
                onClick={() => {
                  setIsPlaying(false);
                  setTraceStep((s) => Math.max(0, s - 1));
                }}
                className="rounded border border-zinc-700 p-1 hover:bg-zinc-800 disabled:opacity-40"
              >
                <StepBack className="h-3.5 w-3.5" />
              </button>
              <input
                type="range"
                disabled={traceLen === 0}
                min={0}
                max={Math.max(0, traceLen - 1)}
                value={traceLen === 0 ? 0 : Math.min(traceStep, traceLen - 1)}
                onChange={(e) => {
                  setIsPlaying(false);
                  setTraceStep(Number(e.target.value));
                }}
                className="w-36 accent-amber-400 disabled:opacity-40"
              />
              <button
                disabled={traceLen === 0}
                onClick={() => {
                  setIsPlaying(false);
                  setTraceStep((s) => Math.min(Math.max(0, traceLen - 1), s + 1));
                }}
                className="rounded border border-zinc-700 p-1 hover:bg-zinc-800 disabled:opacity-40"
              >
                <StepForward className="h-3.5 w-3.5" />
              </button>
              <span className="w-16 text-right text-amber-300">
                {traceLen === 0 ? '0/0' : `${Math.min(traceStep, traceLen - 1) + 1}/${traceLen}`}
              </span>
            </div>
          )}
        </div>

        <div className="grid flex-1 grid-cols-2 gap-4 overflow-y-auto p-3 font-mono text-xs">
          {!emulation ? (
            <div className="col-span-2 flex items-center justify-center text-zinc-500">
              Click &quot;Emulate&quot; to run the selected function in Unicorn 2 and scrub backward/forward through CPU state.
            </div>
          ) : (
            <>
              <div className="min-w-0">
                {emulation.error && (
                  <div className="mb-2 rounded border border-red-500/40 bg-red-500/10 px-2 py-1 text-[11px] text-red-300">
                    {emulation.error}
                  </div>
                )}
                <div className="mb-1.5 text-[11px] font-semibold text-zinc-400">
                  CPU REGISTERS{' '}
                  {traceLen > 0 ? `@ STEP ${Math.min(traceStep, traceLen - 1) + 1}` : '(NO STEPS)'}{' '}
                  {activeStepObj && (
                    <span className="text-amber-300">
                      ({activeStepObj.pc_hex}: {activeStepObj.mnemonic} {activeStepObj.op_str})
                    </span>
                  )}
                </div>
                <div className="grid grid-cols-3 gap-1.5">
                  {Object.entries(stepRegs).map(([k, v]) => (
                    <div
                      key={k}
                      className={`min-w-0 truncate rounded border px-2 py-1 ${
                        changedRegs.has(k)
                          ? 'border-amber-500/60 bg-amber-500/15 text-amber-200'
                          : 'border-zinc-800 bg-zinc-950/70 text-zinc-300'
                      }`}
                    >
                      <span className="text-zinc-500">{k.toUpperCase()}: </span>
                      <span>{v}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="min-w-0">
                <div className="mb-1.5 text-[11px] font-semibold text-zinc-400">
                  STDOUT, SYSCALLS, Z3 CONSTRAINTS &amp; MEMORY WRITES
                </div>
                <div className="space-y-1.5 rounded border border-zinc-800 bg-zinc-950/70 p-2 text-[11px]">
                  {emulation.stdout && (
                    <div className="rounded border border-lime-500/40 bg-lime-500/10 p-1.5 text-lime-200">
                      <div className="mb-0.5 flex items-center gap-1 font-semibold text-lime-300">
                        <Terminal className="h-3 w-3" /> STDOUT
                        {typeof emulation.exit_code === 'number' && ` (exit ${emulation.exit_code})`}
                      </div>
                      <pre className="whitespace-pre-wrap">{emulation.stdout}</pre>
                    </div>
                  )}
                  {emulation.syscalls && emulation.syscalls.length > 0 && (
                    <div className="rounded border border-sky-500/30 bg-sky-500/10 p-1.5 text-sky-200">
                      <div className="mb-0.5 font-semibold text-sky-300">
                        SYSCALL TRACE ({emulation.syscalls.length})
                      </div>
                      {emulation.syscalls.map((sc, i) => (
                        <div key={i}>
                          #{sc.number} {sc.name}({sc.detail}) → {sc.return_value}
                        </div>
                      ))}
                    </div>
                  )}
                  {z3Constraints.length > 0 && (
                    <div className="rounded border border-cyan-500/30 bg-cyan-500/10 p-1.5 text-cyan-200">
                      <div className="mb-0.5 font-semibold text-cyan-300">Z3 SMT CONSTRAINTS</div>
                      {z3Constraints.map((c, i) => (
                        <div key={i} className="break-all">
                          • {c}
                        </div>
                      ))}
                    </div>
                  )}
                  {emulation.buffer_snapshots && Object.keys(emulation.buffer_snapshots).length > 0 && (
                    <div className="rounded border border-emerald-500/30 bg-emerald-500/10 p-1.5 text-emerald-200">
                      {Object.entries(emulation.buffer_snapshots).map(([reg, snap]) => (
                        <div key={reg} className="break-all">
                          PTR[{reg.toUpperCase()} @ {snap.addr_hex}] = &quot;{snap.ascii}&quot; ({snap.hex})
                        </div>
                      ))}
                    </div>
                  )}
                  {activeStepObj?.mem_writes.length ? (
                    activeStepObj.mem_writes.map((mw, idx) => (
                      <div key={idx} className="text-sky-300">
                        MEM[{mw.addr_hex}] ({mw.size}B): {mw.old_hex || '00'} → {mw.new_hex}
                      </div>
                    ))
                  ) : (
                    !emulation.stdout &&
                    !emulation.syscalls?.length &&
                    !z3Constraints.length && (
                      <span className="text-zinc-500">No memory writes on this instruction.</span>
                    )
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
