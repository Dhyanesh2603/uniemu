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
  SolveResponse,
  SymbolicSolveResponse,
  UnpackResponse,
} from '../types';

export interface EmulatePayload {
  start_addr: number;
  registers: Record<string, number>;
  memory_inputs?: { register: string; utf8?: string; hex_bytes?: string }[];
  stdin_utf8?: string;
  enable_syscalls?: boolean;
  max_instructions?: number;
  use_patched?: boolean;
}

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const text = await res.text();
      if (text) {
        try {
          const parsed = JSON.parse(text) as { detail?: string | { msg?: string }[] };
          if (typeof parsed.detail === 'string') {
            message = parsed.detail;
          } else if (Array.isArray(parsed.detail) && parsed.detail[0]?.msg) {
            message = parsed.detail.map((d) => d.msg).filter(Boolean).join('; ');
          } else {
            message = text;
          }
        } catch {
          message = text;
        }
      }
    } catch {
      // ignore body read error
    }
    throw new Error(message);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  uploadBinary(file: File): Promise<BinaryOverview> {
    const form = new FormData();
    form.append('file', file);
    return jsonFetch<BinaryOverview>('/api/binaries/upload', {
      method: 'POST',
      body: form,
    });
  },

  loadDemo(name = 'crackme_x64.elf'): Promise<BinaryOverview> {
    return jsonFetch<BinaryOverview>(`/api/binaries/demo?name=${encodeURIComponent(name)}`, {
      method: 'POST',
    });
  },

  getOverview(id: string): Promise<BinaryOverview> {
    return jsonFetch<BinaryOverview>(`/api/binaries/${id}/overview`);
  },

  getFunctions(id: string): Promise<FunctionSummary[]> {
    return jsonFetch<FunctionSummary[]>(`/api/binaries/${id}/functions`);
  },

  getFunctionCFG(id: string, addrHex: string): Promise<FunctionCFGResponse> {
    return jsonFetch<FunctionCFGResponse>(`/api/binaries/${id}/functions/${addrHex}/cfg`);
  },

  getPseudocode(
    id: string,
    addrHex: string
  ): Promise<{ binary_id: string; function_name: string; lines: PseudocodeLine[] }> {
    return jsonFetch(`/api/binaries/${id}/functions/${addrHex}/pseudocode`);
  },

  getCallGraph(id: string): Promise<CallGraphResponse> {
    return jsonFetch<CallGraphResponse>(`/api/binaries/${id}/callgraph`);
  },

  getHexDump(id: string, offset = 0, length = 512): Promise<HexDumpResponse> {
    return jsonFetch<HexDumpResponse>(
      `/api/binaries/${id}/hex?offset=${offset}&length=${length}`
    );
  },

  getDiff(id: string): Promise<BinaryDiffResponse> {
    return jsonFetch<BinaryDiffResponse>(`/api/binaries/${id}/diff`);
  },

  emulate(id: string, payload: EmulatePayload): Promise<EmulateResponse> {
    return jsonFetch<EmulateResponse>(`/api/binaries/${id}/emulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  listPatches(id: string): Promise<PatchRecord[]> {
    return jsonFetch<PatchRecord[]>(`/api/binaries/${id}/patches`);
  },

  previewPatch(id: string, addr: number, asm: string): Promise<PatchPreviewResponse> {
    return jsonFetch<PatchPreviewResponse>(`/api/binaries/${id}/patch/preview`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ addr, asm }),
    });
  },

  applyPatch(
    id: string,
    payload: {
      addr: number;
      asm: string;
      note?: string;
      verify_emulate?: EmulatePayload;
    }
  ): Promise<{ patch: PatchRecord; emulation?: EmulateResponse | null }> {
    return jsonFetch(`/api/binaries/${id}/patch/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  deletePatch(id: string, patchId: number): Promise<{ status: string; patch_id: string }> {
    return jsonFetch(`/api/binaries/${id}/patches/${patchId}`, { method: 'DELETE' });
  },

  exportUrl(id: string): string {
    return `/api/binaries/${id}/export`;
  },

  reportUrl(id: string): string {
    return `/api/binaries/${id}/report`;
  },

  getArtifacts(id: string): Promise<ArtifactsResponse> {
    return jsonFetch<ArtifactsResponse>(`/api/binaries/${id}/artifacts`);
  },

  autoSolve(id: string, startAddr: number, targetReturn?: number): Promise<SolveResponse> {
    const q = new URLSearchParams({ start_addr: String(startAddr) });
    if (targetReturn !== undefined) q.set('target_return', String(targetReturn));
    return jsonFetch<SolveResponse>(`/api/binaries/${id}/solve?${q.toString()}`, {
      method: 'POST',
    });
  },

  listBinaries(): Promise<BinaryListEntry[]> {
    return jsonFetch<BinaryListEntry[]>('/api/binaries');
  },

  carveEmbedded(id: string, offset: number): Promise<BinaryOverview> {
    return jsonFetch<BinaryOverview>(`/api/binaries/${id}/carve?offset=${offset}`, {
      method: 'POST',
    });
  },

  extractApkLib(id: string, entry: string): Promise<BinaryOverview> {
    return jsonFetch<BinaryOverview>(
      `/api/binaries/${id}/extract-apk-lib?entry=${encodeURIComponent(entry)}`,
      { method: 'POST' }
    );
  },

  compareBinaries(baseId: string, targetId: string): Promise<CompareResponse> {
    return jsonFetch<CompareResponse>(
      `/api/binaries/compare?base_id=${encodeURIComponent(baseId)}&target_id=${encodeURIComponent(targetId)}`,
      { method: 'POST' }
    );
  },

  symbolicSolve(
    id: string,
    startAddr: number,
    targetReturn?: number
  ): Promise<SymbolicSolveResponse> {
    const q = new URLSearchParams({ start_addr: `0x${startAddr.toString(16)}` });
    if (targetReturn !== undefined) q.set('target_return', String(targetReturn));
    return jsonFetch<SymbolicSolveResponse>(`/api/binaries/${id}/symbolic-solve?${q.toString()}`, {
      method: 'POST',
    });
  },

  unpackOep(id: string): Promise<UnpackResponse> {
    return jsonFetch<UnpackResponse>(`/api/binaries/${id}/unpack`, { method: 'POST' });
  },

  runGbaFrame(id: string): Promise<GbaFrameResponse> {
    return jsonFetch<GbaFrameResponse>(`/api/binaries/${id}/gba/run`, { method: 'POST' });
  },
};
