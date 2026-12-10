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
  HexDumpResponse,
  PatchPreviewResponse,
  PatchRecord,
  PseudocodeLine,
  SolveResponse,
} from '../types';

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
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

  getPseudocode(
    id: string,
    addrHex: string
  ): Promise<{ binary_id: string; function_name: string; lines: PseudocodeLine[] }> {
    return jsonFetch(`/api/binaries/${id}/functions/${addrHex}/pseudocode`);
  },

  getHexDump(id: string, offset = 0, length = 512): Promise<HexDumpResponse> {
    return jsonFetch<HexDumpResponse>(
      `/api/binaries/${id}/hex?offset=${offset}&length=${length}`
    );
  },

  getDiff(id: string): Promise<BinaryDiffResponse> {
    return jsonFetch<BinaryDiffResponse>(`/api/binaries/${id}/diff`);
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

  getCallGraph(id: string): Promise<CallGraphResponse> {
    return jsonFetch<CallGraphResponse>(`/api/binaries/${id}/callgraph`);
  },

  emulate(
    id: string,
    payload: {
      start_addr: number;
      registers: Record<string, number>;
      memory_inputs?: { register: string; utf8?: string; hex_bytes?: string }[];
      max_instructions?: number;
      use_patched?: boolean;
    }
  ): Promise<EmulateResponse> {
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
      verify_emulate?: { start_addr: number; registers: Record<string, number> };
    }
  ): Promise<{ patch: PatchRecord; emulation?: EmulateResponse | null }> {
    return jsonFetch(`/api/binaries/${id}/patch/apply`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  deletePatch(id: string, patchId: number): Promise<void> {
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
};
