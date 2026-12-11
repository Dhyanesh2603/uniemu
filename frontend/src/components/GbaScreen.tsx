import { useEffect, useRef } from 'react';
import { Gamepad2, Play } from 'lucide-react';
import type { GbaFrameResponse } from '../types';

interface GbaScreenProps {
  frame: GbaFrameResponse | null;
  running: boolean;
  onRunFrame: () => void;
}

export function GbaScreen({ frame, running, onRunFrame }: GbaScreenProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!frame || !frame.rgba_base64 || !canvasRef.current) return;
    const canvas = canvasRef.current;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const rawStr = atob(frame.rgba_base64);
    const pixels = new Uint8ClampedArray(rawStr.length);
    for (let i = 0; i < rawStr.length; i++) {
      pixels[i] = rawStr.charCodeAt(i);
    }
    const imageData = new ImageData(pixels, frame.width, frame.height);
    ctx.putImageData(imageData, 0, 0);
  }, [frame]);

  return (
    <div className="flex h-full flex-col overflow-auto bg-zinc-950 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-violet-300">
          <Gamepad2 className="h-4 w-4" />
          Game Boy Advance (ARM7TDMI · Mode 3 240×160 RGB555 VRAM)
        </div>
        <button
          onClick={onRunFrame}
          disabled={running}
          className="inline-flex items-center gap-1.5 rounded-md bg-violet-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-violet-400 disabled:opacity-40"
        >
          <Play className="h-3.5 w-3.5" /> {running ? 'Emulating ARM32...' : 'Run GBA Frame'}
        </button>
      </div>

      <div className="grid flex-1 grid-cols-1 gap-4 xl:grid-cols-[420px_1fr]">
        <div className="flex flex-col items-center justify-center rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <canvas
            ref={canvasRef}
            width={240}
            height={160}
            className="w-full max-w-[400px] rounded-lg border-2 border-zinc-700 bg-black shadow-2xl"
            style={{ imageRendering: 'pixelated' }}
          />
          {frame ? (
            <div className="mt-3 flex flex-wrap gap-2 font-mono text-[11px] text-zinc-300">
              <span className="rounded bg-violet-500/20 px-2 py-0.5 text-violet-200">
                DISPCNT {frame.dispcnt_hex} (Mode {frame.video_mode})
              </span>
              <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                {frame.non_black_pixels.toLocaleString()} lit px
              </span>
              <span className="rounded bg-zinc-800 px-2 py-0.5">
                {frame.steps_executed.toLocaleString()} ARM32 steps
              </span>
            </div>
          ) : (
            <p className="mt-3 text-xs text-zinc-500">
              Click &quot;Run GBA Frame&quot; to execute the ARM32 ROM in Unicorn and render VRAM (0x06000000).
            </p>
          )}
        </div>

        <div className="space-y-4 font-mono text-xs">
          <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-3">
            <div className="mb-2 text-[11px] font-semibold text-violet-300">
              GBA HARDWARE MEMORY MAP
            </div>
            {(
              frame?.memory_map ?? [
                { region: 'EWRAM', start: '0x02000000', size: '256 KB' },
                { region: 'IWRAM', start: '0x03000000', size: '32 KB' },
                { region: 'I/O Registers', start: '0x04000000', size: '4 KB' },
                { region: 'VRAM (Mode 3 Framebuffer)', start: '0x06000000', size: '96 KB' },
                { region: 'Game Pak ROM', start: '0x08000000', size: 'ROM' },
              ]
            ).map((m) => (
              <div
                key={m.region}
                className="flex justify-between border-b border-zinc-800/70 py-1 text-[11px]"
              >
                <span className="text-zinc-300">{m.region}</span>
                <span className="text-zinc-400">
                  {m.start} ({m.size})
                </span>
              </div>
            ))}
          </div>

          {frame && (
            <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="mb-2 text-[11px] font-semibold text-emerald-300">
                ARM7TDMI REGISTERS
              </div>
              <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                {Object.entries(frame.registers).map(([k, v]) => (
                  <div key={k} className="rounded border border-zinc-800 bg-zinc-950 px-2 py-1">
                    <span className="text-zinc-500">{k.toUpperCase()}: </span>
                    <span className="text-zinc-200">{v}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
