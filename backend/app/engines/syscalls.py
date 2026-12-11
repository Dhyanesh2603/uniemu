"""Deterministic Virtual Linux Syscall Sandbox for Unicorn Engine 2 (Zero-AI).

Intercepts `syscall` (x86_64), `int 0x80` (x86), and `svc #0` (ARM64) safely
inside Unicorn virtual memory—emulating read, write, exit/exit_group, getpid,
and brk without ever touching the host OS.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from unicorn import Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X8,
)
from unicorn.x86_const import (
    UC_X86_REG_EAX,
    UC_X86_REG_EBX,
    UC_X86_REG_ECX,
    UC_X86_REG_EDX,
    UC_X86_REG_RAX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
)

# Syscall numbers per Linux ABI
X64_SYSCALLS = {0: "read", 1: "write", 12: "brk", 39: "getpid", 60: "exit", 231: "exit_group"}
X86_SYSCALLS = {1: "exit", 3: "read", 4: "write", 20: "getpid", 45: "brk", 252: "exit_group"}
ARM64_SYSCALLS = {63: "read", 64: "write", 93: "exit", 94: "exit_group", 172: "getpid", 214: "brk"}


@dataclass
class SyscallState:
    arch: str
    stdin_bytes: bytes = b""
    stdin_cursor: int = 0
    brk_cursor: int = 0x50000000
    stdout_chunks: list[bytes] = field(default_factory=list)
    stderr_chunks: list[bytes] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    exited: bool = False
    exit_code: int | None = None

    @property
    def stdout_text(self) -> str:
        return b"".join(self.stdout_chunks).decode("utf-8", errors="replace")

    @property
    def stderr_text(self) -> str:
        return b"".join(self.stderr_chunks).decode("utf-8", errors="replace")


def handle_syscall(uc: Uc, state: SyscallState, step: int) -> bool:
    """Handle a Linux syscall in-place. Returns True if handled cleanly."""
    if state.arch == "x86_64":
        num = uc.reg_read(UC_X86_REG_RAX)
        a0 = uc.reg_read(UC_X86_REG_RDI)
        a1 = uc.reg_read(UC_X86_REG_RSI)
        a2 = uc.reg_read(UC_X86_REG_RDX)
        ret_reg = UC_X86_REG_RAX
        name = X64_SYSCALLS.get(num, f"sys_{num}")
    elif state.arch == "x86":
        num = uc.reg_read(UC_X86_REG_EAX)
        a0 = uc.reg_read(UC_X86_REG_EBX)
        a1 = uc.reg_read(UC_X86_REG_ECX)
        a2 = uc.reg_read(UC_X86_REG_EDX)
        ret_reg = UC_X86_REG_EAX
        name = X86_SYSCALLS.get(num, f"sys_{num}")
    elif state.arch == "arm64":
        num = uc.reg_read(UC_ARM64_REG_X8)
        a0 = uc.reg_read(UC_ARM64_REG_X0)
        a1 = uc.reg_read(UC_ARM64_REG_X1)
        a2 = uc.reg_read(UC_ARM64_REG_X2)
        ret_reg = UC_ARM64_REG_X0
        name = ARM64_SYSCALLS.get(num, f"sys_{num}")
    else:
        return False

    ret_val = 0
    detail = ""

    if name == "write":
        fd = int(a0)
        count = min(int(a2), 4096)
        try:
            data = bytes(uc.mem_read(a1, count))
        except Exception:
            data = b""
            ret_val = -14 & 0xFFFFFFFFFFFFFFFF  # -EFAULT
        else:
            if fd == 1:
                state.stdout_chunks.append(data)
            elif fd == 2:
                state.stderr_chunks.append(data)
            ret_val = len(data)
            detail = f'fd={fd}, text="{data.decode("utf-8", errors="replace")[:80]}"'
        uc.reg_write(ret_reg, ret_val)

    elif name == "read":
        fd = int(a0)
        count = min(int(a2), 4096)
        if fd == 0:
            chunk = state.stdin_bytes[state.stdin_cursor : state.stdin_cursor + count]
            state.stdin_cursor += len(chunk)
            try:
                if chunk:
                    uc.mem_write(a1, chunk)
                ret_val = len(chunk)
                detail = f'fd=0, read={len(chunk)}B'
            except Exception:
                ret_val = -14 & 0xFFFFFFFFFFFFFFFF
        else:
            ret_val = 0
            detail = f"fd={fd}, eof"
        uc.reg_write(ret_reg, ret_val)

    elif name in ("exit", "exit_group"):
        state.exited = True
        state.exit_code = int(a0) & 0xFF
        detail = f"code={state.exit_code}"
        state.events.append(
            {
                "step": step,
                "number": int(num),
                "name": name,
                "args": [hex(a0), hex(a1), hex(a2)],
                "return_value": hex(0),
                "detail": detail,
            }
        )
        uc.emu_stop()
        return True

    elif name == "getpid":
        ret_val = 1337
        detail = "pid=1337"
        uc.reg_write(ret_reg, ret_val)

    elif name == "brk":
        if a0 and a0 > state.brk_cursor:
            state.brk_cursor = int(a0)
        ret_val = state.brk_cursor
        detail = f"brk={hex(ret_val)}"
        uc.reg_write(ret_reg, ret_val)

    else:
        # Unknown syscall: stub cleanly with -ENOSYS (-38) and log
        ret_val = (-38) & 0xFFFFFFFFFFFFFFFF
        detail = "stubbed (-ENOSYS)"
        uc.reg_write(ret_reg, ret_val)

    if len(state.events) < 200:
        state.events.append(
            {
                "step": step,
                "number": int(num),
                "name": name,
                "args": [hex(a0), hex(a1), hex(a2)],
                "return_value": hex(ret_val),
                "detail": detail,
            }
        )
    return True
