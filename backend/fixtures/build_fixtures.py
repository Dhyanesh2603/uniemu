"""Deterministic golden binary fixture builder (ELF64 x86_64, PE64 x86_64, ELF64 ARM64).

Assembles real machine code via Keystone and packages spec-compliant binaries
with zero external compiler dependencies.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from keystone import (
    KS_ARCH_ARM64,
    KS_ARCH_X86,
    KS_MODE_64,
    KS_MODE_LITTLE_ENDIAN,
    Ks,
)

TEXT_VADDR = 0x401000
RODATA_VADDR = 0x402000


def assemble(code: str, addr: int, arch: str = "x86_64") -> bytes:
    if arch == "arm64":
        ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    else:
        ks = Ks(KS_ARCH_X86, KS_MODE_64)
    encoding, _ = ks.asm(code, addr=addr)
    if not encoding:
        raise RuntimeError(f"Failed to assemble ({arch}):\n{code}")
    return bytes(encoding)


def _pack_elf64(
    machine: int,
    entry_addr: int,
    text_data: bytes,
    rodata_data: bytes,
    symbols: list[tuple[str, int, int]],
) -> bytes:
    shstr_names = [b"", b".text", b".rodata", b".symtab", b".strtab", b".shstrtab"]
    shstr_offsets: dict[bytes, int] = {}
    shstrtab = bytearray()
    for name in shstr_names:
        shstr_offsets[name] = len(shstrtab)
        shstrtab.extend(name + b"\x00")

    strtab = bytearray(b"\x00")
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for name, addr, size in symbols:
        off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        symtab.extend(struct.pack("<IBBHQQ", off, 0x12, 0, 1, addr, size))

    text_off = 0x1000
    rodata_off = 0x2000
    symtab_off = 0x2200
    strtab_off = 0x2300
    shstrtab_off = 0x2400
    shdr_off = 0x2500

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, machine, 1, entry_addr, 64, shdr_off, 0, 64, 56, 2, 64, 6, 5
    )
    phdr_text = struct.pack(
        "<IIQQQQQQ", 1, 5, text_off, TEXT_VADDR, TEXT_VADDR, len(text_data), len(text_data), 0x1000
    )
    phdr_rodata = struct.pack(
        "<IIQQQQQQ", 1, 4, rodata_off, RODATA_VADDR, RODATA_VADDR, len(rodata_data), len(rodata_data), 0x1000
    )

    shdrs = bytearray()
    shdrs.extend(struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_offsets[b".text"], 1, 0x6, TEXT_VADDR, text_off, len(text_data), 0, 0, 16, 0))
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_offsets[b".rodata"], 1, 0x2, RODATA_VADDR, rodata_off, len(rodata_data), 0, 0, 1, 0))
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_offsets[b".symtab"], 2, 0, 0, symtab_off, len(symtab), 4, 1, 8, 24))
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_offsets[b".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0))
    shdrs.extend(struct.pack("<IIQQQQIIQQ", shstr_offsets[b".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0))

    image = bytearray(shdr_off + len(shdrs))
    image[0 : len(ehdr)] = ehdr
    image[64 : 120] = phdr_text
    image[120 : 176] = phdr_rodata
    image[text_off : text_off + len(text_data)] = text_data
    image[rodata_off : rodata_off + len(rodata_data)] = rodata_data
    image[symtab_off : symtab_off + len(symtab)] = symtab
    image[strtab_off : strtab_off + len(strtab)] = strtab
    image[shstrtab_off : shstrtab_off + len(shstrtab)] = shstrtab
    image[shdr_off : shdr_off + len(shdrs)] = shdrs
    return bytes(image)


def build_crackme_elf(output_path: Path) -> Path:
    """Build a valid x86_64 ELF64 binary with 3 real functions + strings."""
    main_addr = TEXT_VADDR + 0x00
    check_addr = TEXT_VADDR + 0x40
    checksum_addr = TEXT_VADDR + 0x80
    decrypt_addr = TEXT_VADDR + 0xC0

    main_bytes = assemble(
        f"""
        push rbp
        mov rbp, rsp
        call {check_addr}
        test rax, rax
        je .denied
        mov eax, 0x1337
        jmp .done
    .denied:
        mov rdi, 5
        call {checksum_addr}
        xor eax, eax
    .done:
        pop rbp
        ret
        """,
        main_addr,
    )
    check_bytes = assemble(
        """
        push rbp
        mov rbp, rsp
        cmp rdi, 0x2a
        jne .fail
        mov eax, 1
        pop rbp
        ret
    .fail:
        xor eax, eax
        pop rbp
        ret
        """,
        check_addr,
    )
    checksum_bytes = assemble(
        """
        push rbp
        mov rbp, rsp
        xor eax, eax
        mov rcx, rdi
    .loop:
        test rcx, rcx
        je .exit
        add rax, rcx
        xor rax, 0x5a
        dec rcx
        jmp .loop
    .exit:
        pop rbp
        ret
        """,
        checksum_addr,
    )

    # 4. xor_decrypt_buf(rdi=buf_ptr, rsi=len): in-place XOR buffer with 0x20 (toggles ASCII case)
    decrypt_bytes = assemble(
        """
        push rbp
        mov rbp, rsp
        xor rcx, rcx
    .dloop:
        cmp rcx, rsi
        jge .ddone
        mov al, byte ptr [rdi + rcx]
        xor al, 0x20
        mov byte ptr [rdi + rcx], al
        inc rcx
        jmp .dloop
    .ddone:
        mov rax, rcx
        pop rbp
        ret
        """,
        decrypt_addr,
    )

    text_buf = bytearray(b"\x90" * 0x140)
    text_buf[0x00 : len(main_bytes)] = main_bytes
    text_buf[0x40 : 0x40 + len(check_bytes)] = check_bytes
    text_buf[0x80 : 0x80 + len(checksum_bytes)] = checksum_bytes
    text_buf[0xC0 : 0xC0 + len(decrypt_bytes)] = decrypt_bytes

    rodata_data = (
        b"Universal Emulator Demo Crackme v1.0\x00"
        b"LICENSE_OK: Access Granted (0x1337)\x00"
        b"ACCESS_DENIED: Invalid License Key\x00"
        b"SECRET_HINT: Try key 0x2A (42)\x00"
    )

    raw = _pack_elf64(
        machine=62,  # EM_X86_64
        entry_addr=main_addr,
        text_data=bytes(text_buf),
        rodata_data=rodata_data,
        symbols=[
            ("main", main_addr, len(main_bytes)),
            ("check_license", check_addr, len(check_bytes)),
            ("xor_checksum", checksum_addr, len(checksum_bytes)),
            ("xor_decrypt_buf", decrypt_addr, len(decrypt_bytes)),
        ],
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw)
    return output_path


def build_arm64_elf(output_path: Path) -> Path:
    """Build a valid ARM64 (AArch64) ELF64 binary with 2 functions."""
    entry_addr = TEXT_VADDR + 0x00
    verify_addr = TEXT_VADDR + 0x40

    entry_bytes = assemble(
        """
        mov x1, #7
        add x0, x0, x1
        mov x2, #0x55
        eor x0, x0, x2
        ret
        """,
        entry_addr,
        arch="arm64",
    )
    verify_bytes = assemble(
        """
        cmp x0, #99
        b.ne .fail
        mov x0, #1
        ret
    .fail:
        mov x0, #0
        ret
        """,
        verify_addr,
        arch="arm64",
    )

    text_buf = bytearray(b"\x1f\x20\x03\xd5" * 0x40)  # ARM64 NOPs
    text_buf[0x00 : len(entry_bytes)] = entry_bytes
    text_buf[0x40 : 0x40 + len(verify_bytes)] = verify_bytes

    rodata_data = (
        b"ARM64 AArch64 Embedded Firmware Demo\x00"
        b"PIN_VERIFIED: Unlock Granted\x00"
        b"PIN_FAILED: Try x0=99\x00"
    )

    raw = _pack_elf64(
        machine=183,  # EM_AARCH64
        entry_addr=entry_addr,
        text_data=bytes(text_buf),
        rodata_data=rodata_data,
        symbols=[
            ("arm64_hash", entry_addr, len(entry_bytes)),
            ("verify_pin", verify_addr, len(verify_bytes)),
        ],
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw)
    return output_path


def build_vault_pe(output_path: Path) -> Path:
    """Build a minimal spec-compliant Windows x86_64 PE32+ executable."""
    image_base = 0x140000000
    text_rva = 0x1000
    rdata_rva = 0x2000
    entry_vaddr = image_base + text_rva

    code = assemble(
        """
        push rbp
        mov rbp, rsp
        cmp rcx, 0x7a69
        jne .locked
        mov eax, 0xcafe
        pop rbp
        ret
    .locked:
        mov eax, 0xdead
        pop rbp
        ret
        """,
        entry_vaddr,
    )
    text_sec = bytearray(0x200)
    text_sec[0 : len(code)] = code

    rdata_content = (
        b"Windows PE64 Vault Demo v1.0\x00"
        b"VAULT_UNLOCKED (0xCAFE)\x00"
        b"VAULT_LOCKED (0xDEAD) - Win64 fastcall uses rcx=31337 (0x7a69)\x00"
    )
    rdata_sec = bytearray(0x200)
    rdata_sec[0 : len(rdata_content)] = rdata_content

    # DOS Header (64 bytes, e_lfanew = 0x80)
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    # PE Signature + COFF File Header (24 bytes)
    pe_sig = b"PE\x00\x00"
    coff = struct.pack(
        "<HHIIIHH",
        0x8664,  # IMAGE_FILE_MACHINE_AMD64
        2,       # NumberOfSections
        0,       # TimeDateStamp
        0,       # PointerToSymbolTable
        0,       # NumberOfSymbols
        240,     # SizeOfOptionalHeader (PE32+)
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # PE32+ Optional Header (240 bytes)
    opt = bytearray(240)
    struct.pack_into(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        opt,
        0,
        0x020B,      # Magic PE32+
        14, 0,       # Linker version
        0x200,       # SizeOfCode
        0x200,       # SizeOfInitializedData
        0,           # SizeOfUninitializedData
        text_rva,    # AddressOfEntryPoint
        text_rva,    # BaseOfCode
        image_base,  # ImageBase
        0x1000,      # SectionAlignment
        0x200,       # FileAlignment
        6, 0,        # OS version
        0, 0,        # Image version
        6, 0,        # Subsystem version
        0,           # Win32VersionValue
        0x3000,      # SizeOfImage
        0x200,       # SizeOfHeaders
        0,           # CheckSum
        3,           # IMAGE_SUBSYSTEM_WINDOWS_CUI
        0x0140,      # DYNAMIC_BASE | NX_COMPAT
        0x100000, 0x1000, 0x100000, 0x1000,
        0,           # LoaderFlags
        16,          # NumberOfRvaAndSizes
    )

    # Section Headers (40 bytes each)
    sec_text_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00", 0x200, text_rva, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    sec_rdata_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00", 0x200, rdata_rva, 0x200, 0x400, 0, 0, 0, 0, 0x40000040
    )

    headers = dos + pe_sig + coff + opt + sec_text_hdr + sec_rdata_hdr
    padded_headers = headers + b"\x00" * (0x200 - len(headers))
    raw = bytes(padded_headers) + bytes(text_sec) + bytes(rdata_sec)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(raw)
    return output_path


def build_firmware_bin(output_path: Path, embedded_elf: Path) -> Path:
    """Build a realistic composite IoT firmware .bin containing U-Boot, ELF, PEM, and SquashFS."""
    buf = bytearray(0x400)
    # 0x000: U-Boot legacy uImage magic
    buf[0x00:0x04] = b"\x27\x05\x19\x56"
    buf[0x20:0x40] = b"UE-RouterOS v2.4 Firmware Image\x00"
    # 0x100: Embedded PEM certificate marker
    pem = b"-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n"
    buf[0x100 : 0x100 + len(pem)] = pem
    # 0x200: SquashFS LE marker
    buf[0x200:0x204] = b"hsqs"
    # 0x400: Embedded ELF64 executable
    buf.extend(embedded_elf.read_bytes())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(buf))
    return output_path


def build_gba_rom(output_path: Path) -> Path:
    """Build a minimal valid Game Boy Advance (.gba) ROM header + ARM entry."""
    rom = bytearray(0x400)
    # Entry branch instruction (ARM32 B +0xBE)
    rom[0x00:0x04] = b"\x2e\x00\x00\xea"
    # Game Title (12 bytes @ 0xA0)
    rom[0xA0:0xAC] = b"UE_GBA_DEMO\x00"
    # Game Code (4 bytes @ 0xAC) + Maker Code (2 bytes @ 0xB0)
    rom[0xAC:0xB0] = b"UEDE"
    rom[0xB0:0xB2] = b"01"
    # Fixed value 0x96 @ 0xB2
    rom[0xB2] = 0x96
    # Header complement checksum @ 0xBD
    chk = 0
    for i in range(0xA0, 0xBD):
        chk = (chk - rom[i]) & 0xFF
    rom[0xBD] = (chk - 0x19) & 0xFF
    rom[0x100:0x130] = b"Universal Emulator GBA ROM Test Cartridge v1.0\x00\x00"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(rom))
    return output_path


def build_sample_apk(output_path: Path, arm64_elf: Path) -> Path:
    """Build a valid Android APK (ZIP) containing AndroidManifest.xml, classes.dex, and an ARM64 .so."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<?xml version='1.0'?><manifest package='dev.ue.sample'/>")
        zf.writestr("classes.dex", b"dex\n039\x00" + b"\x00" * 104)
        zf.writestr("lib/arm64-v8a/libnative_check.so", arm64_elf.read_bytes())
    return output_path


def build_all_fixtures(fixtures_dir: Path | None = None) -> list[Path]:
    out_dir = fixtures_dir or Path(__file__).parent
    elf = build_crackme_elf(out_dir / "crackme_x64.elf")
    pe = build_vault_pe(out_dir / "vault_x64.exe")
    arm = build_arm64_elf(out_dir / "arm64_demo.elf")
    fw = build_firmware_bin(out_dir / "router_fw.bin", elf)
    gba = build_gba_rom(out_dir / "demo_rom.gba")
    apk = build_sample_apk(out_dir / "sample_app.apk", arm)
    return [elf, pe, arm, fw, gba, apk]


if __name__ == "__main__":
    for p in build_all_fixtures():
        print(f"Built fixture: {p.name} ({p.stat().st_size} bytes)")
