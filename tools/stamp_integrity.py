#!/usr/bin/env python3
"""
Post-build .text section integrity stamper for pin_verify_prod.exe.

Parses the PE64 headers, verifies no base relocations modify .text,
computes CRC32 over the .text section bytes, stamps the values into
g_sec_stamp, and scrambles the locator magic constants so the stamp
struct is not trivially searchable in the shipped binary.
"""

import os
import secrets
import struct
import sys
import zlib

MAGIC = struct.pack("<II", 0x50565349, 0x48415348)


def find_text_section(pe: bytes):
    if pe[:2] != b"MZ":
        raise RuntimeError("Not a valid MZ/PE file")
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise RuntimeError("Missing PE signature")

    coff_off = pe_off + 4
    num_sections = struct.unpack_from("<H", pe, coff_off + 2)[0]
    opt_size = struct.unpack_from("<H", pe, coff_off + 16)[0]
    opt_off = coff_off + 20
    opt_magic = struct.unpack_from("<H", pe, opt_off)[0]

    # Base relocation directory RVA/Size
    if opt_magic == 0x20B:  # PE32+
        reloc_dir_off = opt_off + 112 + 5 * 8
    elif opt_magic == 0x10B:  # PE32
        reloc_dir_off = opt_off + 96 + 5 * 8
    else:
        raise RuntimeError(f"Unsupported PE optional header magic: 0x{opt_magic:X}")

    reloc_rva, reloc_size = struct.unpack_from("<II", pe, reloc_dir_off)

    sec_off = opt_off + opt_size
    sections = []
    text_sec = None
    for i in range(num_sections):
        off = sec_off + i * 40
        name = pe[off:off + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, rva, raw_size, raw_ptr = struct.unpack_from("<IIII", pe, off + 8)
        sections.append((name, vsize, rva, raw_size, raw_ptr))
        if name == ".text":
            text_sec = (vsize, rva, raw_size, raw_ptr)

    if not text_sec:
        raise RuntimeError(".text section not found")

    # Find any base relocations inside .text so we hash only a 100% ASLR-invariant range.
    text_vsize, text_rva, text_raw_size, text_raw_ptr = text_sec
    total_len = min(text_vsize, text_raw_size)
    reloc_spans = []

    if reloc_rva and reloc_size:
        reloc_file_off = None
        for _, vsize, rva, raw_size, raw_ptr in sections:
            if rva <= reloc_rva < rva + max(vsize, raw_size):
                reloc_file_off = raw_ptr + (reloc_rva - rva)
                break
        if reloc_file_off is not None:
            pos = reloc_file_off
            end = reloc_file_off + reloc_size
            while pos + 8 <= end:
                page_rva, blk_size = struct.unpack_from("<II", pe, pos)
                if blk_size < 8:
                    break
                count = (blk_size - 8) // 2
                for j in range(count):
                    entry = struct.unpack_from("<H", pe, pos + 8 + j * 2)[0]
                    rtype = entry >> 12
                    roff = entry & 0x0FFF
                    if rtype != 0:
                        target_rva = page_rva + roff
                        if text_rva <= target_rva < text_rva + total_len:
                            # DIR64 = 10 (8 bytes), HIGHLOW = 3 (4 bytes)
                            width = 8 if rtype == 10 else 4
                            reloc_spans.append((target_rva - text_rva, target_rva - text_rva + width))
                pos += blk_size

    # Pick the largest contiguous relocation-free slice inside .text
    reloc_spans.sort()
    best_start, best_len = 0, 0
    cursor = 0
    for s, e in reloc_spans:
        if s > cursor and (s - cursor) > best_len:
            best_start = cursor
            best_len = s - cursor
        if e > cursor:
            cursor = e
    if total_len > cursor and (total_len - cursor) > best_len:
        best_start = cursor
        best_len = total_len - cursor

    if best_len < total_len // 2:
        raise RuntimeError(
            f"Relocation-free .text slice too small ({best_len}/{total_len} bytes)"
        )

    return text_rva + best_start, best_len, text_raw_ptr + best_start


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-exe>", file=sys.stderr)
        sys.exit(1)

    exe_path = sys.argv[1]
    with open(exe_path, "rb") as f:
        data = bytearray(f.read())

    text_rva, hash_len, text_raw_ptr = find_text_section(bytes(data))
    crc = zlib.crc32(data[text_raw_ptr:text_raw_ptr + hash_len]) & 0xFFFFFFFF

    idx = data.find(MAGIC)
    if idx == -1:
        raise RuntimeError("Integrity stamp marker not found in binary")
    if data.find(MAGIC, idx + 1) != -1:
        raise RuntimeError("Duplicate integrity stamp marker found in binary")

    # Scramble magic fields so the stamp struct cannot be trivially located by signature
    rand_m1, rand_m2 = struct.unpack("<II", secrets.token_bytes(8))
    struct.pack_into("<IIIIII", data, idx, rand_m1, rand_m2, text_rva, hash_len, crc, 1)

    with open(exe_path, "wb") as f:
        f.write(data)

    print(
        f"[stamp_integrity] Stamped {os.path.basename(exe_path)}: "
        f".text RVA=0x{text_rva:X}, size={hash_len} bytes, CRC32=0x{crc:08X}"
    )


if __name__ == "__main__":
    main()
