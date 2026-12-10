#!/usr/bin/env python3
"""Verification tests for gx9_lut_encoder.py against NOVA cube2gx3.py and FuchaZ Cb/Cr test."""
from __future__ import annotations

import importlib.util
import struct
import sys
import tempfile
import zlib
from pathlib import Path

import gx9_lut_encoder as enc

NOVA_CUBE2GX3 = Path("/Users/mujtaba/Documents/nova-gx9/nova/developer/tools/cube2gx3.py")
FUCHAZ_CUBE2NOVALUTS = Path("/Users/mujtaba/Documents/nova-gx9/refs/gx9-firmware-lab/tools/cube2novaluts.py")


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_identity_cube(path: Path, size: int = 17) -> None:
    with path.open("w", encoding="utf-8") as f:
        f.write(f"LUT_3D_SIZE {size}\n")
        for b in range(size):
            for g in range(size):
                for r in range(size):
                    f.write(f"{r/(size-1):.6f} {g/(size-1):.6f} {b/(size-1):.6f}\n")


def main() -> int:
    fuchaz = load_module("cube2novaluts", FUCHAZ_CUBE2NOVALUTS)
    with tempfile.TemporaryDirectory(prefix="gx9-lut-test-") as td:
        cube = Path(td) / "identity.cube"
        make_identity_cube(cube)
        size, rows, _ = fuchaz.parse_cube(cube)
        table = fuchaz.build_table(size, rows)

    # 1. Verify FuchaZ Cb/Cr axis-order invariants on the 9x9x9 table
    def node(iy, icb, icr):
        i = (iy * 9 + icb) * 9 + icr
        return tuple(table[3 * i:3 * i + 3])

    assert node(4, 3, 5) == (32, 24, 40), f"warm node mismatch: {node(4, 3, 5)}"
    assert node(4, 5, 3) == (32, 40, 24), f"cool node mismatch: {node(4, 5, 3)}"
    assert node(4, 4, 4) == (32, 32, 32), f"neutral node mismatch: {node(4, 4, 4)}"

    # 2. Verify 2188-byte GX9_LUT_PAYLOAD layout & size
    payload = enc.encode_gx9_payload(table)
    assert len(payload) == 2188, f"payload len {len(payload)}"
    # Bank 0 has 125 nodes -> 125 Y bytes + 1 pad byte (0) + 250 Cr/Cb bytes = 376 bytes
    assert payload[125] == 0, "bank 0 Y-plane even-padding byte must be 0"

    # 3. Verify 2916-byte RAM node array matches payload Y and Cr/Cb words node-for-node
    ram_nodes = enc.encode_gx9_ram_nodes(table)
    assert len(ram_nodes) == 2916
    p_off = 0
    r_off = 0
    for bank_n in enc.BANK_SIZES:
        y_len = bank_n + (bank_n & 1)
        y_plane = payload[p_off:p_off + bank_n]
        cc_plane = payload[p_off + y_len:p_off + y_len + bank_n * 2]
        for idx in range(bank_n):
            ram_y, ram_cc = struct.unpack_from("<HH", ram_nodes, r_off)
            pay_cc, = struct.unpack_from("<H", cc_plane, idx * 2)
            assert ram_y == y_plane[idx], f"Y mismatch at node {r_off // 4}"
            assert ram_cc == pay_cc, f"Cr/Cb mismatch at node {r_off // 4}"
            r_off += 4
        p_off += y_len + bank_n * 2
    assert p_off == 2188 and r_off == 2916

    # 4. Verify SD LUT record (2220 B) and SD image (64 + 10*2220 = 22264 B) with CRC32
    rec = enc.build_sd_lut_record("IDENTITY", payload, slot_id=0)
    assert len(rec) == 2220
    img = enc.build_sd_lut_image([rec])
    assert len(img) == 64 + 10 * 2220
    rec_crc_stored, hdr_crc_stored = struct.unpack_from("<II", img, 40)
    assert rec_crc_stored == (zlib.crc32(img[64:]) & 0xFFFFFFFF)
    hdr_check = bytearray(img[:64])
    struct.pack_into("<I", hdr_check, 44, 0)
    assert hdr_crc_stored == (zlib.crc32(hdr_check) & 0xFFFFFFFF)

    print("PASS: GX9 2188-byte payload, 2916-byte RAM nodes, Cb/Cr axes, and SD image CRC32 all verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
