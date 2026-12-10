#!/usr/bin/env python3
"""GX9 3D LUT encoder (Deliverable 2): NOVA 9x9x9 YCbCr -> GX9 2188-byte payload & RAM image.

Supports both GX9 hardware/plugin representations:
  1. GX9_LUT_PAYLOAD (2188 bytes): 8 banks of sizes {125, 100, 100, 80, 100, 80, 80, 64}
     (sum = 729). Each bank stores:
       - Y plane: N bytes (6-bit Y, even-padded to 2 bytes if N is odd -> 125 pads to 126)
       - Cr/Cb plane: N x uint16_le where low 6 bits = Cr, bits [11:6] = Cb.
     Total size: (126+250) + 3*(100+200) + 3*(80+160) + (64+128)
               = 376 + 900 + 720 + 192 = 2188 bytes.
  2. GX9 SD LUT record (2220 bytes = 32-byte header + 2188-byte payload) and
     SD LUT image (64-byte header + 10 records = 22264 bytes, CRC32 at +40 and +44).
  3. GX9 in-RAM register image section (GX9_LUT3D_SEC = 0x14E4, +0x0C..+0xB70):
     729 x {u16 Y, u16 (Cr | (Cb << 6))} = 2916 bytes, matching NOVA src/lut3d.c
     and FuchaZ port/gx9_lut.h.
"""
from __future__ import annotations

import struct
import zlib
from typing import Sequence

BANK_SIZES = (125, 100, 100, 80, 100, 80, 80, 64)
GRP_ORDER = (0, 4, 1, 2, 5, 6, 3, 7)

GX9_LUT_PAYLOAD_SIZE = 2188
GX9_LUT_RECORD_SIZE = 2220
GX9_LUT_IMAGE_RECORDS = 10
GX9_RAM_NODES_SIZE = 729 * 4  # 2916 bytes (0xB64)


def _iter_sublattice_nodes(lut: bytes | bytearray | Sequence[int]):
    """Yield (bank_idx, y, cb, cr) in Venus Engine 8-sublattice hardware order.

    Input `lut` is NOVA's canonical 9x9x9x3 (2187-byte) table indexed as
    ((iy * 9 + icb) * 9 + icr) * 3 -> (Y, Cb, Cr), each 6-bit [0..63].
    """
    if len(lut) != 729 * 3:
        raise ValueError(f"Expected 2187-byte 9x9x9x3 LUT, got {len(lut)} bytes")

    for d in range(8):
        pb = d & 1
        pc = (d >> 1) & 1
        pa = (d >> 2) & 1
        for want in GRP_ORDER:
            for i in range(pa, 9, 2):          # a = Y  (outer)
                for k in range(pc, 9, 2):      # c = Cb (middle)
                    for j in range(pb, 9, 2):  # b = Cr (inner)
                        m = ((i == 8) << 2) | ((j == 8) << 1) | (k == 8)
                        if m != want:
                            continue
                        off = ((i * 9 + k) * 9 + j) * 3
                        yield d, lut[off] & 63, lut[off + 1] & 63, lut[off + 2] & 63


def encode_gx9_payload(lut: bytes | bytearray) -> bytes:
    """Encode a 2187-byte NOVA 9x9x9 YCbCr table into the 2188-byte GX9_LUT_PAYLOAD."""
    banks_y: list[bytearray] = [bytearray() for _ in range(8)]
    banks_cc: list[bytearray] = [bytearray() for _ in range(8)]

    for d, y, cb, cr in _iter_sublattice_nodes(lut):
        banks_y[d].append(y)
        word = (cr & 63) | ((cb & 63) << 6)
        banks_cc[d].extend(struct.pack("<H", word))

    out = bytearray()
    for d, expected_n in enumerate(BANK_SIZES):
        assert len(banks_y[d]) == expected_n, f"bank {d}: {len(banks_y[d])} != {expected_n}"
        out.extend(banks_y[d])
        if len(banks_y[d]) & 1:
            out.append(0)  # even-pad Y plane
        out.extend(banks_cc[d])

    assert len(out) == GX9_LUT_PAYLOAD_SIZE, f"payload size {len(out)} != {GX9_LUT_PAYLOAD_SIZE}"
    return bytes(out)


def encode_gx9_ram_nodes(lut: bytes | bytearray) -> bytes:
    """Encode a 2187-byte NOVA table into the 2916-byte in-RAM GX9 LUT node array."""
    out = bytearray()
    for _, y, cb, cr in _iter_sublattice_nodes(lut):
        word = (cr & 63) | ((cb & 63) << 6)
        out.extend(struct.pack("<HH", y, word))
    assert len(out) == GX9_RAM_NODES_SIZE
    return bytes(out)


def build_sd_lut_record(name: str, payload: bytes, slot_id: int = 0) -> bytes:
    """Wrap a 2188-byte GX9_LUT_PAYLOAD in a 32-byte SD LUT record header (2220 bytes total)."""
    if len(payload) != GX9_LUT_PAYLOAD_SIZE:
        raise ValueError(f"Expected {GX9_LUT_PAYLOAD_SIZE}-byte payload, got {len(payload)}")
    hdr = bytearray(32)
    name_b = name.encode("ascii", errors="replace")[:20]
    hdr[0:len(name_b)] = name_b
    struct.pack_into("<III", hdr, 20, slot_id, len(payload), zlib.crc32(payload) & 0xFFFFFFFF)
    rec = bytes(hdr) + payload
    assert len(rec) == GX9_LUT_RECORD_SIZE
    return rec


def build_sd_lut_image(records: Sequence[bytes]) -> bytes:
    """Build a 64-byte header + 10-record SD LUT image (GX9V15.LU0/.LU1/.LUT).

    CRC32 of the 10-record body is stored at header+40; CRC32 of header[0:44] + zeroed[44:64]
    is stored at header+44.
    """
    if len(records) > GX9_LUT_IMAGE_RECORDS:
        raise ValueError(f"At most {GX9_LUT_IMAGE_RECORDS} records per image")
    body = bytearray()
    for rec in records:
        if len(rec) != GX9_LUT_RECORD_SIZE:
            raise ValueError(f"Record must be {GX9_LUT_RECORD_SIZE} bytes")
        body.extend(rec)
    while len(body) < GX9_LUT_IMAGE_RECORDS * GX9_LUT_RECORD_SIZE:
        body.extend(bytes(GX9_LUT_RECORD_SIZE))

    hdr = bytearray(64)
    hdr[0:15] = b"GX9_LUT_PAYLOAD"
    struct.pack_into("<III", hdr, 16, 1, len(records), GX9_LUT_RECORD_SIZE)
    rec_crc = zlib.crc32(body) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 40, rec_crc)
    hdr_crc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 44, hdr_crc)
    return bytes(hdr) + bytes(body)
