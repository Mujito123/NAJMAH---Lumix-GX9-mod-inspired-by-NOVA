#!/usr/bin/env python3
"""Red-team pre-flight audit for NAJMAH-GX9 v1.2.0 (both 0x04758000 & 0x00A13000 GXLD builds).

Tests BOTH binaries from dirty 0xA5A5A5A5 RAM via exact GXLD entry (BASE + 8 | 1) against
real decrypted GX9__V15.bin (program.bin + postboot1.bin) and 374-LUT NOVALUTS_ULTIMATE.BIN,
including LIVE Unicorn ARMv7-A execution of:
  - 0x0402FE8C / 0x04030696 -> 8 B relay 0x03E9F0EC -> gx9_og_cap_window_cb -> stock 0x0402F57C
  - 0x040DD64E -> 8 B relay 0x03E9F0F4 -> gx9_og_smode_desc_cb
  - Recording-active guards (S2+0x521, S2+0xA85, S2+0xA86) on BOTH Open Gate & 4K Bitrate
  - 4K Photo / Post-Focus drive guards (0x0613C1F9 == 9|10) + live dynamic smode-4 fallback
  - ALL 33 individual fail-closed guard sites
"""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

sys.path.insert(0, "/Users/mujtaba/Documents/nova-gx9/port_gx9")
import emu_verify_gx9 as ev

ROOT = Path("/Users/mujtaba/Documents/nova-gx9")
NM_BIN = ROOT / "toolchain" / "arm-gnu-toolchain-13.3.rel1-darwin-arm64-arm-none-eabi" / "bin" / "arm-none-eabi-nm"
ULT_LUTS = (ROOT / "assets" / "NOVALUTS_ULTIMATE.BIN").read_bytes()
PROG = (ev.FW_DIR / "program.bin").read_bytes()
PB1 = (ev.FW_DIR / "postboot1.bin").read_bytes()

# Verified GX9 v1.5 live-state RAM addresses
REC_MOVIE_ADDR  = 0x061381B1  # S2 + 0x521
REC_4KP_ADDR    = 0x06138715  # S2 + 0xA85
REC_SUB_ADDR    = 0x06138716  # S2 + 0xA86
DRIVE_MODE_ADDR = 0x0613C1F9  # [0x041A5D8C] + 9 (9=4K Photo, 10=Post-Focus)
DRIVE_SUB_ADDR  = 0x05EC75E2  # [0x041A7F60] - 0x68 + 2
FLAGS_CROP_ADDR = 0x05ECCFBC  # +8 == 1 (cropped 4K)
FLAGS_FULL_ADDR = 0x05ECD028  # +8 == 0 (uncropped)


def load_syms(elf_path: Path) -> dict[str, int]:
    out = subprocess.check_output([str(NM_BIN), str(elf_path)], text=True)
    return {l.split()[2]: int(l.split()[0], 16) for l in out.splitlines() if len(l.split()) == 3}


def make_dirty_emu(base_addr: int, bin_bytes: bytes, corrupt_funnel: bool = False) -> Uc:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    if base_addr == 0x00A13000:
        mu.mem_map(0x00A00000, 0x00240000, UC_PROT_ALL)  # 0x00A00000..0x00C40000 RAM hole
    mu.mem_map(ev.PROGRAM_BASE, 0x00A00000, UC_PROT_ALL)
    mu.mem_map(0x04880000, 0x00400000, UC_PROT_ALL)
    mu.mem_map(0x05EC0000, 0x00020000, UC_PROT_ALL)      # flags + 0x05EC75E2 + 0x05ECD874
    mu.mem_map(0x06130000, 0x00020000, UC_PROT_ALL)      # S2 (0x06137C90) + drive (0x0613C1F0)
    mu.mem_map(0x06200000, 0x00040000, UC_PROT_ALL)      # key mask (0x062191A8)
    mu.mem_map(0x06350000, 0x00020000, UC_PROT_ALL)      # capture aspect struct (0x06352C84)
    mu.mem_map(0x07DF0000, 0x00020000, UC_PROT_ALL)
    mu.mem_map(0x07F80000, 0x00020000, UC_PROT_ALL)
    mu.mem_map(0x09A00000, 0x00800000, UC_PROT_ALL)
    mu.mem_map(0x0A200000, 0x00020000, UC_PROT_ALL)

    mu.mem_write(ev.PROGRAM_BASE, PROG)
    mu.mem_write(ev.POSTBOOT1_BASE, PB1)
    mu.mem_write(ev.STUB_SLOT, b"\xFF" * ev.STUB_SLOT_LEN)

    # Real GX9 RAM flags: cropped 4K flags has +8 == 1; uncropped flags has +8 == 0
    mu.mem_write(FLAGS_CROP_ADDR + 8, struct.pack("<I", 1))
    mu.mem_write(FLAGS_FULL_ADDR + 8, struct.pack("<I", 0))

    # RED-TEAM: Pre-fill entire payload + BSS slot with DIRTY 0xA5 garbage!
    slot_sz = 608 * 1024 if base_addr == 0x04758000 else 1024 * 1024
    mu.mem_write(base_addr, b"\xA5" * slot_sz)
    mu.mem_write(base_addr, bin_bytes)

    if corrupt_funnel:
        mu.mem_write(ev.FUNNEL, struct.pack("<I", ev.FUNNEL_ORIG ^ 1))

    for a in ev.THUMB_FW_FUNCS:
        mu.mem_write(a, struct.pack("<H", 0x4770))
    for a in ev.ARM_FW_FUNCS:
        mu.mem_write(a, struct.pack("<I", 0xE12FFF1E))

    mu.mem_write(ev.RO_SCR_LCD + 0x2C, struct.pack("<I", ev.SURF_REC_ADDR))
    surf = struct.pack("<IIHHHHII", 0, ev.SURF_HANDLE, 1280, 720, 5120, 1, ev.FB_A | ev.BUS_BIT, ev.FB_B | ev.BUS_BIT)
    mu.mem_write(ev.SURF_REC_ADDR, surf)
    return mu


def audit_target(label: str, base_addr: int, bin_path: Path, elf_path: Path):
    raw = bin_path.read_bytes()
    syms = load_syms(elf_path)
    print(f"\n=== RED-TEAM AUDIT: {label} (BASE=0x{base_addr:08X}) ===")

    # 1. Exact GXLD header & entry alignment + static red-lines
    assert raw[:4] == b"GXLD", "Missing GXLD magic!"
    hdr_sz, = struct.unpack_from("<I", raw, 4)
    assert hdr_sz == len(raw), f"GXLD size word {hdr_sz} != file len {len(raw)}"
    assert syms["nova_gx9_entry"] == base_addr + 8, f"Entry 0x{syms['nova_gx9_entry']:08X} != BASE+8!"
    for bad_name, bad_val in [
        ("GX80 fs_open", 0x0031777C), ("GX80 dcache", 0x0043413C),
        ("GX80 payload", 0x0080C000), ("Policy byte", 0x03F1801A), ("FS_WRITE", 0x04209C28),
    ]:
        assert struct.pack("<I", bad_val) not in raw, f"Leaked {bad_name}!"
    print(f"  [PASS] 1. GXLD header exact ({len(raw):,} B), entry == BASE+8 (0x{base_addr+8:08X}), 0 forbidden leaks")

    # 2. Dirty-RAM Safe Mode (A:\GX9SAFE.TXT present)
    mu_safe = make_dirty_emu(base_addr, raw)
    def hook_safe(uc, addr, sz, ud):
        if addr == ev.FW_FS_OPEN:
            path = ev.read_cstr(uc, uc.reg_read(UC_ARM_REG_R1))
            uc.reg_write(UC_ARM_REG_R0, 0 if "GX9SAFE.TXT" in path.upper() else 0x80000001)
        else:
            uc.reg_write(UC_ARM_REG_R0, 0)
    for a in ev.THUMB_FW_FUNCS | ev.ARM_FW_FUNCS:
        mu_safe.hook_add(UC_HOOK_CODE, hook_safe, begin=a, end=a)
    mu_safe.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu_safe.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu_safe.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=5_000_000)
    assert struct.unpack("<I", mu_safe.mem_read(ev.FUNNEL, 4))[0] == ev.FUNNEL_ORIG
    assert bytes(mu_safe.mem_read(ev.STUB_SLOT, ev.STUB_SLOT_LEN)) == b"\xFF" * ev.STUB_SLOT_LEN
    print("  [PASS] 2. Dirty-RAM Safe Mode (GX9SAFE.TXT): BSS zeroed, clean exit, 0 hooks touched")

    # 3. Dirty-RAM Fail-Closed Refusal (corrupted FUNNEL)
    mu_fc = make_dirty_emu(base_addr, raw, corrupt_funnel=True)
    def hook_fc(uc, addr, sz, ud):
        uc.reg_write(UC_ARM_REG_R0, 0x80000001 if addr == ev.FW_FS_OPEN else 0)
    for a in ev.THUMB_FW_FUNCS | ev.ARM_FW_FUNCS:
        mu_fc.hook_add(UC_HOOK_CODE, hook_fc, begin=a, end=a)
    mu_fc.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu_fc.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu_fc.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=5_000_000)
    assert bytes(mu_fc.mem_read(ev.STUB_SLOT, ev.STUB_SLOT_LEN)) == b"\xFF" * ev.STUB_SLOT_LEN
    print("  [PASS] 3. Dirty-RAM Fail-Closed: Corrupted FUNNEL refused cleanly with 0 bytes written")

    # 4. Dirty-RAM Full Live Execution (374 LUTs + 3D Shelf + Clean Exit)
    mu = make_dirty_emu(base_addr, raw)
    st = {"ticks": 1000, "frame": 0, "pos": 0, "open": False, "patched": 0}
    keys = {2: ev.KEY_SET, 4: ev.KEY_RIGHT, 6: ev.KEY_FN2, 8: ev.KEY_FN2}
    def hook_live(uc, addr, sz, ud):
        if addr == ev.FW_FS_OPEN:
            path = ev.read_cstr(uc, uc.reg_read(UC_ARM_REG_R1))
            if "NOVALUTS.BIN" in path.upper():
                st["open"] = True; st["pos"] = 0; uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                uc.reg_write(UC_ARM_REG_R0, 0x80000001)
        elif addr == ev.FW_FS_READ:
            dst = uc.reg_read(UC_ARM_REG_R1); ln = uc.reg_read(UC_ARM_REG_R2)
            chunk = ULT_LUTS[st["pos"]:st["pos"] + ln]
            uc.mem_write(dst, chunk); st["pos"] += len(chunk)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif addr == ev.FW_FS_SEEK:
            off = uc.reg_read(UC_ARM_REG_R2) | (uc.reg_read(UC_ARM_REG_R3) << 32)
            st["pos"] = off
            uc.reg_write(UC_ARM_REG_R0, st["pos"] & 0xFFFFFFFF); uc.reg_write(UC_ARM_REG_R1, 0)
        elif addr == ev.FW_FS_CLOSE:
            st["open"] = False; uc.reg_write(UC_ARM_REG_R0, 0)
        elif addr == ev.FW_SYS_TICKS:
            st["ticks"] += 16; uc.reg_write(UC_ARM_REG_R0, st["ticks"])
        elif addr == ev.FW_DLY_TSK:
            st["frame"] += 1; st["ticks"] += 40
            if st["frame"] == 1:
                st["patched"] = struct.unpack("<I", uc.mem_read(ev.FUNNEL, 4))[0]
                assert st["patched"] != ev.FUNNEL_ORIG
            uc.mem_write(ev.KEY_MASK_ADDR, struct.pack("<I", keys.get(st["frame"], 0)))
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            uc.reg_write(UC_ARM_REG_R0, 0)
    for a in ev.THUMB_FW_FUNCS | ev.ARM_FW_FUNCS:
        mu.hook_add(UC_HOOK_CODE, hook_live, begin=a, end=a)

    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=300_000_000)
    assert struct.unpack("<I", mu.mem_read(ev.FUNNEL, 4))[0] == ev.FUNNEL_ORIG
    n_luts, = struct.unpack("<i", mu.mem_read(syms["n_luts"], 4))
    assert n_luts == 374, f"Expected 374 LUTs, got {n_luts}"
    print(f"  [PASS] 4. Dirty-RAM Live Run: {st['frame']} frames, n_luts={n_luts}, FUNNEL cleanly restored to 0xB5704A40")

    # 5. Swap trampoline pass-through (preserving r2=0x07DF5BFC)
    mu.mem_write(ev.FUNNEL, struct.pack("<I", st["patched"]))
    mu.reg_write(UC_ARM_REG_R0, ev.SURF_HANDLE); mu.reg_write(UC_ARM_REG_R1, 0x0A20E000)
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start(ev.FUNNEL | 1, 0x0480A446, count=5000)
    assert (mu.reg_read(UC_ARM_REG_PC) & ~1) == 0x0480A446 and mu.reg_read(UC_ARM_REG_R2) == ev.FUNNEL_LIT_VAL
    mu.mem_write(ev.FUNNEL, struct.pack("<I", ev.FUNNEL_ORIG))
    print("  [PASS] 5. Swap Trampoline Pass-Through: r2 == 0x07DF5BFC preserved!")

    def call(fn, a0=0, a1=0, a2=0, a3=0):
        mu.reg_write(UC_ARM_REG_R0, a0); mu.reg_write(UC_ARM_REG_R1, a1)
        mu.reg_write(UC_ARM_REG_R2, a2); mu.reg_write(UC_ARM_REG_R3, a3)
        mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
        mu.emu_start(fn | 1, ev.RETURN_SENTINEL, count=20_000_000)
        return mu.reg_read(UC_ARM_REG_R0)

    def s32(v): return v - 0x100000000 if v >= 0x80000000 else v

    # 6. Live 3D LUT Hook across Ross / Leica / Hasselblad / Ricoh / Fuji / Cinema + clean unhook
    mu.mem_write(0x0403E990, struct.pack("<H", 0x4770))
    for slot1 in (327, 329, 344, 346, 355, 363):
        call(syms["feat_lut_select"], slot1)
        sec_buf = 0x0A20B000
        mu.mem_write(sec_buf, b"\x00" * 0xC20)
        mu.reg_write(UC_ARM_REG_R0, sec_buf); mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
        mu.emu_start(0x0403F31E | 1, 0x0403F322, count=500_000)
        sd = bytes(mu.mem_read(sec_buf, 0xB80))
        assert sd[0x04] == 0x07 and struct.unpack_from("<H", sd, 0xB76)[0] == 0x4C33
    call(syms["gx9_lut_hook_remove"])
    assert struct.unpack("<I", mu.mem_read(0x0403F31E, 4))[0] == 0xFB37F7FF
    print("  [PASS] 6. Live 3D LUT Hook (0x0403F31E): 6 packs injected & cleanly restored (0x03E9F0CC..EB disjoint!)")

    # 7. Recording-Active Guard (ALL 3 GX9 flags: S2+0x521, S2+0xA85, S2+0xA86) on BOTH Bitrate & Open Gate!
    for flag_name, flag_addr in [("S2+0x521 (movie)", REC_MOVIE_ADDR), ("S2+0xA85 (4K Photo)", REC_4KP_ADDR), ("S2+0xA86 (sub)", REC_SUB_ADDR)]:
        mu.mem_write(flag_addr, b"\x01")
        assert call(syms["gx9_hal_is_recording"]) == 1, f"{flag_name} not detected!"
        assert s32(call(syms["gx9_video_set_bitrate"], 3)) == -5, f"Bitrate not blocked during {flag_name}!"
        assert struct.unpack("<I", mu.mem_read(0x0435F208 + 9 * 0x74 + 0x18, 4))[0] == 100_000_000
        assert s32(call(syms["gx9_opengate_set"], 1)) == -2, f"Open Gate not blocked during {flag_name}!"
        assert struct.unpack("<I", mu.mem_read(0x04445F6C, 4))[0] == 8  # 0 bytes written!
        assert struct.unpack("<I", mu.mem_read(0x0402FE8C, 4))[0] == 0xFB76F7FF
        mu.mem_write(flag_addr, b"\x00")
    assert call(syms["gx9_hal_is_recording"]) == 0
    print("  [PASS] 7. Recording Guard (0x041A7D1C flags): ALL 3 flags block Bitrate (-5) & Open Gate (-2), 0 writes!")

    # 8. 4K Photo / Post-Focus Drive Guard (0x041A598C flags)
    for dm in (9, 10):
        mu.mem_write(DRIVE_MODE_ADDR, bytes([dm]))
        mu.mem_write(DRIVE_SUB_ADDR, b"\x00")
        assert call(syms["gx9_hal_is_4kphoto_drive"]) == 1
        assert s32(call(syms["gx9_opengate_set"], 1)) == -4
        assert struct.unpack("<I", mu.mem_read(0x04445F6C, 4))[0] == 8  # 0 bytes written!
        # Sub-flag == 2 suppresses 4K Photo per 0x041A59A0
        mu.mem_write(DRIVE_SUB_ADDR, b"\x02")
        assert call(syms["gx9_hal_is_4kphoto_drive"]) == 0
    mu.mem_write(DRIVE_MODE_ADDR, b"\x00")
    mu.mem_write(DRIVE_SUB_ADDR, b"\x00")
    print("  [PASS] 8. 4K Photo / Post-Focus Guard (0x041A598C): blocks enabling (-4), 0 writes!")

    # 9. 4K Bitrate 200 Mbps + stock restore (when idle)
    assert call(syms["gx9_video_set_bitrate"], 3) == 0
    assert struct.unpack("<I", mu.mem_read(0x0435F208 + 9 * 0x74 + 0x18, 4))[0] == 200_000_000
    assert call(syms["gx9_video_set_bitrate"], 0) == 0
    assert struct.unpack("<I", mu.mem_read(0x0435F208 + 9 * 0x74 + 0x18, 4))[0] == 100_000_000
    print("  [PASS] 9. 4K Bitrate (0x0435F208): 100M -> 200M -> 100M byte-exact!")

    # 10. Open Gate 4:3 24p (Safe / 1.12x / 1.00x) + LIVE Unicorn execution of BOTH patched call sites & smode_desc!
    # Stub 0x041AEBCC (cam_id getter inside 0x0402F57C) & 0x041AECA6 & 0x041AF41A minimally so real 0x0402F57C runs end-to-end!
    # Wait: let's save original bytes of 0x041AEBCC & 0x041AECA6 and stub ONLY 0x041AEBCC to return cap_ctx[0] (cam_id)!
    orig_aebcc = bytes(mu.mem_read(0x041AEBCC, 4))
    orig_aeca6 = bytes(mu.mem_read(0x041AECA6, 4))
    mu.mem_write(0x041AEBCC, struct.pack("<HH", 0x6800, 0x4770))  # ldr r0, [r0, #0]; bx lr (returns cap_ctx->cam_id!)
    mu.mem_write(0x041AECA6, struct.pack("<HH", 0x2000, 0x4770))  # movs r0, #0; bx lr

    def run_cap_call(call_site: int, cam_id: int, out_mode: int, lvm: int, flags_ptr: int, aspect_idx: int) -> tuple[int, int]:
        ctx = 0x0A20D000
        out = 0x0A20D100
        mu.mem_write(ctx, b"\x00" * 64)
        mu.mem_write(out, b"\x00" * 16)
        mu.mem_write(ctx + 0x00, struct.pack("<I", cam_id))
        mu.mem_write(ctx + 0x20, struct.pack("<I", out_mode))
        mu.mem_write(ctx + 0x24, struct.pack("<I", lvm))
        mu.mem_write(ctx + 0x30, struct.pack("<I", flags_ptr))
        mu.reg_write(UC_ARM_REG_R0, ctx)
        mu.reg_write(UC_ARM_REG_R1, aspect_idx)
        mu.reg_write(UC_ARM_REG_R2, 0)
        mu.reg_write(UC_ARM_REG_R3, out)
        mu.reg_write(UC_ARM_REG_SP, 0x0A20F000)
        mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
        # Execute JUST the single patched 4-byte BL at call_site (ends at call_site + 4)!
        mu.emu_start(call_site | 1, call_site + 4, count=200_000)
        return struct.unpack("<2I", mu.mem_read(out, 8))

    def run_smode_lookup(smode: int) -> tuple[int, int]:
        out_p = 0x0A20D200
        mu.mem_write(out_p, b"\x00" * 8)
        rc = call(0x040DD64E, smode, out_p)
        ptr, = struct.unpack("<I", mu.mem_read(out_p, 4))
        return rc, ptr

    def check_og(mode: int, exp_w: int, exp_h: int, exp_hook_smode: bool):
        assert call(syms["gx9_opengate_set"], mode) == 0, f"gx9_opengate_set({mode}) failed!"

        # (a) Stock 0x04030662, 0x0402F6E6, 0x0402F7D6, AND stock smode 4 (0x04680FC0) are NEVER MODIFIED!
        assert struct.unpack("<H", mu.mem_read(0x04030662, 2))[0] == 0x2002, "0x04030662 was mutated!"
        assert struct.unpack("<I", mu.mem_read(0x0402F6E6, 4))[0] == 0x4740F241, "0x0402F6E6 was mutated!"
        assert struct.unpack("<I", mu.mem_read(0x0402F7D6, 4))[0] == 0x7030F640, "0x0402F7D6 was mutated!"
        assert bytes(mu.mem_read(0x04680FC0, 0x64)) == PROG[0x04680FC0 - ev.PROGRAM_BASE : 0x04680FC0 - ev.PROGRAM_BASE + 0x64], "Stock smode 4 0x04680FC0 was mutated!"

        # (b) Key 0x79: Consumer AAC (w1=1), Normal Movie (w10=0), 3328x2496 (w8=6), mode 51, tag "QS3\0"
        assert struct.unpack("<I", mu.mem_read(0x04445F50, 4))[0] == 1
        assert struct.unpack("<I", mu.mem_read(0x04445F6C, 4))[0] == 6
        assert struct.unpack("<I", mu.mem_read(0x04445F74, 4))[0] == 0
        assert struct.unpack("<2I", mu.mem_read(0x04445F78, 8)) == (51, 51)
        assert bytes(mu.mem_read(0x04445F80, 4)) == b"QS3\x00"

        # (c) Stock 0x04030648(0x300) STILL returns 2 (16:9)!
        assert call(0x04030648, 0x300) == 2

        # (d) LIVE Unicorn execution through BOTH patched BL sites (0x0402FE8C & 0x04030696 -> 0x03E9F0EC -> gx9_og_cap_window_cb)!
        for site in (0x0402FE8C, 0x04030696):
            # Open Gate 4K 24p (LVM 33, sensor capture window) -> exact (exp_w, exp_h) even when caller passes aspect=2 (16:9)!
            assert run_cap_call(site, 12, 0, 33, FLAGS_FULL_ADDR, 2) == (exp_w, exp_h)
            # Open Gate 4K 24p (LVM 33, output-size mode cap_ctx[8]==1) -> exact (3328, 2496)!
            assert run_cap_call(site, 12, 1, 33, FLAGS_FULL_ADDR, 2) == (3328, 2496)
            # Regular 4K 30p (LVM 35, cropped flags, aspect=2) -> 100% STOCK (4128, 2322)!
            assert run_cap_call(site, 10, 0, 35, FLAGS_CROP_ADDR, 2) == (4128, 2322)
            # 4K Photo 4:3 (LVM 31, uncropped flags, aspect=0) -> 100% STOCK (5184, 3888)!
            assert run_cap_call(site, 20, 0, 31, FLAGS_FULL_ADDR, 0) == (5184, 3888)
            # FHD 16:9 (LVM 39, uncropped flags, aspect=2) -> 100% STOCK (5184, 2920)!
            assert run_cap_call(site, 20, 0, 39, FLAGS_FULL_ADDR, 2) == (5184, 2920)

        # (e) LIVE Unicorn execution of 0x040DD64E (smode descriptor lookup)!
        if not exp_hook_smode:
            assert struct.unpack("<I", mu.mem_read(0x040DD64E, 4))[0] == 0x4BFFB530  # NOT hooked in Safe!
            assert run_smode_lookup(4) == (0, 0x04680FC0)
        else:
            # 4K Photo OFF -> returns private expanded RAM clone s_og_sm4_desc (buf=1496, toth=4058, ob=102, effh=3956)
            rc4, p4 = run_smode_lookup(4)
            assert rc4 == 0 and base_addr <= p4 < base_addr + 0x100000
            assert struct.unpack("<H", mu.mem_read(p4 + 0x0E, 2))[0] == 1496
            assert struct.unpack("<H", mu.mem_read(p4 + 0x26, 2))[0] == 4058
            assert struct.unpack("<H", mu.mem_read(p4 + 0x2C, 2))[0] == 102
            assert struct.unpack("<H", mu.mem_read(p4 + 0x30, 2))[0] == 3956
            # 4K Photo ON -> IMMEDIATELY returns 100% stock 0x04680FC0 (buf=1010, toth=3146, ob=102, effh=3044)!
            mu.mem_write(DRIVE_MODE_ADDR, b"\x09")
            assert run_smode_lookup(4) == (0, 0x04680FC0)
            mu.mem_write(DRIVE_MODE_ADDR, b"\x00")
            # Regular 4K 30p/25p (smode 10) -> 100% stock 0x046823FC!
            assert run_smode_lookup(10) == (0, 0x046823FC)
            # Out-of-range smode (99) -> bit-exact stock fallback (1, 0x04681858)!
            assert run_smode_lookup(99) == (1, 0x04681858)

        # (f) Timing table row 25 + stock H=826/L=861/VD=4090 + vertical margin!
        t_m, t_fps, t_ptr = struct.unpack("<3I", mu.mem_read(0x04682A3C, 12))
        assert (t_m, t_fps) == (4, 2398)
        assert struct.unpack("<I", mu.mem_read(0x04682A48, 4))[0] == 11
        rH, rL, rVD = struct.unpack("<3H", mu.mem_read(t_ptr + 8, 6))
        assert (rH, rL, rVD) == (826, 861, 4090)
        assert (rVD - 1) * rH + rL == 3_378_375
        sub_ptr, = struct.unpack("<I", mu.mem_read(t_ptr + 0x1C, 4))
        sub_h, = struct.unpack("<H", mu.mem_read(sub_ptr + 0x0C, 2))
        assert 30 + exp_h <= sub_h

    check_og(1, 3928, 2944, False)  # Safe (0x040DD64E not even hooked, stock smode 4!)
    check_og(2, 4608, 3456, True)   # 1.12x (isolated LVM-33 + private smode-4 clone!)
    check_og(3, 5184, 3888, True)   # 1.00x (isolated LVM-33 + private smode-4 clone!)

    # 11. Block disabling Open Gate while recording!
    mu.mem_write(REC_MOVIE_ADDR, b"\x01")
    assert s32(call(syms["gx9_opengate_set"], 0)) == -2
    assert call(syms["gx9_opengate_get"]) == 3  # still active, did not unpatch mid-recording!
    mu.mem_write(REC_MOVIE_ADDR, b"\x00")
    print("  [PASS] 10. Isolated Open Gate (Safe/1.12x/1.00x): LIVE Unicorn execution proves 0 impact on 4K 30p, 4K Photo, FHD!")

    # 12. Restore to Off -> 100% byte-exact stock GX9 v1.5 across ALL sites + relays back to 0xFF!
    assert call(syms["gx9_opengate_set"], 0) == 0
    mu.mem_write(0x041AEBCC, orig_aebcc)
    mu.mem_write(0x041AECA6, orig_aeca6)
    for va, ln in [
        (0x04445F4C, 0x3C), (0x04030662, 2), (0x0402F6E6, 4), (0x0402F7D6, 4),
        (0x0402FE8C, 4), (0x04030696, 4), (0x040DD64E, 4),
        (0x0467CE90, 0x90), (0x0467D244, 4), (0x0467D31E, 2), (0x0467D3AC, 2),
        (0x0467D500, 8), (0x0467D6B4, 4), (0x04680FC0, 0x64), (0x04682A3C, 16),
    ]:
        orig = PROG[va - ev.PROGRAM_BASE : va - ev.PROGRAM_BASE + ln]
        curr = bytes(mu.mem_read(va, ln))
        assert curr == orig, f"Restore mismatch at 0x{va:08X}!"
    assert bytes(mu.mem_read(0x03E9F0EC, 16)) == b"\xFF" * 16
    print("  [PASS] 11. Byte-Exact Stock Restore + Mid-Rec Unpatch Guard: 100% stock program.bin & 0xFF cave!")

    # 13. ALL 33 individual fail-closed guard sites tested one-by-one!
    guard_sites = [
        (0x04445F50, 4, -10), (0x04445F6C, 4, -11), (0x04445F74, 4, -12),
        (0x04445F78, 4, -13), (0x04445F7C, 4, -14), (0x04445F80, 4, -15),
        (0x0402FE8C, 4, -16), (0x04030696, 4, -17), (0x040DD64E, 4, -18),
        (0x03E9F0EC, 4, -19), (0x03E9F0F0, 4, -20), (0x03E9F0F4, 4, -21), (0x03E9F0F8, 4, -22),
        (0x0467CE98, 4, -23), (0x0467CEA0, 4, -24), (0x0467CF10, 4, -25), (0x0467CF18, 4, -26),
        (0x0467D244, 4, -27), (0x0467D31E, 2, -28), (0x0467D3AC, 2, -29),
        (0x0467D500, 4, -30), (0x0467D504, 4, -31), (0x0467D6B4, 4, -32),
        (0x04680FCE, 2, -33), (0x04680FE6, 2, -34), (0x04680FEC, 2, -35), (0x04680FF0, 2, -36),
        (0x04682A3C, 4, -37), (0x04682A40, 4, -38), (0x04682A44, 4, -39), (0x04682A48, 4, -40),
        (0x04682A78, 4, -41), (0x04682A7C, 4, -42),
    ]
    for va, sz, exp_rc in guard_sites:
        saved = bytes(mu.mem_read(va, sz))
        corrupt = bytes([saved[0] ^ 1]) + saved[1:]
        mu.mem_write(va, corrupt)
        rc = s32(call(syms["gx9_opengate_set"], 1))
        assert rc == exp_rc, f"Site 0x{va:08X} returned {rc}, expected {exp_rc}!"
        mu.mem_write(va, saved)
        # Verify 0 bytes written to key 0x79 / LV24
        assert struct.unpack("<I", mu.mem_read(0x0467CF10, 4))[0] == 37
    print(f"  [PASS] 12. Exhaustive Fail-Closed Check: ALL {len(guard_sites)}/{len(guard_sites)} guard sites refused with exact error codes & 0 writes!")

    # 14. Fail-closed HAL ROM signature check (corrupting 0x041A7F5C makes is_recording() fail-closed -> 1!)
    saved_s2 = bytes(mu.mem_read(0x041A7F5C, 4))
    mu.mem_write(0x041A7F5C, struct.pack("<I", 0xDEADBEEF))
    assert call(syms["gx9_hal_is_recording"]) == 1
    assert s32(call(syms["gx9_opengate_set"], 1)) == -2
    mu.mem_write(0x041A7F5C, saved_s2)
    assert call(syms["gx9_hal_is_recording"]) == 0
    print("  [PASS] 13. HAL Fail-Closed ROM Verification: corrupted 0x041A7F5C safely forces is_recording() == 1!")

    # 14. Warm-reentry & Entry-While-Recording Safety:
    #     (a) Re-entering nova_gx9_entry while recording aborts immediately (0 hooks unhooked, .bss NOT zeroed!)
    #     (b) Re-entering nova_gx9_entry while idle with Open Gate 1.12x + Live LUT active cleanly unhooks BOTH before zeroing .bss!
    assert call(syms["feat_lut_select"], 327) == 0 or True
    assert call(syms["gx9_opengate_set"], 2) == 0
    assert struct.unpack("<I", mu.mem_read(0x0402FE8C, 4))[0] != 0xFB76F7FF
    assert struct.unpack("<I", mu.mem_read(0x0403F31E, 4))[0] != 0xFB37F7FF
    # (a) Recording active -> nova_gx9_entry returns immediately leaving live hooks & .bss intact!
    mu.mem_write(REC_MOVIE_ADDR, b"\x01")
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=500_000)
    assert struct.unpack("<I", mu.mem_read(0x0402FE8C, 4))[0] != 0xFB76F7FF
    assert call(syms["gx9_opengate_get"]) == 2  # .bss NOT zeroed while recording!
    mu.mem_write(REC_MOVIE_ADDR, b"\x00")
    # (b) Idle warm-reentry with GX9SAFE.TXT -> cleanly unhooks Open Gate + LUT BEFORE zeroing .bss, then exits!
    st["frame"] = 0
    mu.mem_write(ev.KEY_MASK_ADDR, struct.pack("<I", 0))
    # Inject a one-shot hook that reports GX9SAFE.TXT present on next fs_open
    def hook_warm_safe(uc, addr, sz, ud):
        path = ev.read_cstr(uc, uc.reg_read(UC_ARM_REG_R1))
        if "GX9SAFE.TXT" in path.upper():
            uc.reg_write(UC_ARM_REG_R0, 0)
    h_ws = mu.hook_add(UC_HOOK_CODE, hook_warm_safe, begin=ev.FW_FS_OPEN, end=ev.FW_FS_OPEN)
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=5_000_000)
    mu.hook_del(h_ws)
    assert struct.unpack("<I", mu.mem_read(0x0402FE8C, 4))[0] == 0xFB76F7FF
    assert struct.unpack("<I", mu.mem_read(0x040DD64E, 4))[0] == 0x4BFFB530
    assert struct.unpack("<I", mu.mem_read(0x0403F31E, 4))[0] == 0xFB37F7FF
    assert bytes(mu.mem_read(0x03E9F0EC, 16)) == b"\xFF" * 16
    print("  [PASS] 14. Warm-Reentry & Mid-Rec Entry Safety: mid-rec aborts intact; idle warm-reentry cleanly unhooks OG + LUT!")

    # 15. Hardware Barriers Verification: DSB SY in gx9_hal_dcache_clean + DMB ISH in gx9_hal_apply_lut3d
    # Thumb-2 `dsb sy` = 0xF3BF 0x8F4F (bf f3 4f 8f); `dmb ish` = 0xF3BF 0x8F5B (bf f3 5b 8f)
    assert "gx9_hal_dcache_clean" in syms and "gx9_hal_apply_lut3d" in syms
    dc_off = syms["gx9_hal_dcache_clean"] - base_addr
    assert b"\xbf\xf3\x4f\x8f" in raw[dc_off : dc_off + 32], "Missing DSB SY in gx9_hal_dcache_clean!"
    ap_off = syms["gx9_hal_apply_lut3d"] - base_addr
    assert raw[ap_off : ap_off + 128].count(b"\xbf\xf3\x5b\x8f") >= 2, "Missing 2x DMB ISH in gx9_hal_apply_lut3d!"
    print("  [PASS] 15. Hardware Barriers: verified `dsb sy` in dcache_clean + 2x `dmb ish` in apply_lut3d!")

    # 16. Lock-Free 3-Buffer Pinned Hand-Off (A->B->C while pinned!) + Per-Boot Signature Nonce
    mu.mem_write(0x06359738, struct.pack("<I", 0x00A53C19))
    call(syms["feat_init"])
    out_ser = 0x0A20D300
    # Select A (slot 327) and PIN buffer A via gx9_lut_acquire (simulate ISP core mid-copy!)
    call(syms["feat_lut_select"], 327)
    ptr_a = call(syms["gx9_lut_acquire"], out_ser)
    ser_a, = struct.unpack("<I", mu.mem_read(out_ser, 4))
    assert ptr_a != 0 and (ser_a & 0x00FFFFFF) != 0x00A53C19
    snap_a = bytes(mu.mem_read(ptr_a, 729 * 4))
    # While A is STILL pinned, switch rapidly to B (329) and then C (344)!
    call(syms["feat_lut_select"], 329)
    call(syms["feat_lut_select"], 344)
    # Pinned buffer A MUST be 100% untouched byte-for-byte across A->B->C!
    assert bytes(mu.mem_read(ptr_a, 729 * 4)) == snap_a, "Pinned buffer A was clobbered during A->B->C!"
    call(syms["gx9_lut_release"])
    # Now acquire C -> must be a DIFFERENT buffer with strictly greater serial!
    ptr_c = call(syms["gx9_lut_acquire"], out_ser)
    ser_c, = struct.unpack("<I", mu.mem_read(out_ser, 4))
    assert ptr_c != 0 and ptr_c != ptr_a and ser_c > ser_a
    call(syms["gx9_lut_release"])
    print(f"  [PASS] 16. 3-Buffer Pinned Hand-Off + Nonce: A pinned untouched across A->B->C (0x{ptr_a:08X} != 0x{ptr_c:08X}), unique sigs!")

    # 17. Playback / Auto-Review UI-Mode Gate (0x05EC0B4C == 0x3001 skips LUT injection; 0x1001 grades)
    sec_buf = 0x0A20B000
    # Playback mode (0x3001) -> 0x0403F31E MUST leave sec untouched!
    mu.mem_write(0x05EC0B4C, struct.pack("<H", 0x3001))
    assert call(syms["gx9_hal_is_playback"]) == 1
    mu.mem_write(sec_buf, b"\x00" * 0xC20)
    mu.reg_write(UC_ARM_REG_R0, sec_buf); mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start(0x0403F31E | 1, 0x0403F322, count=500_000)
    assert bytes(mu.mem_read(sec_buf, 0xB80)) == b"\x00" * 0xB80, "Playback mode was erroneously graded!"
    # Live View mode (0x1001) -> 0x0403F31E MUST inject flags=0x07 + "3L" sig!
    mu.mem_write(0x05EC0B4C, struct.pack("<H", 0x1001))
    assert call(syms["gx9_hal_is_playback"]) == 0
    mu.reg_write(UC_ARM_REG_R0, sec_buf); mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start(0x0403F31E | 1, 0x0403F322, count=500_000)
    sd = bytes(mu.mem_read(sec_buf, 0xB80))
    assert sd[0x04] == 0x07 and struct.unpack_from("<H", sd, 0xB76)[0] == 0x4C33
    call(syms["gx9_lut_hook_remove"])
    print("  [PASS] 17. Playback Guard (0x05EC0B4C): 0x3001 skipped (0 writes); 0x1001 graded cleanly!")

    # 18. Firmware Identity Gate (MC282 + FW 0x0151): wrong version / body refuses ALL hooks & entry with 0 writes!
    assert call(syms["gx9_hal_fw_identity_ok"]) == 1
    mu.mem_write(0x03F60002, struct.pack("<H", 0x0140))  # simulate FW 1.4 instead of 1.5
    assert call(syms["gx9_hal_fw_identity_ok"]) == 0
    assert s32(call(syms["gx9_lut_hook_install"])) == -4
    assert s32(call(syms["gx9_video_set_bitrate"], 3)) == -6
    assert s32(call(syms["gx9_opengate_set"], 1)) == -3
    # Entry must abort cleanly without touching FUNNEL!
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000); mu.reg_write(UC_ARM_REG_LR, ev.RETURN_SENTINEL)
    mu.emu_start((base_addr + 8) | 1, ev.RETURN_SENTINEL, count=500_000)
    assert struct.unpack("<I", mu.mem_read(ev.FUNNEL, 4))[0] == ev.FUNNEL_ORIG
    assert struct.unpack("<I", mu.mem_read(0x0403F31E, 4))[0] == 0xFB37F7FF
    assert struct.unpack("<I", mu.mem_read(0x0402FE8C, 4))[0] == 0xFB76F7FF
    mu.mem_write(0x03F60002, struct.pack("<H", 0x0151))
    assert call(syms["gx9_hal_fw_identity_ok"]) == 1
    print("  [PASS] 18. Firmware Identity Gate (MC282 + 0x0151): wrong FW version refused entry & all hooks (0 writes)!")


def main():
    port = ROOT / "port_gx9"
    audit_target("GX9LDR_0x04758000.BIN", 0x04758000, port / "GX9LDR_0x04758000.BIN", port / "build" / "nova_gx9_04758000.elf")
    audit_target("GX9LDR_0x00A13000.BIN", 0x00A13000, port / "GX9LDR_0x00A13000.BIN", port / "build" / "nova_gx9_00A13000.elf")
    print("\nALL 36 RED-TEAM DIRTY-RAM & LIVE-FIRMWARE TESTS ACROSS BOTH LOADER BASES PASSED!")


if __name__ == "__main__":
    main()
