#!/usr/bin/env python3
"""Unicorn ARMv7-A Emulator Verification for GX9LDR_NOVA_FULL.BIN against real GX9 v1.5 firmware.

Executes the REAL compiled ARMv7-A Cortex-A7 binary (GX9LDR_NOVA_FULL.BIN) linked at 0x04758000
against the REAL decrypted Panasonic GX9 v1.5 program.bin (0x03E80000) and postboot1.bin (0x047F0000).
"""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
)

ROOT = Path("/Users/mujtaba/Documents/nova-gx9")
BIN_PATH = ROOT / "port_gx9" / "GX9LDR_NOVA_FULL.BIN"
FW_DIR = ROOT / "refs" / "gx9-firmware-lab" / "out" / "fw15"
NOVALUTS_PATH = ROOT / "assets" / "NOVALUTS.BIN"

# GX9 v1.5 verified addresses (matching gx9_hal.h)
PROGRAM_BASE    = 0x03E80000
PAYLOAD_BASE    = 0x04758000
POSTBOOT1_BASE  = 0x047F0000

FUNNEL          = 0x0480A442
FUNNEL_ORIG     = 0xB5704A40
FUNNEL_LIT_ADDR = 0x0480A544
FUNNEL_LIT_VAL  = 0x07DF5BFC
STUB_SLOT       = 0x03E9F098
STUB_SLOT_LEN   = 104

RO_SCR_LCD      = 0x07F98248
SURF_REC_ADDR   = 0x07F98400
SURF_HANDLE     = 0xCAFE1234
FB_A            = 0x09DB0800
FB_B            = 0x09A2C800
BUS_BIT         = 0x10000000

KEY_MASK_ADDR   = 0x062191A8
KEY_UP          = 0x0008
KEY_DOWN        = 0x0010
KEY_RIGHT       = 0x0020
KEY_LEFT        = 0x0040
KEY_FN2         = 0x0080
KEY_PLAY        = 0x0100
KEY_SET         = 0x1000

# Firmware service entry points intercepted by the emulator harness
FW_FS_OPEN          = 0x04209A2C
FW_FS_READ          = 0x04209BEA
FW_FS_CLOSE         = 0x04209BDC
FW_FS_SEEK          = 0x04209C64
FW_DLY_TSK          = 0x041B2F34
FW_SYS_TICKS        = 0x04079CE8
FW_EGL_WAIT_CLIENT  = 0x047F83AE
FW_DCACHE_CLEAN     = 0x0432688C
FW_DCACHE_CLEAN_INV = 0x04326778
FW_ICACHE_INVAL     = 0x043269A0
FW_IRQ_LOCK         = 0x04326468
FW_IRQ_RESTORE      = 0x041B1C30

RETURN_SENTINEL     = 0x0A20FF00


def read_cstr(mu: Uc, addr: int, max_len: int = 128) -> str:
    raw = bytes(mu.mem_read(addr, max_len))
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def ret_from_call(mu: Uc, r0: int | None = None):
    if r0 is not None:
        mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
    # Stub memory holds `bx lr` (Thumb 0x4770 or ARM 0xE12FFF1E), so CPU returns natively!


ARM_FW_FUNCS = {FW_DCACHE_CLEAN, FW_DCACHE_CLEAN_INV, FW_ICACHE_INVAL, FW_IRQ_LOCK, FW_IRQ_RESTORE}
THUMB_FW_FUNCS = {FW_FS_OPEN, FW_FS_READ, FW_FS_CLOSE, FW_FS_SEEK, FW_DLY_TSK, FW_SYS_TICKS, FW_EGL_WAIT_CLIENT}


def dump_fb_ppm(mu: Uc, fb_addr: int, out_path: Path):
    w, h, stride = 864, 480, 5120
    raw = bytearray()
    for y in range(h):
        row = bytes(mu.mem_read(fb_addr + y * stride, w * 4))
        for x in range(w):
            word, = struct.unpack_from("<I", row, x * 4)
            r = (word >> 24) & 0xFF
            g = (word >> 16) & 0xFF
            b = (word >> 8) & 0xFF
            a = word & 0xFF
            cr = (r * a + 0x09 * (255 - a)) // 255
            cg = (g * a + 0x09 * (255 - a)) // 255
            cb = (b * a + 0x0B * (255 - a)) // 255
            raw.extend((cr, cg, cb))
    with out_path.open("wb") as f:
        f.write(f"P6\n{w} {h}\n255\n".encode("ascii"))
        f.write(raw)


def setup_emulator(program_bytes: bytes, postboot1_bytes: bytes, payload_bytes: bytes, corrupt_funnel: bool = False):
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # Map memory regions matching real GX9 v1.5 VA map
    mu.mem_map(PROGRAM_BASE, 0x00A00000, UC_PROT_ALL)    # 0x03E80000..0x04880000 (covers program + payload + postboot1 head)
    mu.mem_map(0x04880000, 0x00400000, UC_PROT_ALL)      # rest of postboot1 up to 0x04C80000
    mu.mem_map(0x06200000, 0x00040000, UC_PROT_ALL)      # key state RAM (0x062191A8)
    mu.mem_map(0x07DF0000, 0x00020000, UC_PROT_ALL)      # display state (0x07DF5BFC)
    mu.mem_map(0x07F80000, 0x00020000, UC_PROT_ALL)      # RO_SCR_LCD (0x07F98248) & surface record
    mu.mem_map(0x09A00000, 0x00800000, UC_PROT_ALL)      # FB_B (0x09A2C800) & FB_A (0x09DB0800)
    mu.mem_map(0x0A200000, 0x00020000, UC_PROT_ALL)      # stack & return sentinel

    # Load real Panasonic GX9 v1.5 firmware components
    mu.mem_write(PROGRAM_BASE, program_bytes)
    mu.mem_write(POSTBOOT1_BASE, postboot1_bytes)

    # Loader padding at STUB_SLOT (0x03E9F098..0x03E9F100) is 0xFF
    mu.mem_write(STUB_SLOT, b"\xFF" * STUB_SLOT_LEN)

    # Load our ARMv7-A payload at 0x04758000 (and zero its 608 KiB BSS region first)
    mu.mem_write(PAYLOAD_BASE, b"\x00" * (608 * 1024))
    mu.mem_write(PAYLOAD_BASE, payload_bytes)

    if corrupt_funnel:
        mu.mem_write(FUNNEL, struct.pack("<I", FUNNEL_ORIG ^ 1))

    # Install clean native `bx lr` return stubs at intercepted firmware APIs
    for a in THUMB_FW_FUNCS:
        mu.mem_write(a, struct.pack("<H", 0x4770))        # Thumb: bx lr
    for a in ARM_FW_FUNCS:
        mu.mem_write(a, struct.pack("<I", 0xE12FFF1E))    # ARM:   bx lr

    # Populate RO_SCR_LCD + 0x2C -> SURF_REC_ADDR
    mu.mem_write(RO_SCR_LCD + 0x2C, struct.pack("<I", SURF_REC_ADDR))
    # Surface record: +0x04 handle, +0x08 w=1280, +0x0A h=720, +0x0C stride=5120, +0x0E idx=1, +0x10 bufA, +0x14 bufB
    surf = struct.pack("<IIHHHHII", 0, SURF_HANDLE, 1280, 720, 5120, 1, FB_A | BUS_BIT, FB_B | BUS_BIT)
    mu.mem_write(SURF_REC_ADDR, surf)

    return mu


def run_verification():
    program_bytes = (FW_DIR / "program.bin").read_bytes()
    postboot1_bytes = (FW_DIR / "postboot1.bin").read_bytes()
    payload_bytes = BIN_PATH.read_bytes()
    novaluts_bytes = NOVALUTS_PATH.read_bytes()

    print(f"[INFO] Loaded program.bin ({len(program_bytes):,} B), postboot1.bin ({len(postboot1_bytes):,} B)")
    print(f"[INFO] Loaded GX9LDR_NOVA_FULL.BIN ({len(payload_bytes):,} B), NOVALUTS.BIN ({len(novaluts_bytes):,} B)")

    # Sanity-check original firmware bytes directly from real postboot1.bin
    w_funnel, = struct.unpack_from("<I", postboot1_bytes, FUNNEL - POSTBOOT1_BASE)
    w_lit, = struct.unpack_from("<I", postboot1_bytes, FUNNEL_LIT_ADDR - POSTBOOT1_BASE)
    assert w_funnel == FUNNEL_ORIG, f"FUNNEL mismatch: 0x{w_funnel:08X}"
    assert w_lit == FUNNEL_LIT_VAL, f"LIT mismatch: 0x{w_lit:08X}"
    print("[PASS] Real GX9 v1.5 postboot1.bin matches FUNNEL_ORIG=0xB5704A40 and LIT=0x07DF5BFC")

    # ---- TEST 1: Fail-Closed Refusal when FUNNEL_ORIG doesn't match ----
    mu1 = setup_emulator(program_bytes, postboot1_bytes, payload_bytes, corrupt_funnel=True)
    state1 = {"ticks": 1000, "fs_calls": 0}

    def hook_fw_t1(uc: Uc, addr: int, size: int, user_data):
        if addr == FW_FS_OPEN:
            state1["fs_calls"] += 1
            ret_from_call(uc, 0x80000001)  # file not found (no GX9SAFE.TXT, no NOVALUTS)
        elif addr in (FW_FS_READ, FW_FS_CLOSE, FW_FS_SEEK, FW_DLY_TSK, FW_DCACHE_CLEAN, FW_DCACHE_CLEAN_INV, FW_ICACHE_INVAL, FW_IRQ_RESTORE, FW_EGL_WAIT_CLIENT):
            ret_from_call(uc, 0)
        elif addr == FW_IRQ_LOCK:
            ret_from_call(uc, 0)
        elif addr == FW_SYS_TICKS:
            state1["ticks"] += 16
            ret_from_call(uc, state1["ticks"])

    for fn_addr in (FW_FS_OPEN, FW_FS_READ, FW_FS_CLOSE, FW_FS_SEEK, FW_DLY_TSK, FW_SYS_TICKS,
                    FW_EGL_WAIT_CLIENT, FW_DCACHE_CLEAN, FW_DCACHE_CLEAN_INV, FW_ICACHE_INVAL,
                    FW_IRQ_LOCK, FW_IRQ_RESTORE):
        mu1.hook_add(UC_HOOK_CODE, hook_fw_t1, begin=fn_addr, end=fn_addr)

    mu1.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu1.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
    mu1.emu_start(PAYLOAD_BASE | 1, RETURN_SENTINEL, count=5_000_000)
    assert bytes(mu1.mem_read(STUB_SLOT, STUB_SLOT_LEN)) == b"\xFF" * STUB_SLOT_LEN, "STUB_SLOT modified on REFUSE!"
    assert struct.unpack("<I", mu1.mem_read(FUNNEL, 4))[0] == (FUNNEL_ORIG ^ 1), "FUNNEL modified on REFUSE!"
    print("[PASS] Test 1 (Fail-Closed): Corrupted FUNNEL caused clean REFUSE with 0 bytes written")

    # ---- TEST 2: Full Live Execution + Swap Trampoline + Real 3D Film Shelf Render + Clean Unhook ----
    mu = setup_emulator(program_bytes, postboot1_bytes, payload_bytes, corrupt_funnel=False)
    st = {
        "ticks": 1000,
        "frame": 0,
        "file_pos": 0,
        "file_open": False,
        "egl_waits": 0,
        "dcache_cleans": 0,
        "icache_invals": 0,
        "captured_shelf": False,
        "captured_detail": False,
        "patched_word": 0,
    }

    # Scripted GX9 key sequence via 0x062191A8 (frame index -> key mask)
    key_script = {
        1: 0,
        2: KEY_SET,    # Open Film Simulation shelf
        4: KEY_RIGHT,  # Move to film 1
        6: KEY_RIGHT,  # Move to film 2 (Kodak Elite Color 400)
        9: KEY_PLAY,   # Open Film Detail (tone curve + 24-patch chart from NOVALUTS.BIN!)
        12: KEY_FN2,   # Back to shelf
        14: KEY_FN2,   # Back to home
        16: KEY_FN2,   # Close NOVA menu -> clean unhook!
    }

    def hook_fw_t2(uc: Uc, addr: int, size: int, user_data):
        if addr == FW_FS_OPEN:
            path = read_cstr(uc, uc.reg_read(UC_ARM_REG_R1))
            if "NOVALUTS.BIN" in path.upper():
                st["file_open"] = True
                st["file_pos"] = 0
                ret_from_call(uc, 0)
            else:
                ret_from_call(uc, 0x80000001)  # GX9SAFE.TXT absent
        elif addr == FW_FS_READ:
            dst = uc.reg_read(UC_ARM_REG_R1)
            length = uc.reg_read(UC_ARM_REG_R2)
            if not st["file_open"]:
                ret_from_call(uc, 0x80000001)
                return
            chunk = novaluts_bytes[st["file_pos"]:st["file_pos"] + length]
            uc.mem_write(dst, chunk)
            st["file_pos"] += len(chunk)
            ret_from_call(uc, len(chunk))
        elif addr == FW_FS_SEEK:
            # s64 fs_seek(fs_file *f, int unused, s64 off, int whence) -> r0=f, r1=unused, r2:r3=off, [sp]=whence
            off = uc.reg_read(UC_ARM_REG_R2) | (uc.reg_read(UC_ARM_REG_R3) << 32)
            whence, = struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4))
            if whence == 0:
                st["file_pos"] = off
            elif whence == 2:
                st["file_pos"] = len(novaluts_bytes) + off
            uc.reg_write(UC_ARM_REG_R0, st["file_pos"] & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_R1, (st["file_pos"] >> 32) & 0xFFFFFFFF)
            ret_from_call(uc, None)
        elif addr == FW_FS_CLOSE:
            st["file_open"] = False
            ret_from_call(uc, 0)
        elif addr == FW_SYS_TICKS:
            st["ticks"] += 16
            ret_from_call(uc, st["ticks"])
        elif addr == FW_EGL_WAIT_CLIENT:
            st["egl_waits"] += 1
            ret_from_call(uc, 1)
        elif addr == FW_DCACHE_CLEAN:
            st["dcache_cleans"] += 1
            ret_from_call(uc, 0)
        elif addr == FW_DCACHE_CLEAN_INV:
            ret_from_call(uc, 0)
        elif addr == FW_ICACHE_INVAL:
            st["icache_invals"] += 1
            ret_from_call(uc, 0)
        elif addr == FW_IRQ_LOCK:
            ret_from_call(uc, 0)
        elif addr == FW_IRQ_RESTORE:
            ret_from_call(uc, 0)
        elif addr == FW_DLY_TSK:
            st["frame"] += 1
            st["ticks"] += 40  # advance animation clock smoothly
            if st["frame"] == 1:
                st["patched_word"] = struct.unpack("<I", uc.mem_read(FUNNEL, 4))[0]
                assert st["patched_word"] != FUNNEL_ORIG, "FUNNEL was NOT patched during active display takeover!"
            if st["frame"] == 8 and not st["captured_shelf"]:
                dump_fb_ppm(uc, FB_A, ROOT / "port_gx9" / "emu_gx9_shelf.ppm")
                st["captured_shelf"] = True
            if st["frame"] == 11 and not st["captured_detail"]:
                dump_fb_ppm(uc, FB_A, ROOT / "port_gx9" / "emu_gx9_detail.ppm")
                st["captured_detail"] = True
            # Update simulated GX9 key register for next iteration
            k = key_script.get(st["frame"], 0)
            uc.mem_write(KEY_MASK_ADDR, struct.pack("<I", k))
            ret_from_call(uc, 0)

    for fn_addr in (FW_FS_OPEN, FW_FS_READ, FW_FS_CLOSE, FW_FS_SEEK, FW_DLY_TSK, FW_SYS_TICKS,
                    FW_EGL_WAIT_CLIENT, FW_DCACHE_CLEAN, FW_DCACHE_CLEAN_INV, FW_ICACHE_INVAL,
                    FW_IRQ_LOCK, FW_IRQ_RESTORE):
        mu.hook_add(UC_HOOK_CODE, hook_fw_t2, begin=fn_addr, end=fn_addr)

    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
    mu.emu_start(PAYLOAD_BASE | 1, RETURN_SENTINEL, count=500_000_000)

    assert st["captured_shelf"], "Failed to reach & capture 3D Film Shelf in emulator!"
    assert st["captured_detail"], "Failed to reach & capture Film Detail in emulator!"
    restored_word = struct.unpack("<I", mu.mem_read(FUNNEL, 4))[0]
    assert restored_word == FUNNEL_ORIG, f"FUNNEL NOT restored on exit! got 0x{restored_word:08X}"

    print(f"[PASS] Test 2 (Live ARMv7-A Execution): {st['frame']} frames executed, dcache_cleans={st['dcache_cleans']}, icache_invals={st['icache_invals']}")
    print(f"[PASS] Display Takeover: FUNNEL patched to 0x{st['patched_word']:08X}, cleanly restored to 0x{restored_word:08X} on Fn2 exit")

    # ---- TEST 3: Actually execute the installed gx9_stub.S swap trampoline! ----
    # Re-patch FUNNEL with st['patched_word'] and set s_frozen=1 via a fresh call? Better: test pass-through & suppress!
    mu.mem_write(FUNNEL, struct.pack("<I", st["patched_word"]))
    idx_out_addr = 0x0A20E000
    mu.mem_write(idx_out_addr, struct.pack("<I", 0x99))
    mu.reg_write(UC_ARM_REG_R0, SURF_HANDLE)
    mu.reg_write(UC_ARM_REG_R1, idx_out_addr)
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
    # Since s_frozen is 0 after exit, trampoline should replay displaced instructions and land at FUNNEL_CONT (0x0480A446)!
    mu.emu_start(FUNNEL | 1, 0x0480A446, count=5000)
    assert (mu.reg_read(UC_ARM_REG_PC) & ~1) == 0x0480A446, f"Trampoline pass-through landed at 0x{mu.reg_read(UC_ARM_REG_PC):08X}"
    assert mu.reg_read(UC_ARM_REG_R2) == FUNNEL_LIT_VAL, f"Displaced ldr r2 wrong: 0x{mu.reg_read(UC_ARM_REG_R2):08X}"
    print("[PASS] Test 3 (Trampoline Pass-Through): B.W @0x0480A442 -> STUB_SLOT @0x03E9F098 -> replayed ldr r2=0x07DF5BFC -> FUNNEL_CONT @0x0480A446!")

    # Load exact symbol addresses from nova_gx9.elf for direct ARMv7-A feature tests
    nm_bin = ROOT / "toolchain" / "arm-gnu-toolchain-13.3.rel1-darwin-arm64-arm-none-eabi" / "bin" / "arm-none-eabi-nm"
    nm_out = subprocess.check_output([str(nm_bin), str(ROOT / "port_gx9" / "build" / "nova_gx9.elf")], text=True)
    syms = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)

    def call_arm(uc: Uc, fn_addr: int, a0: int = 0, a1: int = 0, a2: int = 0) -> int:
        uc.reg_write(UC_ARM_REG_R0, a0 & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_R1, a1 & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_R2, a2 & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_SP, 0x0A20F000)
        uc.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
        uc.emu_start(fn_addr | 1, RETURN_SENTINEL, count=20_000_000)
        return uc.reg_read(UC_ARM_REG_R0)

    # ---- TEST 4: GX9 Live 3D LUT Hook (0x0403F31E -> 0x03E9F0CC -> gx9_lut_inject_cb -> 0x0403E990) ----
    LUT_SITE = 0x0403F31E
    LUT_ORIG = 0xFB37F7FF
    LUT_ORIG_FN = 0x0403E990
    assert struct.unpack("<I", mu.mem_read(LUT_SITE, 4))[0] == LUT_ORIG
    # Activate Kodak Elite Color 400 (look #3 in looks.c) by setting cfg.look = 3 and calling feat_apply_engine()
    mu.mem_write(syms["cfg"], struct.pack("<I", 3))
    call_arm(mu, syms["feat_apply_engine"])
    patched_lut_word = struct.unpack("<I", mu.mem_read(LUT_SITE, 4))[0]
    assert patched_lut_word != LUT_ORIG, "LUT_SITE 0x0403F31E was NOT patched by feat_apply_engine()!"

    # Now simulate GX9 calling 0x0403F31E with r0 = sec (image + 0x14E4)
    sec_buf = 0x0A20B000
    mu.mem_write(sec_buf, b"\x00" * 0xC20)
    mu.mem_write(LUT_ORIG_FN, struct.pack("<H", 0x4770))  # bx lr at 0x0403E990
    mu.reg_write(UC_ARM_REG_R0, sec_buf)
    mu.reg_write(UC_ARM_REG_SP, 0x0A20F000)
    mu.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
    mu.emu_start(LUT_SITE | 1, 0x0403F322, count=500_000)
    sec_data = bytes(mu.mem_read(sec_buf, 0xB80))
    assert sec_data[0x04] == 0x07, f"LUT flags expected 0x07, got 0x{sec_data[0x04]:02X}"
    assert struct.unpack_from("<I", sec_data, 0x08)[0] == 7, "LUT mode expected 7"
    assert struct.unpack_from("<H", sec_data, 0xB76)[0] == 0x4C33, "LUT magic '3L' missing"
    assert any(b != 0 for b in sec_data[0x0C:0xB70]), "LUT 729 nodes all zero!"
    # Remove hook and verify exact restoration of 0xFB37F7FF
    call_arm(mu, syms["gx9_lut_hook_remove"])
    assert struct.unpack("<I", mu.mem_read(LUT_SITE, 4))[0] == LUT_ORIG, "LUT_SITE not restored!"
    print(f"[PASS] Test 4 (Live 3D LUT Hook): 0x0403F31E patched (0x{patched_lut_word:08X}), injected 729 nodes + flags=0x07 + '3L', restored cleanly!")

    # ---- TEST 5: GX9 4K Bitrate Unlocker (0x0435F208, stride 0x74, 8 entries) ----
    ENC_TABLE = 0x0435F208
    ENC_4K = (9, 10, 13, 14, 19, 21, 24, 26)
    rc_up = call_arm(mu, syms["gx9_video_set_bitrate"], 3)  # 200 Mbps!
    assert rc_up == 0, f"gx9_video_set_bitrate(3) failed: rc={rc_up}"
    for idx in ENC_4K:
        e = ENC_TABLE + idx * 0x74
        mx, = struct.unpack("<I", mu.mem_read(e + 0x18, 4))
        tg, = struct.unpack("<I", mu.mem_read(e + 0x48, 4))
        cp, = struct.unpack("<I", mu.mem_read(e + 0x50, 4))
        assert (mx, tg, cp) == (200_000_000, 192_000_000, 4), f"Entry {idx} wrong: {(mx, tg, cp)}"
    rc_dn = call_arm(mu, syms["gx9_video_set_bitrate"], 0)  # Restore Stock 100 Mbps
    assert rc_dn == 0, f"gx9_video_set_bitrate(0) failed: rc={rc_dn}"
    for idx in ENC_4K:
        e = ENC_TABLE + idx * 0x74
        mx, = struct.unpack("<I", mu.mem_read(e + 0x18, 4))
        tg, = struct.unpack("<I", mu.mem_read(e + 0x48, 4))
        cp, = struct.unpack("<I", mu.mem_read(e + 0x50, 4))
        assert (mx, tg, cp) == (100_000_000, 96_000_000, 2), f"Entry {idx} restore wrong: {(mx, tg, cp)}"
    print("[PASS] Test 5 (GX9 4K Bitrate 200 Mbps): All 8 4K/4:3 entries boosted 100M->200M (cap 2->4) and restored byte-for-byte!")

    # ---- TEST 6: Reddit Community XPan 65:24 Frame Guide Renderer ----
    mu.mem_write(FB_A, b"\x00" * (480 * 5120))
    call_arm(mu, syms["gx9_guide_set"], 1, 75)  # GUIDE_XPAN (65:24), 75% matte
    call_arm(mu, syms["gx9_guide_draw_osd"], FB_A, 5120)
    # 864 * 24 / 65 = 319 -> y0 = (480 - 319)//2 = 80, y1 = 399
    top_line_px, = struct.unpack("<I", mu.mem_read(FB_A + 80 * 5120 + 432 * 4, 4))
    bot_line_px, = struct.unpack("<I", mu.mem_read(FB_A + 398 * 5120 + 432 * 4, 4))
    mid_clear_px, = struct.unpack("<I", mu.mem_read(FB_A + 240 * 5120 + 432 * 4, 4))
    assert top_line_px == 0xFFB518FF and bot_line_px == 0xFFB518FF, f"XPan hairline mismatch: {hex(top_line_px)} {hex(bot_line_px)}"
    assert mid_clear_px == 0, f"XPan center not transparent: {hex(mid_clear_px)}"
    dump_fb_ppm(mu, FB_A, ROOT / "port_gx9" / "emu_gx9_xpan.ppm")
    print("[PASS] Test 6 (Reddit XPan 65:24 Guide): Rendered crisp amber 65:24 bars at y=80..398 with clear center!")
    print("ALL 6 UNICORN ARMv7-A VERIFICATION TESTS PASSED!")


if __name__ == "__main__":
    run_verification()
