# NAJMAH-GX9 — Full 3D Film Shelf UI & Real-Time LUT Port for Panasonic Lumix DC-GX9 inspired by NOVA

Custom SD-card UI & color engine port of NOVA to the Panasonic Lumix DC-GX9 (MC282, Firmware 1.5).
Najmah (نجمة) : An Arabic word means "A Star"..

> **Experimental, RAM-only custom SD-card UI & colour engine port of [NOVA](https://github.com/frxncyyy/nova) to the Panasonic Lumix DC-GX9 / GX7 Mark III (`MC282`, Firmware 1.5).**

![Target](https://img.shields.io/badge/Target-Lumix%20DC--GX9%20(MC282%20FW%201.5)-FEB518?style=flat-square)
![Arch](https://img.shields.io/badge/Arch-ARMv7--A%20Cortex--A7%20Thumb--2-0A66C2?style=flat-square)
![Version](https://img.shields.io/badge/Version-v1.2.2%20Dev%20Preview-8B5CF6?style=flat-square)
![Status](https://img.shields.io/badge/Status-Not%20yet%20tested%20on%20camera-D97706?style=flat-square)
![Safety](https://img.shields.io/badge/Design-RAM--Only%20%7C%20Fail--Closed-D97706?style=flat-square)

---

> [!CAUTION]
> **READ BEFORE DOING ANYTHING — USE AT YOUR OWN RISK**
> - **GX9 (`MC282`, Firmware 1.5) ONLY.** Do **NOT** install on a GX80/GX85/GX7 Mark II (`MC262`) or any other body. Cross-flashing permanently bricks cameras.
> - **Status:** Verified **offline** against decrypted `GX9__V15.bin` and inside the **Unicorn ARMv7-A emulator (14/14 dirty-RAM tests passing)**, plus independently audited offline. **On-camera hardware bring-up is still required** — this is **not** a plug-and-play consumer release yet and has not been tested on a real camera.
> - **Mandatory ROM Backup First:** Never attempt any EEPROM unlock or loader flash without first exporting a full factory ROM backup (`GX9F.TXT` / `GX9A.TXT` / `GX9U.TXT`) via service mode and storing copies off the SD card.
> - **IBIS Boot-Loop Warning:** If a camera enters a reboot loop with repeated stabiliser clicking/clunking, immediately pull **both the battery and the SD card together** to prevent IBIS hardware damage.
> - **No Warranty / No Affiliation:** This project is an independent open-source reverse-engineering effort, not affiliated with or endorsed by Panasonic. No official firmware images, vendor keys, or commercial LUTs are distributed in this repository.

---

## What This Project Does

Existing GX9 community builds bring NOVA's film simulations to the GX9 with a plain text-list menu. **NOVA-GX9** ports **NOVA's full graphical UI engine and colour pipeline** to the GX9 (`864×480` panel, centered with `72 px` symmetrical stage margins):

- **Full 3D Film Shelf UI:** 3D rendered film canisters (`can.c`), shelf tabs (`COLOUR / SLIDE / B&W / CINE / LUMIX / CREATIVE`), spring carousel, tone-curve comparison, and live **24-patch ColourChecker preview** computed directly from the 9×9×9 3D LUT.
- **Live View + JPEG 3D LUT Injection (`0x0403F31E`):** Single-point Thumb-2 trampoline into the GX9 LUT apply path (`0x0403E990`) packing NOVA's 9×9×9 6-bit YCbCr tables into the Venus Engine 8-sublattice layout (`flags = 0x07`, `mode = 7`, `"3L"` change signature), cleanly restoring original bytes (`0xFB37F7FF`) when disabled.
- **Expanded LUT Capacity (`MAXLUT = 400`):** Supports NOVA's full film library plus custom Rec.709 `.cube` looks (built locally via `tools/build_ultimate_luts.py` and `tools/gx9_lut_encoder.py` into both `NOVALUTS.BIN` and 2188-byte `GX9_LUT_PAYLOAD` SD images).
- **4K Bitrate Unlocker (`0x0435F208`, Stride `0x74`):** Fail-closed, reversible RAM patch targeting the 8 4K/4:3 `@100 Mbps` entries `{9, 10, 13, 14, 19, 21, 24, 26}` (`+0x18` max, `+0x48` target, `+0x50` 48 Mbps cap multiplier `2 → 3/4`) for `100 / 125 / 150 / 200 Mbps` testing (hardware thermal/sustained rate still requires on-camera validation).
- **Community-Requested Extras:** Cinematic frame guides including **Hasselblad XPan 65:24**, **2:1 Univisium**, **2.39:1 Scope**, **1.85:1**, **4:3**, **4:5**, and **9:16**, plus customizable **AF/AE Lock** quick shortcut support.

## Screenshots

<p align="center">
  <img src="NAJMAH-GX9/screenshots/01_home.png" width="48%">
  <img src="NAJMAH-GX9/screenshots/02_film_shelf_3d.png" width="48%">
</p>

<p align="center">
  <img src="NAJMAH-GX9/screenshots/03_film_detail_curve_chart.png" width="48%">
  <img src="NAJMAH-GX9/screenshots/04_finetune.png" width="48%">
</p>

<p align="center">
  <img src="NAJMAH-GX9/screenshots/05_emu_arm_shelf.png" width="48%">
  <img src="NAJMAH-GX9/screenshots/06_emu_arm_detail.png" width="48%">
</p>

<p align="center">
  <img src="NAJMAH-GX9/screenshots/07_emu_arm_xpan_65_24.png" width="48%">
  <img src="NAJMAH-GX9/screenshots/08_live_lut_ross_leica_372.png" width="48%">
</p>

## What's New in v1.2.2 (Developer Preview)

> [!WARNING]
> **v1.2.2 is a developer preview. It has NOT been tested on a real GX9 yet.** It was checked offline only (static review against the decrypted GX9 1.5 image + Unicorn emulator). Make a **full ROM backup first**, and do your **first boot in Safe mode** (empty `GX9SAFE.TXT` on the card root). Leave 4K bitrate at stock and Open Gate off until the plain UI has been confirmed working on your camera.

- **LUT hand-off rewritten with 3 pinned buffers** (`GX9_LUT_NBUF = 3`): the live-view hook always reads a buffer the menu can't overwrite mid-copy, with `dmb ish` / cache-clean + `dsb` around every publish and a barrier between the LUT nodes and the `"3L"` signature. Stress-tested offline: 0 torn tables, 0 serial mismatches.
- **Firmware identity gate:** refuses to install any hook unless the camera reports `MC282` + firmware `1.51` (`0x0151`).
- **Per-boot signature nonce**, so a stale cached LUT signature can't be mistaken for a fresh one after power-on.
- **Playback guard:** no LUT injection while reviewing images (`0x05EC0B4C == 0x3001`).
- **Experimental 4:3 Open Gate 24p (`src/gx9_opengate.c`)** with recording / 4K-Photo guards and byte-exact stock restore. **Only the "Safe" (1.25x) variant is a reasonable first test;** the 1.12x and 1.00x variants are unproven and may give black or corrupted frames. Whether Safe records a correct 4:3 file depends on a firmware field that can only be confirmed on a real camera. All of this is RAM-only: a power cycle returns the camera to stock.
- Offline results: 33/33 stock-byte guard sites verified, 18/18 red-team emulator checks passing on both loader builds (see `NAJMAH-GX9/REDTEAM_AUDIT_REPORT.txt`). Emulator passes prove the patches apply and restore cleanly; they do **not** prove the camera records valid video.

<p align="center">
  <img src="NAJMAH-GX9/screenshots/09_video_opengate_43_24p.png" width="48%">
</p>

## Architecture & Safety Guarantees

1. **Zero Flash / Zero EEPROM Writes:** Structurally verified across the full call set — `FS_WRITE`, the update policy byte (`0x03F1801A`), and EEPROM regions have **zero references** in the compiled binary. Removing the SD card returns the camera to stock.
2. **Fail-Closed ("Refuse Rather Than Guess"):** Every hook verifies original firmware bytes before patching:
   - Display swap funnel `0x0480A442` (`0xB5704A40`) + literal `0x0480A544` (`0x07DF5BFC`) + surface record `FB_A/FB_B` (`0x09DB0800` / `0x09A2C800`).
   - 3D LUT call site `0x0403F31E` (`0xFB37F7FF`).
   - 4K encoder table `0x0435F208` (`100M / 96M / cap=2` across all 8 entries before writing any).
3. **Kill Switch & Dirty-RAM Safe:** `nova_gx9_entry` zeroes its own `.bss` (and `.far`) before reading any state, and immediately aborts without installing hooks if an empty `A:\GX9SAFE.TXT` exists on the card root.
4. **Dual Relocated Loader Builds (`GXLD` ABI):** Shipped/built for both community GX9 loader bases (`0x04758000` for `gx9-firmware-lab` and `0x00A13000` for `gx9-nova-menu` `loader_gx9.S`), with exact 8-byte `GXLD` header and `nova_gx9_entry` asserted at `ORIGIN + 8`.

---

## Verified GX9 v1.5 Firmware Anchors

| Component | Runtime VA | Original Bytes / Notes |
|---|---|---|
| `program` / `postboot1` | `0x03E80000` / `0x047F0000` | Decrypted from official `GX9__V15.bin` (`SHA-256: c08354c9...`) |
| Swap funnel (`FUNNEL`) | `0x0480A442` | `0xB5704A40` (`ldr r2,[pc,#0x100]; push {r4-r6,lr}`); literal `@0x0480A544 = 0x07DF5BFC` |
| Trampoline slot (`STUB_SLOT`) | `0x03E9F098` (display) / `0x03E9F0CC` (LUT) | Preserves `r2` on pass-through (`ldr r3, Lcont; bx r3`) |
| 3D LUT call site | `0x0403F31E` | `0xFB37F7FF` (`bl 0x0403E990`) |
| 4K Encoder Table | `0x0435F208` (stride `0x74`) | Referenced at `0x041094A0`; 4K@100M entries `{9,10,13,14,19,21,24,26}` |
| Key mask / Display record | `0x062191A8` / `0x07F98248 + 0x2C` | `1280×720` ARGB (`0xRRGGBBAA`), `864×480` visible LCD |
| Cache / IRQ (ARM mode) | `0x0432688C` / `0x04326778` / `0x043269A0` | Broadcast SMP `ICIALLUIS` + `BPIALLIS` under IRQ lock |

---

## Offline Verification (Unicorn ARMv7-A)

Run the full 14-point dirty-RAM (`0xA5A5A5A5`) test suite against your own decrypted `GX9__V15.bin` components:

```bash
python3 tools/test_gx9_lut_encoder.py
python3 tools/audit_v3_ultimate.py
```

Verified on **both** `GX9LDR_0x04758000.BIN` and `GX9LDR_0x00A13000.BIN` (`366,780 B` each):
- Exact `GXLD` header & `BASE + 8` entry alignment, `0` GX80 address leaks
- Dirty-RAM `GX9SAFE.TXT` kill-switch abort (`0` hooks touched)
- Dirty-RAM fail-closed refusal on corrupted `FUNNEL` (`0` bytes written)
- Live 3D shelf execution + 374-LUT scan + clean `FUNNEL` restoration (`0xB5704A40`)
- Swap trampoline pass-through preserving `r2 == 0x07DF5BFC`
- Live 3D LUT injection through `0x0403F31E` + clean restoration (`0xFB37F7FF`)
- 4K bitrate `100M → 200M → 100M` byte-exact round-trip

---

## Safe Bring-Up & Recovery Checklist

1. **Full ROM Backup First:** Confirm camera is **GX9 (`MC282`) v1.5**, battery **100%**. Export `GX9F.TXT` / `GX9A.TXT` / `GX9U.TXT` via service mode and save two copies off the SD card.
2. **One-Time Unlock & Card Loader:** Follow the proven [novax9 v0.1.0](https://github.com/hoangphi01/novax9) guide and verify removing the card restores a 100% stock GX9.
3. **First Boot With Kill Switch:** Match the binary (`0x04758000` or `0x00A13000`) to your installed loader, verify `SHA256SUMS.txt`, rename to `GX9LDR.BIN` alongside `NOVALUTS.BIN`, and test first with an empty `GX9SAFE.TXT` on the card root. Start with **4K Bitrate = Stock (100 Mbps)**.
4. **Emergency Recovery:**
   - **IBIS boot-loop:** Pull battery + SD card together immediately.
   - **Black screen:** Battery out ≥ 2 min → place official `GX9__V15.bin` on SD card root → insert card first → hold **`PLAYBACK + Q.MENU`** → power on → confirm firmware update.

---

## Credits & Upstream Projects

Built on top of and inspired by outstanding community research:
- [frxncyyy/nova](https://github.com/frxncyyy/nova) — Original GX80/GX85 NOVA UI, 3D canisters, and colour engine
- [hoangphi01/novax9](https://github.com/hoangphi01/novax9) — First hardware-proven GX9 film port & unlock guide
- [FuchaZ/gx9-firmware-lab](https://github.com/FuchaZ/gx9-firmware-lab) — GX9 1.5 firmware extraction, Cb/Cr LUT verification, and recovery documentation
- [angelevil-code/gx9-nova-menu](https://github.com/angelevil-code/gx9-nova-menu) — GX9 display ownership (`novahold`), `sdk/gx9.h`, and `loader_gx9.S`
- [flickering-star/lumix-firmware-research](https://github.com/flickering-star/lumix-firmware-research) — GX9 update policy & SD-plugin ABI research
