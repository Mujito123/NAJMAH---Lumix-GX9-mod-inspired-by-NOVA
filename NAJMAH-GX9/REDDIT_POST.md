Title: [WIP / Emulator-Verified] I ported NOVA's full 3D Film Shelf UI + Live 3D LUT + 4K Bitrate unlocker + XPan 65:24 guides to the Lumix GX9 (FW 1.5)

Hey r/Lumix!

I'm a CS student and a huge fan of **NOVA** (by frxncyyy on the GX80/GX85) and the recent **NOVAX9** work bringing film looks to the GX9. While NOVAX9 already gets film simulations running on a real GX9 with a simple list UI, I wanted to tackle the harder engineering challenge: **porting NOVA's actual full graphical UI engine** (the 3D film canisters shelf, tone curve + 24-patch colour chart detail screens, Live LUT browser, and fine-tune) to the **Panasonic Lumix DC-GX9 (MC282, FW 1.5)**.

### What I built & verified so far (offline + Unicorn ARMv7-A emulator)
- **Full NOVA 3D UI Engine on GX9 (`864×480` centered):** Compiled NOVA's original C renderer, 3D canisters (`can.c`), Barlow fonts, and colour engine for ARMv7-A Cortex-A7 Thumb-2 (`359 KB` binary, `561.5 KiB` total RAM inside the `608 KiB` slot), centered with `72 px` symmetrical margins on the GX9's `864×480` LCD.
- **Fail-Closed Display Takeover (`0x0480A442`) + Bug Fix:** Implemented the swap-funnel suppression trampoline and caught/fixed a register-clobber bug (`r2` vs `r3` on pass-through) plus dirty-RAM `.bss`/`.far` zeroing and exact `GXLD` header alignment (`BASE + 8`). Built dual relocated binaries for both community loader bases (`0x04758000` and `0x00A13000`).
- **Single-Point Live 3D LUT Hook (`0x0403F31E`):** Wired NOVA's 9×9×9 6-bit YCbCr LUT engine directly into the GX9 LUT apply call site (`bl 0x0403E990`) with clean byte-for-byte restoration when turned off.
- **Expanded LUT Capacity (`MAXLUT = 400`):** Supports NOVA's full 326-LUT library plus custom `.cube` packs (locally built into `NOVALUTS.BIN` and 2188-byte `GX9_LUT_PAYLOAD` records).
- **4K Bitrate Unlocker (`0x0435F208`, stride `0x74`):** Located the GX9 4K H.264 encoder table directly inside decrypted `GX9__V15.bin` `program.bin` (matching GX80's `ENC_4K` indices `{9,10,13,14,19,21,24,26}`, `+0x18=100M`, `+0x48=96M`, `+0x50=cap 2`) and added a fail-closed, reversible `100 / 125 / 150 / 200 Mbps` patch. *(Note: GX9's H.264 hardware encoder is 8-bit 4:2:0 in silicon, so 10-bit isn't possible—in-camera 3D LUT + higher bitrate is the real ceiling.)*
- **r/Lumix Wishlist Extras:** Added **Hasselblad XPan 65:24**, **2:1 Univisium**, **2.39:1**, **1.85:1**, **4:3**, **4:5**, and **9:16** frame guides plus customizable **AF/AE Lock** shortcut support.
- **Verification:** Ran a **14-point dirty-RAM (`0xA5`) Unicorn ARMv7-A test suite** against real decrypted `GX9__V15.bin` (`program.bin` + `postboot1.bin`) — all 14 tests pass on both loader bases, and static call-graph inspection confirms **zero `FS_WRITE`, zero EEPROM, and zero Flash write paths** (100% RAM-only; card out = stock).

### Important Honesty & Safety Disclaimers (PLEASE READ)
- **Not hardware-proven yet:** Everything above is **offline & Unicorn ARMv7-A emulator-verified**, NOT yet photographed on real GX9 silicon. Runtime hardware details (sustained 150–200 Mbps thermal limits, confirming `LEFT/RIGHT/Fn2/PLAY` key bitmasks, and live display bring-up) still need careful on-camera testing—ideally on a secondary/sacrificial GX9.
- **Use entirely at your own risk.** Firmware modification can brick your camera.
- **GX9 (`MC282`) Firmware 1.5 ONLY.** Never run GX9 builds on a GX80/GX85 or vice versa.
- **ROM Backup First (Non-Negotiable):** Before any one-time EEPROM unlock / loader install (e.g., via the `novax9` guide), always take a full ROM backup (`GX9F.TXT / GX9A.TXT / GX9U.TXT`) in service mode and keep two copies off your SD card.
- **IBIS Boot-Loop Warning:** If a camera ever gets stuck rebooting with repeated IBIS clicking, pull the **battery AND SD card together immediately**.
- **No Panasonic firmware, vendor keys, or copyrighted LUT packs are distributed**—everything builds locally from your own files.

### Huge Credits
Standing on the shoulders of giants: massive thanks to `frxncyyy` (NOVA), `hoangphi01` (NOVAX9), `FuchaZ` (`gx9-firmware-lab`), `angelevil-code` (`gx9-nova-menu`), and `flickering-star` (`lumix-firmware-research`) for making Lumix reverse engineering open and safe.

Happy to share the GitHub repo, screenshots of the emulated GX9 VRAM renders, and answer any technical questions—and if anyone with a spare GX9 + ROM backup wants to help with read-only key/display bring-up tests, I'd love to collaborate!
