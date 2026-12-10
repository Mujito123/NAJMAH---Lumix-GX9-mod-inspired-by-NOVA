#!/usr/bin/env python3
"""Build NOVALUTS_ULTIMATE.BIN (326 original NOVA + 46 curated Leica/Hasselblad/Ross/Ricoh/Fuji/Pentax/Cinema = 372 LUTs).

Uses the Cb/Cr-verified 9x9x9 YCbCr converter (with LUT_3D_INPUT_RANGE support for Fujifilm 3513DI D55)
and places all 46 custom looks in NOVA's 'My LUTs' group (group 11, LUT_GROUP_CARD).
"""
from __future__ import annotations

import importlib.util
import struct
import sys
from pathlib import Path

ROOT = Path("/Users/mujtaba/Documents/nova-gx9")
ORIG_PACK = ROOT / "assets" / "NOVALUTS_ORIG_326.BIN"
OUT_PACK = ROOT / "assets" / "NOVALUTS_ULTIMATE.BIN"
OUT_DIR = ROOT / "port_gx9" / "ultimate_luts"

UP = ROOT / "user_luts_inbox" / "uploaded"
DL = Path("/Users/mujtaba/Downloads")
RICOH = DL / "Ricoh 2"
ALLRAD = DL / "ALLRAD | FREE LUT + Lightroom Preset"
COLOR = Path("/Users/mujtaba/Documents/ملفاتي/صناعة افلام/تلوين Color Grading")


def find_file(base: Path, name: str) -> Path:
    p = base / name
    if p.exists():
        return p
    hits = [h for h in base.rglob(name) if "__MACOSX" not in h.parts and not h.name.startswith("._")]
    if hits:
        return hits[0]
    return p


# 46 Curated Best Photo & Cinema Looks (Ross, Leica, Hasselblad, Ricoh GR, Fujifilm, Pentax, Cinema)
ULTIMATE_LOOKS = [
    # --- Ross and His JPEGs (4) ---
    ("Ross Orion",         UP / "Orion.cube"),
    ("Ross Spice",         UP / "third spice.cube"),
    ("Ross Maku",          DL / "Maku_rossandhisjpegs.cube"),
    ("Ross Mara",          DL / "Mara_rossandhisjpegs.cube"),
    # --- Leica Official Looks + Leica M9 + Greg Williams (15) ---
    ("Leica Classic",      UP / "LEICA CLS.cube"),
    ("Leica Contemp",      UP / "LEICA CNT.cube"),
    ("Leica Eternal",      UP / "LEICA ETN.cube"),
    ("Leica Natural",      UP / "LEICA NAT.cube"),
    ("Leica Vivid",        UP / "LEICA VIV.cube"),
    ("Leica Selenium",     UP / "LEICA SLV.cube"),
    ("Leica Sepia",        UP / "LEICA SEP.cube"),
    ("Leica Teal",         UP / "LEICA TEL.cube"),
    ("Leica Selective",    UP / "LEICA SEL.cube"),
    ("Leica Instant",      UP / "LEICA IA.cube"),
    ("Leica BW HC",        find_file(RICOH, "LEICA BW HC.cube")),
    ("Leica BW Nat",       find_file(RICOH, "LEICA BW NAT.cube")),
    ("Leica Chrome",       find_file(RICOH, "LEICA CHR.cube")),
    ("Leica M9 Std",       find_file(RICOH, "Leica_M9_STD_33_Rec709.cube")),
    ("Greg Williams BW",   UP / "GREG WLM.cube"),
    # --- Hasselblad HNCS (2) ---
    ("Hasselblad HNCS",    UP / "Hasselblad_HNCS_33_Rec709.cube"),
    ("Hasselblad HC",      UP / "Hasselblad_HNCS_HiContrast_33_Rec709.cube"),
    # --- Ricoh GR Street Classics (4) ---
    ("Ricoh GR2 Posi",     DL / "Ricoh_GR2_POSI_33_Rec709.cube"),
    ("Ricoh GR2 Vivid",    find_file(RICOH, "Ricoh_GR2_VIVID_33_Rec709.cube")),
    ("Ricoh GR2 HiBW",     find_file(RICOH, "Ricoh_GR2_HiBW_33_Rec709.cube")),
    ("Ricoh GRD Retro",    find_file(RICOH, "GRD R.cube")),
    # --- Fujifilm Best Photo Looks (6) ---
    ("Fuji NostalgicNeg",  DL / "nostalgic_neg.cube"),
    ("Fuji ClassicNeg",    DL / "classic_neg.cube"),
    ("Fuji Astia",         DL / "astia.cube"),
    ("Fuji Provia Std",    DL / "Provia_Std.cube"),
    ("Fuji Velvia v2",     DL / "Velvia_Vivid_v2.cube"),
    ("Fuji 3513DI D55",    UP / "Fujifilm 3513DI D55.cube"),
    # --- Pentax Cult Classics (4) ---
    ("Pentax Satobi",      find_file(RICOH, "Pentax_Satobi_33_Rec709.cube")),
    ("Pentax Reversal",    find_file(RICOH, "Pentax_ReversalFilm_33_Rec709.cube")),
    ("Pentax Bleach",      find_file(RICOH, "Pentax_BleachBypass_33_Rec709.cube")),
    ("Pentax Gold",        find_file(RICOH, "Pentax_Gold_33_Rec709.cube")),
    # --- Street & Film Favorites (3) ---
    ("Everyday Portra",    DL / "everyday_portra.cube"),
    ("Obsidian",           DL / "Obsidian.cube"),
    ("ALLRAD Pacific",     find_file(ALLRAD, "16_FILM_Pacific.cube")),
    # --- Curated Cinema Photo Looks from Color Grading (10) ---
    ("The Creator EM",     COLOR / "The Creator" / "'The Creator' film EM.cube"),
    ("Gladiator 35mm",     COLOR / "Gladiator" / "Gladiator film stock.cube"),
    ("Se7en Film",         COLOR / "Seven" / "se7en film stock.cube"),
    ("Vision3 250D R709",  COLOR / "Analogica Lab - Kodak Vision3 250D" / "Analogica Lab - Kodak Vision3 250D" / "ANALOGICAV3K250D for Rec709 www.analogicalab.com.cube"),
    ("FilmVision II",      COLOR / "FilmVision_II_Davinci_Powergrade_LUT" / "FilmVision II Davinci Powergrade + LUT" / "luts" / "FilmVision II" / "FV2 Rec.709.cube"),
    ("Maximus 2393",       COLOR / "Gladiator" / "MAXIMUS 2393 Print.cube"),
    ("Maximus Density",    COLOR / "Maximus" / "MAXIMUS (curve & density).cube"),
    ("CineVista 148",      COLOR / "CINEVISTA_Film_Emulation___40_Powergrades___Lut_Pack__41_" / "CINEVISTA Film Emulation" / "Premiere_FCP" / "148 LUT" / "CINEVISTA 148 Premiere Rec.709.cube"),
    ("CineVista 219",      COLOR / "CINEVISTA_Film_Emulation___40_Powergrades___Lut_Pack__41_" / "CINEVISTA Film Emulation" / "Premiere_FCP" / "219 LUT" / "CINEVISTA 219 Premiere Rec.709.cube"),
    ("CineVista 958 BW",   COLOR / "CINEVISTA_Film_Emulation___40_Powergrades___Lut_Pack__41_" / "CINEVISTA Film Emulation" / "Premiere_FCP" / "958 LUT" / "CINEVISTA 958 Premiere Rec.709.cube"),
]

TOP10_GX9_SLOTS = {
    "Ross Maku", "Ross Mara", "Leica Classic", "Leica M9 Std", "Greg Williams BW",
    "Hasselblad HNCS", "Ricoh GR2 Posi", "Fuji NostalgicNeg", "Fuji 3513DI D55", "The Creator EM",
}

LUT_REC_SIZE = 2212
MAXLUT = 400
GROUP_MY_LUTS = 11  # NOVA's LUT_GROUP_CARD ("My LUTs")


def load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def parse_cube_robust(path: Path):
    """Parse .cube supporting TITLE, DOMAIN_MIN/MAX, LUT_3D_SIZE, and LUT_3D_INPUT_RANGE."""
    size = None
    rows = []
    title = path.stem
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            key = parts[0].upper()
            if key == "TITLE":
                title = line[5:].strip().strip('"')
                continue
            if key == "LUT_3D_SIZE":
                size = int(parts[1])
                continue
            if key in ("DOMAIN_MIN", "DOMAIN_MAX", "LUT_3D_INPUT_RANGE", "LUT_1D_SIZE", "LUT_1D_INPUT_RANGE"):
                continue
            if len(parts) >= 3:
                try:
                    rows.append((float(parts[0]), float(parts[1]), float(parts[2])))
                except ValueError:
                    continue
    if size is None or len(rows) != size ** 3:
        raise ValueError(f"Invalid cube {path.name}: size={size}, rows={len(rows)}")
    return size, rows, title


def make_nova_record(name: str, group: int, table_2187: bytes) -> bytes:
    rec = bytearray(LUT_REC_SIZE)
    nb = name.encode("ascii", errors="replace")[:19]
    rec[0:len(nb)] = nb
    rec[20] = group & 0xFF
    rec[24:24 + 2187] = table_2187
    return bytes(rec)


def main() -> int:
    conv = load_mod("cube2novaluts", ROOT / "refs" / "gx9-firmware-lab" / "tools" / "cube2novaluts.py")
    gx9enc = load_mod("gx9_lut_encoder", ROOT / "gx9_lut_encoder.py")

    orig = ORIG_PACK.read_bytes()
    assert orig[:4] == b"NLUT"
    orig_count, orig_rec_sz = struct.unpack_from("<HH", orig, 4)
    assert orig_rec_sz == LUT_REC_SIZE
    print(f"[INFO] Original NOVALUTS.BIN: {orig_count} LUTs")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    new_records = bytearray(orig[8:])
    gx9_top10 = []
    added = 0

    for label, path in ULTIMATE_LOOKS:
        if orig_count + added >= MAXLUT:
            print(f"[WARN] Reached MAXLUT={MAXLUT}")
            break
        if not path.exists():
            print(f"[SKIP] Missing: {label} ({path})")
            continue
        size, rows, _ = parse_cube_robust(path)
        tab = conv.build_table(size, rows)
        assert len(tab) == 2187
        new_records.extend(make_nova_record(label, GROUP_MY_LUTS, tab))
        if label in TOP10_GX9_SLOTS and len(gx9_top10) < 10:
            p2188 = gx9enc.encode_gx9_payload(tab)
            gx9_top10.append(gx9enc.build_sd_lut_record(label, p2188, slot_id=len(gx9_top10)))
        added += 1
        print(f"  + [{orig_count + added:3d}] {label:<19s} ({size:2d}^3 -> My LUTs)")

    total = orig_count + added
    out_bytes = b"NLUT" + struct.pack("<HH", total, LUT_REC_SIZE) + bytes(new_records)
    OUT_PACK.write_bytes(out_bytes)

    sd_img = gx9enc.build_sd_lut_image(gx9_top10)
    (OUT_DIR / "GX9V15_PRO_PACK.LUT").write_bytes(sd_img)
    print(f"[PASS] Wrote {OUT_PACK.name}: {total} LUTs ({len(out_bytes):,} B)")
    print(f"[PASS] Wrote GX9V15_PRO_PACK.LUT: {len(gx9_top10)} iconic GX9 records ({len(sd_img):,} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
