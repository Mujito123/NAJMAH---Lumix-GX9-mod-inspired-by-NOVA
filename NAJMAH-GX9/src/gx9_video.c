/* gx9_video.c — GX9 v1.5 Live 3D LUT Hook (0x0403F31E) + 4K Bitrate Unlocker (0x0435F208)
 *
 * Every address & original byte below is verified directly against decrypted GX9__V15.bin program.bin:
 *   - 3D LUT call site: 0x0403F31E, original bytes 0xFB37F7FF (bl 0x0403E990)
 *     Proven on real GX9 hardware (gx9-firmware-lab PROGRESS.md:236) for Live View + JPEG 3D LUT.
 *   - 4K H.264 Encoder Table: 0x0435F208 (stride 0x74), code-referenced at 0x041094A0..0x041094AC.
 *     Entries {9, 10, 13, 14, 19, 21, 24, 26} match GX80's ENC_4K[] index-for-index:
 *       +0x18 (w6)  = max bitrate (stock 100,000,000 bps)
 *       +0x48 (w18) = target bitrate (stock 96,000,000 bps)
 *       +0x50 (w20) = 48 Mbps cap multiplier (stock 2 -> 96 Mbps; 3 -> 144M; 4 -> 192M/200M)
 *
 * Strictly fail-closed ("REFUSE RATHER THAN GUESS"): never writes unless original bytes match!
 */
#include "gx9_hal.h"

/* ---- GX9 3D LUT Hook constants ---- */
#define GX9_LUT_SITE         0x0403F31Eu
#define GX9_LUT_ORIG         0xFB37F7FFu  /* bl 0x0403E990 */
#define GX9_LUT_STUB_SLOT    0x03E9F0CCu  /* 0x03E9F0CC..0x03E9F0EB (32 B; 0xEC..0xFB reserved for OG relays) */
#define GX9_LUT_STUB_MAX     32u
#define GX9_LUT_CB_OFF       0x10u

/* ---- GX9 4K Encoder Table constants (verified in program.bin) ---- */
#define GX9_ENC_TABLE        0x0435F208u
#define GX9_ENC_STRIDE       0x74u
#define GX9_ENC_OFF_MAX      0x18u        /* 100,000,000 */
#define GX9_ENC_OFF_TGT      0x48u        /*  96,000,000 */
#define GX9_ENC_OFF_CAP      0x50u        /* 2 (x 48 Mbps) */

static const u8 s_enc_4k[8] = { 9, 10, 13, 14, 19, 21, 24, 26 };
static int s_br_level = 0;                /* 0=Stock 100M, 1=125M, 2=150M, 3=200M */
static int s_br_err   = 0;
static int s_lut_hook_on = 0;

extern const u16 *gx9_lut_acquire(u32 *serial_out);
extern void gx9_lut_release(void);

#ifdef GX9_TARGET_ARM
extern const u8 stub_lut_start[];
extern const u8 stub_lut_end[];

/* Encode Thumb-2 BL from `site` to `target` (range +-16 MiB) */
static u32 encode_thumb2_bl(u32 site, u32 target)
{
    int rel = (int)(target - (site + 4u));
    u32 imm = (u32)rel;
    u32 s   = (imm >> 24) & 1u;
    u32 i1  = (imm >> 23) & 1u;
    u32 i2  = (imm >> 22) & 1u;
    u32 j1  = (~(i1 ^ s)) & 1u;
    u32 j2  = (~(i2 ^ s)) & 1u;
    u32 imm10 = (imm >> 12) & 0x3FFu;
    u32 imm11 = (imm >> 1)  & 0x7FFu;
    u16 hw1 = (u16)(0xF000u | (s << 10) | imm10);
    u16 hw2 = (u16)(0xD000u | (j1 << 13) | (j2 << 11) | imm11);
    return (u32)hw1 | ((u32)hw2 << 16);
}

/* Called on every GX9 LUT push (r0 = sec = image + 0x14E4).
 * Skips injection in Playback / Auto-Review (0x05EC0B4C == 0x3001) so review matches the saved JPEG 1:1. */
void gx9_lut_inject_cb(u8 *sec)
{
    if (!sec || gx9_hal_is_playback()) return;
    u32 serial = 0;
    const u16 *packed = gx9_lut_acquire(&serial);
    if (!packed) return;
    /* Note: sec IS image + GX9_LUT3D_SEC, so pass sec - GX9_LUT3D_SEC to gx9_hal_apply_lut3d */
    gx9_hal_apply_lut3d(sec - GX9_LUT3D_SEC, packed, serial, 0x07u);
    gx9_lut_release();
}

int gx9_lut_hook_install(void)
{
    if (s_lut_hook_on) return 0;
    if (!gx9_hal_fw_identity_ok()) return -4;
    /* Fail-closed: verify original BL bytes at 0x0403F31E */
    if (*(volatile u32 *)GX9_LUT_SITE != GX9_LUT_ORIG) return -1;

    u32 slen = (u32)(stub_lut_end - stub_lut_start);
    if (slen == 0u || slen > GX9_LUT_STUB_MAX) return -2;

    for (u32 i = 0; i < slen; i++) {
        u8 b = *(volatile u8 *)(GX9_LUT_STUB_SLOT + i);
        if (i >= GX9_LUT_CB_OFF && i < GX9_LUT_CB_OFF + 4u) continue;
        if (b != GX9_STUB_SLOT_FILL && b != stub_lut_start[i]) return -3;
    }

    u32 irq = gx9_hal_irq_lock();
    for (u32 i = 0; i < slen; i++) {
        *(volatile u8 *)(GX9_LUT_STUB_SLOT + i) = stub_lut_start[i];
    }
    *(volatile u32 *)(GX9_LUT_STUB_SLOT + GX9_LUT_CB_OFF) = ((u32)gx9_lut_inject_cb) | 1u;
    gx9_hal_dcache_clean((void *)GX9_LUT_STUB_SLOT, GX9_LUT_STUB_MAX);

    u32 bl = encode_thumb2_bl(GX9_LUT_SITE, GX9_LUT_STUB_SLOT);
    *(volatile u32 *)GX9_LUT_SITE = bl;
    gx9_hal_dcache_clean((void *)GX9_LUT_SITE, 32u);
    gx9_hal_icache_inval_smp();
    s_lut_hook_on = 1;
    gx9_hal_irq_restore(irq);
    return 0;
}

void gx9_lut_hook_remove(void)
{
    if (!s_lut_hook_on) return;
    u32 irq = gx9_hal_irq_lock();
    *(volatile u32 *)GX9_LUT_SITE = GX9_LUT_ORIG;
    gx9_hal_dcache_clean((void *)GX9_LUT_SITE, 32u);
    gx9_hal_icache_inval_smp();
    s_lut_hook_on = 0;
    gx9_hal_irq_restore(irq);
}

/* level: 0 = Stock (100/96M cap 2), 1 = 125/120M cap 3, 2 = 150/144M cap 3, 3 = 200/192M cap 4 */
int gx9_video_set_bitrate(int level)
{
    static const u32 max_bps[4] = { 100000000u, 125000000u, 150000000u, 200000000u };
    static const u32 tgt_bps[4] = {  96000000u, 120000000u, 144000000u, 192000000u };
    static const u32 cap_mul[4] = { 2u, 3u, 3u, 4u };
    if (level < 0 || level > 3) { s_br_err = -1; return -1; }
    if (level == s_br_level) { s_br_err = 0; return 0; }
    if (!gx9_hal_fw_identity_ok()) { s_br_err = -6; return -6; }
    if (gx9_hal_is_recording()) { s_br_err = -5; return -5; }

    /* Pass 1 (Fail-Closed): verify ALL 8 entries hold expected current values before writing ANY */
    u32 exp_max = max_bps[s_br_level];
    u32 exp_tgt = tgt_bps[s_br_level];
    u32 exp_cap = cap_mul[s_br_level];
    for (u32 i = 0; i < 8u; i++) {
        u32 e = GX9_ENC_TABLE + (u32)s_enc_4k[i] * GX9_ENC_STRIDE;
        if (*(volatile u32 *)(e + GX9_ENC_OFF_MAX) != exp_max) { s_br_err = -2; return -2; }
        if (*(volatile u32 *)(e + GX9_ENC_OFF_TGT) != exp_tgt) { s_br_err = -3; return -3; }
        if (*(volatile u32 *)(e + GX9_ENC_OFF_CAP) != exp_cap) { s_br_err = -4; return -4; }
    }

    /* Pass 2: atomic update under IRQ lock + D-cache clean */
    u32 irq = gx9_hal_irq_lock();
    for (u32 i = 0; i < 8u; i++) {
        u32 e = GX9_ENC_TABLE + (u32)s_enc_4k[i] * GX9_ENC_STRIDE;
        *(volatile u32 *)(e + GX9_ENC_OFF_MAX) = max_bps[level];
        *(volatile u32 *)(e + GX9_ENC_OFF_TGT) = tgt_bps[level];
        *(volatile u32 *)(e + GX9_ENC_OFF_CAP) = cap_mul[level];
        gx9_hal_dcache_clean((void *)e, GX9_ENC_STRIDE);
    }
    s_br_level = level;
    s_br_err   = 0;
    gx9_hal_irq_restore(irq);
    return 0;
}
#else
int  gx9_lut_hook_install(void) { s_lut_hook_on = 1; return 0; }
void gx9_lut_hook_remove(void)  { s_lut_hook_on = 0; }
int  gx9_video_set_bitrate(int level) { if (level < 0 || level > 3) return -1; s_br_level = level; s_br_err = 0; return 0; }
#endif

/* BSS-free fail-closed warm-reentry guard: ONLY restores 0x0403F31E if it holds our exact BL */
void gx9_lut_unhook_if_installed(void)
{
#ifdef GX9_TARGET_ARM
    u32 our_bl = encode_thumb2_bl(GX9_LUT_SITE, GX9_LUT_STUB_SLOT);
    if (*(volatile u32 *)GX9_LUT_SITE == our_bl) {
        u32 irq = gx9_hal_irq_lock();
        *(volatile u32 *)GX9_LUT_SITE = GX9_LUT_ORIG;
        gx9_hal_dcache_clean((void *)GX9_LUT_SITE, 32u);
        gx9_hal_icache_inval_smp();
        gx9_hal_irq_restore(irq);
    }
#endif
}

int gx9_video_get_bitrate(void) { return s_br_level; }
int gx9_lut_hook_active(void)   { return s_lut_hook_on; }
const char *gx9_video_status(void)
{
    if (s_br_err == -5) return "STOP REC FIRST";
    if (s_br_err < 0)   return "BITRATE REFUSED";
    return (const char *)0;
}
