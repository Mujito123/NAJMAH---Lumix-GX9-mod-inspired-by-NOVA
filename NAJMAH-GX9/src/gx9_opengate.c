/* gx9_opengate.c — GX9 v1.5 Open Gate 4:3 24p (Isolated LVM-33 + Private smode-4 Clone + Rec/4KP Guards)
 *
 * Every address & original byte below is verified directly against decrypted GX9__V15.bin program.bin:
 *   - Live Recording Guard (identical to firmware 0x041A7D1C(0), 319 callers):
 *       S2 = 0x06137C90 (literal @ 0x041A7F5C): blocks ALL writes if +0x521 (movie), +0xA85 (4K Photo),
 *       or +0xA86 (secondary rec) is non-zero.
 *   - 4K Photo / Post-Focus Drive Guard (identical to firmware 0x041A598C()):
 *       [0x041A5D8C]+9 == 9|10 && [0x041A7F60]-0x68+2 != 2: blocks enabling Open Gate in 4K Photo,
 *       AND dynamically serves 100% stock smode 4 (0x04680FC0) if user enters 4K Photo while OG is active!
 *   - Movie Key Table (0x04445C7C, stride 0x3C):
 *       key 0x79 @ 0x04445F4C (stock 4K 16:9 23.976p Consumer MP4 + AAC Audio):
 *         +0x04 w1  = 1 (Consumer MP4 + AAC Stereo Audio — kept!)
 *         +0x20 w8  = 8 (3840x2160) -> 6 (3328x2496 4:3)
 *         +0x28 w10 = 0 (Normal Movie, NOT 4K Photo — kept!)
 *         +0x2C w11 = 49 -> 51 (Engine mode 51 -> 0x04108ED4 -> enc[26] @ 0x0435FDD0 = 3328x2496 23.976p)
 *         +0x30 w12 = 49 -> 51
 *         +0x34 w13 = "Q23\0" -> "QS3\0" (exact native GX9 4:3 23.976p consumer tag from key 0x7e @ 0x044460E8)
 *   - Isolated LVM-33-Only Capture Window Hook (ONLY 2 callers of 0x0402F57C in entire firmware):
 *       0x0402FE8C (BL 0x0402F57C) & 0x04030696 (BL 0x0402F57C) -> 8 B relay @ 0x03E9F0EC -> gx9_og_cap_window_cb.
 *       Leaves 0x04030662 (aspect 16:9), 0x0402F6E6 (movw 5184), and 0x0402F7D6 (movw 3888) 100% STOCK!
 *       Only overrides window when cap_ctx->lvm (offset +0x24) == 33 (exclusively Open Gate 4K 24p);
 *       regular 4K 30p/25p (LVM 35/36), 4K Photo (LVM 31/32), FHD (LVM 39..41), & Stills stay 100% STOCK!
 *   - Isolated Private smode-4 Descriptor Clone (Experimental 1.12x / 1.00x ONLY):
 *       Stock smode 4 @ 0x04680FC0 (100 B, OB=102, 3146/3044) is NEVER MODIFIED IN PLACE!
 *       In Safe (1.32x): 0x040DD64E is NOT even hooked; 100% stock smode 4 is used directly.
 *       In 1.12x / 1.00x: 0x040DD64E (B.W -> 8 B relay @ 0x03E9F0F4 -> gx9_og_smode_desc_cb) returns
 *       private RAM clone s_og_sm4_desc (OB=102, 4058/3956 < VD=4090) ONLY when smode==4 && !is_4kphoto_drive();
 *       4K Photo & every other smode receive 100% stock descriptors from 0x04682A58!
 *   - Camera-ID -> LVM Rows (exclusively 4K 24p LV + REC):
 *       LV  4K 24p @ 0x0467CE90: LVM 37 -> 33 (+0x08), flags 0x05ECCFBC -> 0x05ECD028 (+0x10 uncropped)
 *       REC 4K 24p @ 0x0467CF08: LVM 37 -> 33 (+0x08), flags 0x05ECCFBC -> 0x05ECD028 (+0x10 uncropped)
 *   - Free LVM Slot 33 (0xFFFF in stock GX9 v1.5):
 *       smode=4 (movie 10-bit OB=102), nom_fps=24, fps*100=2398, pair=(3,1), drv_id=0x40000024 (IMX272 mode 22).
 *   - Timing Table Spare Row 25 @ 0x04682A3C (Row 26 @ 0x04682A48 == 11 kept as terminator):
 *       ALL 3 modes keep 100% stock mode 10 @23.98p clocking: H=826, L=861, VD=4090 (81 MHz exact 24000/1001 fps).
 *
 * Strictly RAM-only & fail-closed ("REFUSE RATHER THAN GUESS"): checks ALL 30 stock GX9 v1.5 assertions
 * before writing a single byte; gx9_opengate_set(0) or a power cycle restores 100% stock GX9 v1.5 bytes.
 */
#include "gx9_hal.h"

/* Modes exposed on NOVA's Video page ("Open gate") — safest first */
enum {
    GX9_OG_OFF       = 0,  /* Stock GX9 16:9 4K 24p */
    GX9_OG_SAFE_132  = 1,  /* 4:3 24p Safe  (3928x2944 -> 3328x2496, 100% stock smode 4 + stock clock, AAC) */
    GX9_OG_WIDE_112  = 2,  /* 4:3 24p 1.12x (4608x3456 -> 3328x2496, private smode 4 clone OB=102 + stock clock, AAC) */
    GX9_OG_FULL_100  = 3   /* 4:3 24p 1.00x (5184x3888 -> 3328x2496, private smode 4 clone OB=102 + stock clock, AAC) */
};

/* ---- Verified GX9 v1.5 addresses ---- */
#define GX9_KEY79_W1       0x04445F50u  /* must be 1 (Consumer AAC) */
#define GX9_KEY79_W8       0x04445F6Cu  /* 8 (3840x2160) -> 6 (3328x2496) */
#define GX9_KEY79_W10      0x04445F74u  /* must be 0 (Normal movie) */
#define GX9_KEY79_W11      0x04445F78u  /* 49 -> 51 */
#define GX9_KEY79_W12      0x04445F7Cu  /* 49 -> 51 */
#define GX9_KEY79_TAG      0x04445F80u  /* "Q23\0" (0x00333251) -> "QS3\0" (0x00335351) */

#define GX9_CAP_WIN_FN     0x0402F57Cu  /* stock Capture Window Builder (Thumb) */
#define GX9_CAP_CALL1      0x0402FE8Cu  /* BL 0x0402F57C (orig 0xFB76F7FF) */
#define GX9_CAP_CALL2      0x04030696u  /* BL 0x0402F57C (orig 0xFF71F7FE) */
#define GX9_CAP_CALL1_ORIG 0xFB76F7FFu
#define GX9_CAP_CALL2_ORIG 0xFF71F7FEu

#define GX9_SMODE_FN       0x040DD64Eu  /* stock smode descriptor lookup (orig 0x4BFFB530) */
#define GX9_SMODE_FN_ORIG  0x4BFFB530u
#define GX9_SMODE_TAB      0x04682A58u  /* 12 x {u32 id, u32 desc_ptr} */
#define GX9_SM4_DESC_ADDR  0x04680FC0u  /* stock smode 4 descriptor (0x64 bytes — NEVER modified!) */
#define GX9_SM4_DESC_SIZE  0x64u

/* Disjoint 8-byte relay slots inside the hardware-proven 104 B loader cave (0x03E9F098..0x03E9F0FF):
 *   0x03E9F098..0x03E9F0C7 (48 B) = Display swap stub
 *   0x03E9F0CC..0x03E9F0EB (32 B) = Live 3D LUT stub
 *   0x03E9F0EC..0x03E9F0F3 ( 8 B) = Open Gate cap_window relay (ldr.w pc,[pc,#0]; .word cb|1)
 *   0x03E9F0F4..0x03E9F0FB ( 8 B) = Open Gate smode_desc relay (ldr.w pc,[pc,#0]; .word cb|1)
 */
#define GX9_OG_CAP_RELAY   0x03E9F0ECu
#define GX9_OG_SM_RELAY    0x03E9F0F4u
#define GX9_THUMB_LDR_PC0  0xF000F8DFu  /* Thumb-2: ldr.w pc, [pc, #0] (4-byte aligned slot!) */

#define GX9_LV24_LVM       0x0467CE98u  /* 37 -> 33 */
#define GX9_LV24_FLAGS     0x0467CEA0u  /* 0x05ECCFBC -> 0x05ECD028 */
#define GX9_REC24_LVM      0x0467CF10u  /* 37 -> 33 */
#define GX9_REC24_FLAGS    0x0467CF18u  /* 0x05ECCFBC -> 0x05ECD028 */

#define GX9_LVM33_SMODE    0x0467D244u  /* 0x0000FFFF -> 4 (always movie smode 4!) */
#define GX9_LVM33_NOMFPS   0x0467D31Eu  /* u16: 0xFFFF -> 24 */
#define GX9_LVM33_FPS100   0x0467D3ACu  /* u16: 0xFFFF -> 2398 */
#define GX9_LVM33_PAIR0    0x0467D500u  /* 0x0000FFFF -> 3 */
#define GX9_LVM33_PAIR1    0x0467D504u  /* 0x0000FFFF -> 1 */
#define GX9_LVM33_DRVID    0x0467D6B4u  /* 0x0000FFFF -> 0x40000024 */

#define GX9_SM4_BUF        0x04680FCEu  /* stock u16: 1010 (asserted read-only) */
#define GX9_SM4_TOTH       0x04680FE6u  /* stock u16: 3146 (asserted read-only) */
#define GX9_SM4_OB         0x04680FECu  /* stock u16: 102  (asserted read-only) */
#define GX9_SM4_EFFH       0x04680FF0u  /* stock u16: 3044 (asserted read-only) */

#define GX9_TROW24_MODE    0x04682A3Cu  /* 11 -> 4 */
#define GX9_TROW24_FPS     0x04682A40u  /* 0 -> 2398 */
#define GX9_TROW24_PTR     0x04682A44u  /* 0x04681CB8 -> &s_og_rec */
#define GX9_TROW25_TERM    0x04682A48u  /* must remain 11 (terminator) */

#define GX9_REC_M4_30      0x046812CCu  /* stock smode 4 @29.97 timing record (0x3C bytes) */
#define GX9_SUB_M4_30      0x04681024u  /* stock smode 4 @29.97 sub-table (0x154 bytes) */
#define GX9_SUB_M10_24     0x04682708u  /* stock smode 10 @23.98 sub-table (rate fields) */

#define GX9_FLAGS_CROP     0x05ECCFBCu
#define GX9_FLAGS_FULL     0x05ECD028u
#define GX9_DRVID_M22      0x40000024u
#define GX9_TAG_Q23        0x00333251u  /* "Q23\0" */
#define GX9_TAG_QS3        0x00335351u  /* "QS3\0" (exact native GX9 4:3 23.976p consumer tag) */

static int s_og_mode = GX9_OG_OFF;
static int s_og_err  = 0;

#ifdef GX9_TARGET_ARM
static u32 s_og_rec[0x3Cu / 4u]            __attribute__((aligned(4)));
static u32 s_og_sub[0x154u / 4u]           __attribute__((aligned(4)));
static u32 s_og_sm4_desc[GX9_SM4_DESC_SIZE / 4u] __attribute__((aligned(4)));
static volatile u32 s_og_win_w = 3928u;
static volatile u32 s_og_win_h = 2944u;
static volatile u32 s_og_use_exp_sm4 = 0u;

typedef void (*cap_win_fn)(u32 *cap_ctx, u32 aspect_idx, u32 mode, u32 *out_wh);

static inline u32 rd32(u32 a) { return *(volatile u32 *)a; }
static inline u16 rd16(u32 a) { return *(volatile u16 *)a; }
static inline void wr32(u32 a, u32 v) { *(volatile u32 *)a = v; }

static void set_u16_in(u32 *buf, u32 off, u16 v)
{
    u32 w = buf[off >> 2];
    if (off & 2u) w = (w & 0x0000FFFFu) | ((u32)v << 16);
    else          w = (w & 0xFFFF0000u) | (u32)v;
    buf[off >> 2] = w;
}

static u32 encode_thumb2_branch(u32 site, u32 target, u32 is_bl)
{
    int rel   = (int)(target - (site + 4u));
    u32 imm   = (u32)rel;
    u32 s     = (imm >> 24) & 1u;
    u32 i1    = (imm >> 23) & 1u;
    u32 i2    = (imm >> 22) & 1u;
    u32 j1    = (~(i1 ^ s)) & 1u;
    u32 j2    = (~(i2 ^ s)) & 1u;
    u32 imm10 = (imm >> 12) & 0x3FFu;
    u32 imm11 = (imm >> 1)  & 0x7FFu;
    u16 hw1   = (u16)(0xF000u | (s << 10) | imm10);
    u16 hw2   = (u16)((is_bl ? 0xD000u : 0x9000u) | (j1 << 13) | (j2 << 11) | imm11);
    return (u32)hw1 | ((u32)hw2 << 16);
}

/* Isolated LVM-33-only wrapper around stock 0x0402F57C(cap_ctx, aspect_idx, mode, out_wh).
 * Stock modes (4K 30p/25p LVM 35/36, 4K Photo LVM 31/32, FHD LVM 39..41, Stills) have cap_ctx[9] != 33
 * and pass straight through to stock 0x0402F57C with 100% unmodified parameters and output. */
void gx9_og_cap_window_cb(u32 *cap_ctx, u32 aspect_idx, u32 mode, u32 *out_wh)
{
    cap_win_fn orig = (cap_win_fn)(GX9_CAP_WIN_FN | 1u);
    if (cap_ctx && cap_ctx[9] == 33u && s_og_mode != GX9_OG_OFF) {
        orig(cap_ctx, 0u /* 4:3 */, mode, out_wh);
        if (out_wh) {
            if (cap_ctx[8] == 1u) {
                /* Output-size query (0x041AF3B8 == 1): 4:3 Open Gate 3328x2496 */
                out_wh[0] = 3328u;
                out_wh[1] = 2496u;
            } else if (out_wh[0] == 5184u && out_wh[1] == 3888u) {
                /* Full-sensor 4:3 capture window: clamp to active Open Gate tier */
                out_wh[0] = s_og_win_w;
                out_wh[1] = s_og_win_h;
            }
        }
        return;
    }
    orig(cap_ctx, aspect_idx, mode, out_wh);
}

/* Isolated smode descriptor lookup replacing 0x040DD64E ONLY while 1.12x or 1.00x is active.
 * Stock 0x04680FC0 is NEVER modified: returns private expanded clone s_og_sm4_desc ONLY when
 * smode == 4 && s_og_use_exp_sm4 && !gx9_hal_is_4kphoto_drive(). In 4K Photo / Post-Focus or any
 * other smode, returns the exact stock descriptor from 0x04682A58[0..11] (bit-exact with 0x040DD64E). */
u32 gx9_og_smode_desc_cb(u32 smode, u32 *out_ptr)
{
    if (smode == 4u && s_og_use_exp_sm4 && !gx9_hal_is_4kphoto_drive()) {
        *out_ptr = (u32)s_og_sm4_desc;
        return 0u;
    }
    const u32 *tab = (const u32 *)GX9_SMODE_TAB;
    u32 idx = 0u;
    while (idx < 11u) {
        if (tab[idx * 2u] == smode) break;
        idx++;
    }
    *out_ptr = tab[idx * 2u + 1u];
    return (idx < 11u) ? 0u : 1u;
}

static void build_tables(int mode)
{
    static const u16 rate_off[12] = {
        0x010, 0x01A, 0x01C, 0x01E, 0x02A, 0x034,
        0x046, 0x04A, 0x0EA, 0x0F4, 0x100, 0x108
    };
    for (u32 i = 0; i < 0x154u / 4u; i++) s_og_sub[i] = rd32(GX9_SUB_M4_30 + i * 4u);
    for (u32 i = 0; i < 12u; i++) set_u16_in(s_og_sub, rate_off[i], rd16(GX9_SUB_M10_24 + rate_off[i]));
    for (u32 i = 0; i < 0x3Cu / 4u; i++) s_og_rec[i] = rd32(GX9_REC_M4_30 + i * 4u);

    /* ALL modes use 100% stock movie clocking (mode 10 @23.98p): H=826, L=861, VD=4090 (81 MHz = 24000/1001 fps) */
    set_u16_in(s_og_rec, 0x08u, 826u);
    set_u16_in(s_og_rec, 0x0Au, 861u);
    set_u16_in(s_og_rec, 0x0Cu, 4090u);

    /* Clone stock smode 4 descriptor into private RAM (stock 0x04680FC0 stays 100% untouched!) */
    for (u32 i = 0; i < GX9_SM4_DESC_SIZE / 4u; i++) {
        s_og_sm4_desc[i] = rd32(GX9_SM4_DESC_ADDR + i * 4u);
    }

    if (mode != GX9_OG_SAFE_132) {
        /* Experimental full-height smode 4 clone (OB=102, tot_h=4058 < VD=4090): sub h=3928, VD/4=1022 */
        set_u16_in(s_og_sm4_desc, 0x0Eu, 1496u);
        set_u16_in(s_og_sm4_desc, 0x26u, 4058u);
        set_u16_in(s_og_sm4_desc, 0x30u, 3956u);

        set_u16_in(s_og_sub, 0x006u, 140u);
        set_u16_in(s_og_sub, 0x00Cu, 3928u);
        set_u16_in(s_og_sub, 0x024u, 4128u);
        set_u16_in(s_og_sub, 0x106u, 982u);   /* 3928 / 4 */
        set_u16_in(s_og_sub, 0x10Eu, 36u);
        set_u16_in(s_og_sub, 0x110u, 1018u);  /* 982 + 36 */
        set_u16_in(s_og_sub, 0x112u, 3762u);
        set_u16_in(s_og_sub, 0x13Cu, 982u);
    }

    s_og_rec[0x1Cu / 4u] = (u32)s_og_sub;
    gx9_hal_dcache_clean(s_og_sm4_desc, sizeof(s_og_sm4_desc));
    gx9_hal_dcache_clean(s_og_sub, sizeof(s_og_sub));
    gx9_hal_dcache_clean(s_og_rec, sizeof(s_og_rec));
}

static int verify_stock_all(void)
{
    if (rd32(GX9_KEY79_W1)          != 1u)                 return -10;
    if (rd32(GX9_KEY79_W8)          != 8u)                 return -11;
    if (rd32(GX9_KEY79_W10)         != 0u)                 return -12;
    if (rd32(GX9_KEY79_W11)         != 49u)                return -13;
    if (rd32(GX9_KEY79_W12)         != 49u)                return -14;
    if (rd32(GX9_KEY79_TAG)         != GX9_TAG_Q23)        return -15;
    if (rd32(GX9_CAP_CALL1)         != GX9_CAP_CALL1_ORIG) return -16;
    if (rd32(GX9_CAP_CALL2)         != GX9_CAP_CALL2_ORIG) return -17;
    if (rd32(GX9_SMODE_FN)          != GX9_SMODE_FN_ORIG)  return -18;
    if (rd32(GX9_OG_CAP_RELAY + 0u) != 0xFFFFFFFFu)        return -19;
    if (rd32(GX9_OG_CAP_RELAY + 4u) != 0xFFFFFFFFu)        return -20;
    if (rd32(GX9_OG_SM_RELAY  + 0u) != 0xFFFFFFFFu)        return -21;
    if (rd32(GX9_OG_SM_RELAY  + 4u) != 0xFFFFFFFFu)        return -22;
    if (rd32(GX9_LV24_LVM)          != 37u)                return -23;
    if (rd32(GX9_LV24_FLAGS)        != GX9_FLAGS_CROP)     return -24;
    if (rd32(GX9_REC24_LVM)         != 37u)                return -25;
    if (rd32(GX9_REC24_FLAGS)       != GX9_FLAGS_CROP)     return -26;
    if (rd32(GX9_LVM33_SMODE)       != 0x0000FFFFu)        return -27;
    if (rd16(GX9_LVM33_NOMFPS)      != 0xFFFFu)            return -28;
    if (rd16(GX9_LVM33_FPS100)      != 0xFFFFu)            return -29;
    if (rd32(GX9_LVM33_PAIR0)       != 0x0000FFFFu)        return -30;
    if (rd32(GX9_LVM33_PAIR1)       != 0x0000FFFFu)        return -31;
    if (rd32(GX9_LVM33_DRVID)       != 0x0000FFFFu)        return -32;
    if (rd16(GX9_SM4_BUF)           != 1010u)              return -33;
    if (rd16(GX9_SM4_TOTH)          != 3146u)              return -34;
    if (rd16(GX9_SM4_OB)            != 102u)               return -35;
    if (rd16(GX9_SM4_EFFH)          != 3044u)              return -36;
    if (rd32(GX9_TROW24_MODE)       != 11u)                return -37;
    if (rd32(GX9_TROW24_FPS)        != 0u)                 return -38;
    if (rd32(GX9_TROW24_PTR)        != 0x04681CB8u)        return -39;
    if (rd32(GX9_TROW25_TERM)       != 11u)                return -40;
    if (rd32(GX9_SMODE_TAB + 32u)   != 4u)                 return -41;
    if (rd32(GX9_SMODE_TAB + 36u)   != GX9_SM4_DESC_ADDR)  return -42;
    return 0;
}

static void clean_all_sites(void)
{
    gx9_hal_dcache_clean((void *)GX9_KEY79_W8,     64u);
    gx9_hal_dcache_clean((void *)GX9_CAP_CALL1,    32u);
    gx9_hal_dcache_clean((void *)GX9_CAP_CALL2,    32u);
    gx9_hal_dcache_clean((void *)GX9_SMODE_FN,     32u);
    gx9_hal_dcache_clean((void *)GX9_OG_CAP_RELAY, 32u);
    gx9_hal_dcache_clean((void *)GX9_LV24_LVM,    160u);
    gx9_hal_dcache_clean((void *)GX9_LVM33_SMODE,  32u);
    gx9_hal_dcache_clean((void *)GX9_LVM33_NOMFPS, 32u);
    gx9_hal_dcache_clean((void *)GX9_LVM33_FPS100, 32u);
    gx9_hal_dcache_clean((void *)GX9_LVM33_PAIR0,  32u);
    gx9_hal_dcache_clean((void *)GX9_LVM33_DRVID,  32u);
    gx9_hal_dcache_clean((void *)GX9_TROW24_MODE,  32u);
    gx9_hal_icache_inval_smp();
}

static void restore_stock_locked(void)
{
    /* Phase 1 (SMP-safe): disconnect all callers from LVM 33 & relays BEFORE touching relay slots */
    s_og_use_exp_sm4 = 0u;
    s_og_mode        = GX9_OG_OFF;

    wr32(GX9_LV24_LVM,     37u);
    wr32(GX9_LV24_FLAGS,   GX9_FLAGS_CROP);
    wr32(GX9_REC24_LVM,    37u);
    wr32(GX9_REC24_FLAGS,  GX9_FLAGS_CROP);

    wr32(GX9_CAP_CALL1,    GX9_CAP_CALL1_ORIG);
    wr32(GX9_CAP_CALL2,    GX9_CAP_CALL2_ORIG);
    wr32(GX9_SMODE_FN,     GX9_SMODE_FN_ORIG);

    gx9_hal_dcache_clean((void *)GX9_CAP_CALL1, 32u);
    gx9_hal_dcache_clean((void *)GX9_CAP_CALL2, 32u);
    gx9_hal_dcache_clean((void *)GX9_SMODE_FN,  32u);
    gx9_hal_icache_inval_smp();

    /* Phase 2: restore key 0x79, LVM 33, timing row 25, and 0xFF cave padding */
    wr32(GX9_KEY79_W8,     8u);
    wr32(GX9_KEY79_W11,    49u);
    wr32(GX9_KEY79_W12,    49u);
    wr32(GX9_KEY79_TAG,    GX9_TAG_Q23);

    wr32(GX9_LVM33_SMODE,  0x0000FFFFu);
    *(volatile u16 *)GX9_LVM33_NOMFPS = 0xFFFFu;
    *(volatile u16 *)GX9_LVM33_FPS100 = 0xFFFFu;
    wr32(GX9_LVM33_PAIR0,  0x0000FFFFu);
    wr32(GX9_LVM33_PAIR1,  0x0000FFFFu);
    wr32(GX9_LVM33_DRVID,  0x0000FFFFu);

    wr32(GX9_TROW24_MODE,  11u);
    wr32(GX9_TROW24_FPS,   0u);
    wr32(GX9_TROW24_PTR,   0x04681CB8u);

    wr32(GX9_OG_CAP_RELAY + 0u, 0xFFFFFFFFu);
    wr32(GX9_OG_CAP_RELAY + 4u, 0xFFFFFFFFu);
    wr32(GX9_OG_SM_RELAY  + 0u, 0xFFFFFFFFu);
    wr32(GX9_OG_SM_RELAY  + 4u, 0xFFFFFFFFu);

    clean_all_sites();
}

int gx9_opengate_set(int mode)
{
    if (mode < GX9_OG_OFF || mode > GX9_OG_FULL_100) { s_og_err = -1; return -1; }
    if (mode == s_og_mode) { s_og_err = 0; return 0; }

    /* Non-negotiable safety gate 0: verify MC282 + FW 1.5 (0x0151) identity */
    if (!gx9_hal_fw_identity_ok()) { s_og_err = -3; return -3; }

    /* Non-negotiable safety gate 1: NEVER patch or unpatch live tables/code while recording! */
    if (gx9_hal_is_recording()) { s_og_err = -2; return -2; }

    /* Safety gate 2: refuse enabling Open Gate while camera is in 4K Photo / Post-Focus drive mode */
    if (mode != GX9_OG_OFF && gx9_hal_is_4kphoto_drive()) { s_og_err = -4; return -4; }

    if (s_og_mode != GX9_OG_OFF) {
        u32 irq = gx9_hal_irq_lock();
        restore_stock_locked();
        gx9_hal_irq_restore(irq);
    }
    if (mode == GX9_OG_OFF) { s_og_err = 0; return 0; }

    int rc = verify_stock_all();
    if (rc != 0) { s_og_err = rc; return rc; }

    build_tables(mode);

    if (mode == GX9_OG_SAFE_132) {
        /* Strictly inside unmodified stock smode 4 sub-table h=2984 (30 + 2944 = 2974 < 2984) */
        s_og_win_w       = 3928u;
        s_og_win_h       = 2944u;
        s_og_use_exp_sm4 = 0u;
    } else if (mode == GX9_OG_WIDE_112) {
        s_og_win_w       = 4608u;
        s_og_win_h       = 3456u;
        s_og_use_exp_sm4 = 1u;
    } else {
        s_og_win_w       = 5184u;
        s_og_win_h       = 3888u;
        s_og_use_exp_sm4 = 1u;
    }

    u32 bl_call1 = encode_thumb2_branch(GX9_CAP_CALL1, GX9_OG_CAP_RELAY, 1u);
    u32 bl_call2 = encode_thumb2_branch(GX9_CAP_CALL2, GX9_OG_CAP_RELAY, 1u);
    u32 bw_smode = encode_thumb2_branch(GX9_SMODE_FN,  GX9_OG_SM_RELAY,  0u);

    u32 irq = gx9_hal_irq_lock();

    /* 1. Write 8-byte relays into cave FIRST (clean D-cache + inval I-cache before redirecting callers) */
    wr32(GX9_OG_CAP_RELAY + 0u, GX9_THUMB_LDR_PC0);
    wr32(GX9_OG_CAP_RELAY + 4u, ((u32)gx9_og_cap_window_cb) | 1u);
    if (s_og_use_exp_sm4) {
        wr32(GX9_OG_SM_RELAY + 0u, GX9_THUMB_LDR_PC0);
        wr32(GX9_OG_SM_RELAY + 4u, ((u32)gx9_og_smode_desc_cb) | 1u);
    }
    gx9_hal_dcache_clean((void *)GX9_OG_CAP_RELAY, 32u);
    gx9_hal_icache_inval_smp();

    /* 2. Populate free timing row 25 & free LVM slot 33 (always movie smode 4, OB=102) */
    wr32(GX9_TROW24_MODE,  4u);
    wr32(GX9_TROW24_FPS,   2398u);
    wr32(GX9_TROW24_PTR,   (u32)s_og_rec);

    wr32(GX9_LVM33_SMODE,  4u);
    *(volatile u16 *)GX9_LVM33_NOMFPS = 24u;
    *(volatile u16 *)GX9_LVM33_FPS100 = 2398u;
    wr32(GX9_LVM33_PAIR0,  3u);
    wr32(GX9_LVM33_PAIR1,  1u);
    wr32(GX9_LVM33_DRVID,  GX9_DRVID_M22);

    /* 3. Retarget key 0x79 (4K 24p Consumer MP4 + AAC Audio) -> 3328x2496 4:3 (mode 51, tag "QS3") */
    wr32(GX9_KEY79_W8,     6u);
    wr32(GX9_KEY79_W11,    51u);
    wr32(GX9_KEY79_W12,    51u);
    wr32(GX9_KEY79_TAG,    GX9_TAG_QS3);

    /* 4. Activate isolated hooks (LVM-33-only cap_window; 4KP-safe smode_desc only in 1.12x/1.00x) */
    s_og_mode = mode;
    wr32(GX9_CAP_CALL1,    bl_call1);
    wr32(GX9_CAP_CALL2,    bl_call2);
    if (s_og_use_exp_sm4) {
        wr32(GX9_SMODE_FN, bw_smode);
    }

    /* 5. Switch 4K 24p LV + REC rows -> LVM 33 + uncropped flags */
    wr32(GX9_LV24_LVM,     33u);
    wr32(GX9_LV24_FLAGS,   GX9_FLAGS_FULL);
    wr32(GX9_REC24_LVM,    33u);
    wr32(GX9_REC24_FLAGS,  GX9_FLAGS_FULL);

    clean_all_sites();
    s_og_err = 0;
    gx9_hal_irq_restore(irq);
    return 0;
}
#else
int gx9_opengate_set(int mode)
{
    if (mode < GX9_OG_OFF || mode > GX9_OG_FULL_100) { s_og_err = -1; return -1; }
    s_og_mode = mode;
    s_og_err  = 0;
    return 0;
}
#endif

/* BSS-free fail-closed warm-reentry guard: ONLY restores if our own relay signature (0xF000F8DF)
 * is present at 0x03E9F0EC from an earlier run in this power cycle, BEFORE .bss is zeroed! */
void gx9_opengate_unhook_if_installed(void)
{
#ifdef GX9_TARGET_ARM
    if (rd32(GX9_OG_CAP_RELAY) == GX9_THUMB_LDR_PC0
        && (rd32(GX9_CAP_CALL1) != GX9_CAP_CALL1_ORIG
            || rd32(GX9_CAP_CALL2) != GX9_CAP_CALL2_ORIG
            || rd32(GX9_SMODE_FN)  != GX9_SMODE_FN_ORIG)) {
        u32 irq = gx9_hal_irq_lock();
        restore_stock_locked();
        gx9_hal_irq_restore(irq);
    }
#endif
}

int gx9_opengate_get(void) { return s_og_mode; }
int gx9_opengate_err(void) { return s_og_err; }

const char *gx9_opengate_status(void)
{
    if (s_og_err == -2) return "STOP REC FIRST";
    if (s_og_err == -4) return "EXIT 4K PHOTO FIRST";
    if (s_og_err < 0)   return "OPEN GATE REFUSED";
    switch (s_og_mode) {
        case GX9_OG_SAFE_132: return "OG 4:3 24p Safe +AAC";
        case GX9_OG_WIDE_112: return "OG 4:3 24p 1.12x +AAC";
        case GX9_OG_FULL_100: return "OG 4:3 24p 1.00x +AAC";
        default:              return (const char *)0;
    }
}
