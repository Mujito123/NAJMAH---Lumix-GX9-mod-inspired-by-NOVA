/* gx9_disp.c — Fail-closed GX9 v1.5 Display Ownership & 864x480 Band Presenter
 *
 * Implements the hardware-verified swap-funnel suppression protocol from
 * angelevil-code/gx9-nova-menu (port/gx9/novahold/novahold.c & stub.S):
 *   - Verifies FUNNEL_ORIG (0xB5704A40) at 0x0480A442 and literal 0x07DF5BFC at 0x0480A544
 *   - Verifies surface record at RO_SCR_LCD (0x07F98248)+0x2C names {FB_A, FB_B}
 *   - Installs position-independent near trampoline at STUB_SLOT (0x03E9F098)
 *   - Renders NOVA's 720x480 band buffer across 10 bands (BAND_H=48) into the frozen
 *     1280x720 ARGB32 front buffer, filling columns 720..864 with NOVA's background color.
 *   - Restores original 4 bytes cleanly on exit with SMP I-cache invalidation.
 */
#include "gx9_hal.h"
#include "gfx.h"
#include "menu.h"

#define BAND_H  32u
#define BANDS   (SCR_H / BAND_H)  /* 480 / 32 = 15 exact bands (saves 46 KiB BSS) */
#define GX9_X_OFF ((GX9_PANEL_W - SCR_W) / 2u) /* 72 px horizontal centering on 864x480 */
#define BG_OSD  0x09090BFFu       /* NOVA dark stage background (camera OSD 0xRRGGBBAA) */

static u32 s_band_buf[SCR_W * BAND_H] __attribute__((aligned(8)));
static u32 s_front_fb = 0;
static u32 s_stride   = GX9_OSD_STRIDE;
static u32 s_surf_rec = 0;
static u32 s_surf_hdl = 0;
static volatile int s_frozen = 0;
static int s_installed = 0;

#ifdef GX9_TARGET_ARM
extern const u8 stub_h_start[];
extern const u8 stub_h_end[];
#define STUB_H_HOOK_OFF 0x24u
#endif

u32 *gx9_disp_band_buf(void) { return s_band_buf; }

#ifdef GX9_TARGET_ARM
/* Encode Thumb-2 B.W from `pc_site` to `target` (range +-16 MiB) */
static u32 encode_thumb2_bw(u32 site, u32 target)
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
    u16 hw2 = (u16)(0x9000u | (j1 << 13) | (j2 << 11) | imm11);
    return (u32)hw1 | ((u32)hw2 << 16);
}

static int gx9_hook_swap(u32 surface, u32 *idxp)
{
    if (!s_frozen || surface != s_surf_hdl) return 0;
    if (idxp && s_surf_rec) {
        u16 cur_idx = *(volatile u16 *)(s_surf_rec + 0x0Eu);
        *idxp = (u32)cur_idx;
    }
    gx9_hal_egl_wait_client();
    return 1; /* suppress buffer exchange */
}

int gx9_disp_acquire(void)
{
    /* 1. Fail-closed original-byte checks (REFUSE RATHER THAN GUESS) */
    if (*(volatile u32 *)GX9_FUNNEL != GX9_FUNNEL_ORIG) return -1;
    if (*(volatile u32 *)GX9_FUNNEL_LIT_ADDR != GX9_FUNNEL_LIT_VALUE) return -2;

    /* 2. Validate LCD surface record and measured FB_A/FB_B pair */
    u32 rec = *(volatile u32 *)(GX9_RO_SCR_LCD + GX9_SCR_REC_OFF);
    if (rec < 0x04000000u || rec > 0x0FFFFFFFu) return -3;
    u16 w = *(volatile u16 *)(rec + 0x08u);
    u16 h = *(volatile u16 *)(rec + 0x0Au);
    u16 stride = *(volatile u16 *)(rec + 0x0Cu);
    u16 idx = *(volatile u16 *)(rec + 0x0Eu);
    u32 pa = *(volatile u32 *)(rec + 0x10u) & ~GX9_BUS_BIT;
    u32 pb = *(volatile u32 *)(rec + 0x14u) & ~GX9_BUS_BIT;

    if (w != GX9_OSD_W || h != GX9_OSD_H || stride != GX9_OSD_STRIDE) return -4;
    if (!((pa == GX9_FB_A && pb == GX9_FB_B) || (pa == GX9_FB_B && pb == GX9_FB_A))) return -5;

    s_surf_rec = rec;
    s_surf_hdl = *(volatile u32 *)(rec + 0x04u);
    s_front_fb = (idx == 1u) ? pa : pb;
    s_stride   = stride;

    /* 3. Verify near trampoline slot is clean (0xFF padding or our own previous stub) */
    u32 stub_len = (u32)(stub_h_end - stub_h_start);
    if (stub_len == 0u || stub_len > GX9_STUB_SLOT_LEN) return -6;
    for (u32 i = 0; i < stub_len; i++) {
        u8 b = *(volatile u8 *)(GX9_STUB_SLOT + i);
        if (i >= STUB_H_HOOK_OFF && i < STUB_H_HOOK_OFF + 4u) continue;
        if (b != GX9_STUB_SLOT_FILL && b != stub_h_start[i]) return -6;
    }

    /* 4. Copy near trampoline & patch hook target under IRQ lock */
    u32 irq = gx9_hal_irq_lock();
    for (u32 i = 0; i < stub_len; i++) {
        *(volatile u8 *)(GX9_STUB_SLOT + i) = stub_h_start[i];
    }
    *(volatile u32 *)(GX9_STUB_SLOT + STUB_H_HOOK_OFF) = ((u32)gx9_hook_swap) | 1u;
    gx9_hal_dcache_clean((void *)GX9_STUB_SLOT, GX9_STUB_SLOT_LEN);

    u32 bw = encode_thumb2_bw(GX9_FUNNEL, GX9_STUB_SLOT);
    *(volatile u32 *)GX9_FUNNEL = bw;
    gx9_hal_dcache_clean((void *)GX9_FUNNEL, 32u);
    gx9_hal_icache_inval_smp();
    s_frozen = 1;
    s_installed = 1;
    gx9_hal_irq_restore(irq);
    return 0;
}

void gx9_disp_release(void)
{
    if (!s_installed) return;
    u32 irq = gx9_hal_irq_lock();
    s_frozen = 0;
    *(volatile u32 *)GX9_FUNNEL = GX9_FUNNEL_ORIG;
    gx9_hal_dcache_clean((void *)GX9_FUNNEL, 32u);
    gx9_hal_icache_inval_smp();
    s_installed = 0;
    gx9_hal_irq_restore(irq);
}

void gx9_disp_render_frame(void)
{
    if (!s_front_fb) return;
    for (u32 band = 0; band < BANDS; band++) {
        u32 y0 = band * BAND_H;
        g_band(s_band_buf, (int)y0, (int)BAND_H);
        menu_draw();
        g_present((u32 *)(s_front_fb + GX9_X_OFF * 4u), 0, (int)s_stride, 0);
        for (u32 y = 0; y < BAND_H; y++) {
            u32 *row = (u32 *)(s_front_fb + (y0 + y) * s_stride);
            for (u32 x = 0; x < GX9_X_OFF; x++) row[x] = BG_OSD;
            for (u32 x = GX9_X_OFF + SCR_W; x < GX9_PANEL_W; x++) row[x] = BG_OSD;
        }
        u32 span = (BAND_H - 1u) * s_stride + GX9_PANEL_W * 4u;
        span = (span + 31u) & ~31u;
        gx9_hal_dcache_clean((void *)(s_front_fb + y0 * s_stride), span);
    }
}
#else
int  gx9_disp_acquire(void) { return 0; }
void gx9_disp_release(void) {}
void gx9_disp_render_frame(void) {}
#endif
