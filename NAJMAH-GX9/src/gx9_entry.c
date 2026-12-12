/* gx9_entry.c — Full NOVA UI Entry Point & Event Loop for Lumix DC-GX9 (FW 1.5) */
#include "gx9_hal.h"
#include "gfx.h"
#include "menu.h"
#include "feat.h"

extern void pages_init(void);
extern void can_lease(int on);
extern void gx9_lut_unhook_if_installed(void);
extern void gx9_opengate_unhook_if_installed(void);
extern u32 *gx9_disp_band_buf(void);
extern int  gx9_disp_acquire(void);
extern void gx9_disp_release(void);
extern void gx9_disp_render_frame(void);
extern int  gx9_shortcut_handle_key(u32 pressed_mask);

extern u32 __bss_start[];
extern u32 __bss_end[];

__attribute__((section(".text.entry")))
void nova_gx9_entry(void)
{
    /* 0a. Fail-closed identity gate: refuse cleanly on non-MC282 / non-v1.5 (0x0151) firmware! */
    if (!gx9_hal_fw_identity_ok()) return;

    /* 0b. NEVER enter or zero .bss while the camera is actively recording! */
    if (gx9_hal_is_recording()) return;

    /* 0b. Warm-reentry safety: disconnect any active LUT/Open Gate hooks BEFORE zeroing .bss */
    gx9_lut_unhook_if_installed();
    gx9_opengate_unhook_if_installed();

    /* 0c. Zero entire .bss before reading ANY static variable (critical on real camera warm/dirty RAM!) */
    for (volatile u32 *p = __bss_start; p < __bss_end; p++) {
        *p = 0u;
    }

    /* 1. Safe-mode kill switch: A:\GX9SAFE.TXT immediately aborts without touching camera hooks */
    if (gx9_hal_safe_mode_requested()) return;

    /* 2. Initialise NOVA band renderer, NOVALUTS.BIN film engine, and menu pages */
    g_init(gx9_disp_band_buf());
    feat_init();
    pages_init();
    can_lease(1);

    /* 3. Fail-closed display takeover (verifies FUNNEL_ORIG + FB_A/FB_B before patching) */
    if (gx9_disp_acquire() != 0) {
        can_lease(0);
        return;
    }

    /* 4. Open NOVA's full menu and drive interactive frame loop */
    menu_open();
    u32 prev_keys = gx9_hal_read_keys();
    while (menu_is_open()) {
        u32 cur_keys = gx9_hal_read_keys();
        u32 pressed  = cur_keys & ~prev_keys;
        prev_keys    = cur_keys;

        if (pressed) {
            if (!gx9_shortcut_handle_key(pressed)) {
                menu_key(pressed, cur_keys);
            }
        }
        menu_tick(gx9_hal_ticks());
        gx9_disp_render_frame();
        gx9_hal_sleep_ms(16u);
    }

    /* 5. Clean hand-back to stock GX9 firmware (active 3D LUT hook persists for live shooting) */
    gx9_disp_release();
    can_lease(0);
}
