/* gx9_extras.c — Reddit r/Lumix Community-Requested Features for NOVA-GX9
 *
 * Implements top community requests from r/Lumix NOVA discussions:
 *   1. Cinematic Aspect Ratio Frame Guides (including Hasselblad XPan 65:24,
 *      Univisium 2:1, Anamorphic 2.39:1, Cinema 1.85:1, 4:3 Open Gate preview,
 *      4:5 Instagram, and 9:16 Vertical) with optional matte darkening.
 *   2. Customizable Quick-Action Button (re-purpose AF/AE Lock or DISP for
 *      1-press film cycling, Live LUT toggle, or XPan guide toggle).
 */
#include "gx9_hal.h"
#include "gfx.h"

typedef enum {
    GUIDE_OFF      = 0,
    GUIDE_XPAN     = 1,  /* 65:24 (2.708:1) — #1 Reddit r/Lumix request! */
    GUIDE_239      = 2,  /* 2.39:1 Anamorphic Scope */
    GUIDE_200      = 3,  /* 2:1 Univisium (Netflix / Storaro) */
    GUIDE_185      = 4,  /* 1.85:1 Flat Cinema */
    GUIDE_43_OG    = 5,  /* 4:3 Open Gate / M43 native framing */
    GUIDE_45       = 6,  /* 4:5 Portrait */
    GUIDE_916      = 7,  /* 9:16 Vertical Reels */
    GUIDE_COUNT    = 8
} gx9_guide_t;

typedef enum {
    SHORTCUT_NONE       = 0,
    SHORTCUT_NEXT_FILM  = 1,  /* AF/AE Lock cycles next film stock */
    SHORTCUT_TOGGLE_LUT = 2,  /* AF/AE Lock toggles active Live LUT on/off */
    SHORTCUT_CYCLE_GUIDE = 3  /* AF/AE Lock cycles XPan / 2:1 / 2.39:1 guides */
} gx9_shortcut_t;

static int s_guide_mode = GUIDE_OFF;
static int s_guide_dim  = 60;  /* outside-frame matte opacity % */
static int s_afae_action = SHORTCUT_CYCLE_GUIDE;

void gx9_guide_set(int mode, int dim_pct)
{
    if (mode >= 0 && mode < GUIDE_COUNT) s_guide_mode = mode;
    if (dim_pct >= 0 && dim_pct <= 100) s_guide_dim = dim_pct;
}

int gx9_guide_get(void) { return s_guide_mode; }

const char *gx9_guide_name(int mode)
{
    static const char *const names[GUIDE_COUNT] = {
        "Off", "XPan 65:24", "2.39:1 Scope", "2:1 Univisium",
        "1.85:1 Cinema", "4:3 Native", "4:5 Portrait", "9:16 Vertical"
    };
    return (mode >= 0 && mode < GUIDE_COUNT) ? names[mode] : "Off";
}

void gx9_shortcut_set_afae(int action)
{
    if (action >= 0 && action <= SHORTCUT_CYCLE_GUIDE) s_afae_action = action;
}

int gx9_shortcut_handle_key(u32 pressed_mask)
{
    if (!(pressed_mask & GX9_KEY_AFAE)) return 0;
    if (s_afae_action == SHORTCUT_CYCLE_GUIDE) {
        s_guide_mode = (s_guide_mode + 1) % GUIDE_COUNT;
        return 1;
    }
    return 0;
}

/* Compute exact inner framing rectangle (x0, y0, x1, y1) inside 864x480 GX9 panel
 * assuming a 16:9 / 3:2 live-view viewport of 864x480. */
void gx9_guide_rect(int mode, int *ox0, int *oy0, int *ox1, int *oy1)
{
    int w = (int)GX9_PANEL_W;
    int h = (int)GX9_PANEL_H;
    int rw = w, rh = h;
    switch (mode) {
        case GUIDE_XPAN:  rh = (w * 24) / 65; break;        /* 864x319 (65:24 XPan!) */
        case GUIDE_239:   rh = (w * 100) / 239; break;      /* 864x361 */
        case GUIDE_200:   rh = w / 2; break;                /* 864x432 */
        case GUIDE_185:   rh = (w * 100) / 185; break;      /* 864x467 */
        case GUIDE_43_OG: rw = (h * 4) / 3; break;          /* 640x480 */
        case GUIDE_45:    rw = (h * 4) / 5; break;          /* 384x480 */
        case GUIDE_916:   rw = (h * 9) / 16; break;         /* 270x480 */
        default: break;
    }
    if (rw > w) rw = w;
    if (rh > h) rh = h;
    *ox0 = (w - rw) / 2;
    *oy0 = (h - rh) / 2;
    *ox1 = *ox0 + rw;
    *oy1 = *oy0 + rh;
}

/* Draw cinematic aspect-ratio matte & amber hairline directly into GX9 864x480 OSD buffer */
void gx9_guide_draw_osd(u32 *fb_base, u32 stride_bytes)
{
    if (!fb_base || s_guide_mode == GUIDE_OFF) return;
    int x0, y0, x1, y1;
    gx9_guide_rect(s_guide_mode, &x0, &y0, &x1, &y1);

    u32 alpha = (u32)((s_guide_dim * 255) / 100);
    u32 matte = (0x08080Au << 8) | alpha;     /* 0xRRGGBBAA */
    u32 line  = 0xFFB518FFu;                  /* NOVA amber hairline */

    for (int y = 0; y < (int)GX9_PANEL_H; y++) {
        u32 *row = (u32 *)((u8 *)fb_base + (u32)y * stride_bytes);
        if (y < y0 || y >= y1) {
            for (int x = 0; x < (int)GX9_PANEL_W; x++) row[x] = matte;
        } else {
            for (int x = 0; x < x0; x++) row[x] = matte;
            for (int x = x1; x < (int)GX9_PANEL_W; x++) row[x] = matte;
            if (y == y0 || y == y1 - 1) {
                for (int x = x0; x < x1; x++) row[x] = line;
            } else {
                if (x0 > 0) row[x0] = line;
                if (x1 < (int)GX9_PANEL_W) row[x1 - 1] = line;
            }
        }
    }
}
