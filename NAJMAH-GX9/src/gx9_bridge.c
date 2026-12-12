/* gx9_bridge.c — Full GX9 v1.5 Platform + Real NOVALUTS.BIN + Film/LUT Bridge for NOVA UI
 *
 * Compiles identically for BOTH:
 *   - ARMv7-A GX9 camera payload (-DGX9_TARGET_ARM)
 *   - macOS/Linux host visual preview simulator (-DGX9_HOST_SIM)
 */
#include "plat.h"
#include "feat.h"
#include "looks.h"
#include "lutc.h"
#include "menu.h"
#include "gx9_hal.h"

#ifdef GX9_HOST_SIM
#include <stdio.h>
#include <string.h>
#endif

/* ---- Global NOVA config & state ---- */
config cfg;
int n_luts = 0;
int n_pack_luts = 0;
int n_user_looks = 0;
int ucam_hud_on = 0;
int ucam_ui_on = 0;
int wb_shift_ab = 0;
int wb_shift_gm = 0;
int film_wb_on = 1;
u8  og_uv = 0;
char lut_name[MAXLUT][20];
unsigned char lut_group[MAXLUT];

/* ---- Freestanding memory primitives (indexed loops: safe under clang/gcc -Os) ---- */
#ifndef GX9_HOST_SIM
void *memset(void *dst, int c, unsigned int n)
{
    u8 *p = (u8 *)dst;
    u8 v = (u8)c;
    for (unsigned int i = 0; i < n; i++) p[i] = v;
    return dst;
}
#endif

void *p_memset(void *dst, int c, u32 n)
{
    u8 *p = (u8 *)dst;
    u8 v = (u8)c;
    for (u32 i = 0; i < n; i++) p[i] = v;
    return dst;
}

void *p_memcpy(void *dst, const void *src, u32 n)
{
    u8 *d = (u8 *)dst;
    const u8 *s = (const u8 *)src;
    for (u32 i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

/* Safe p_peek32: refuses unmapped GX80 addresses (such as pages.c's 0x41e04 shutter counter) */
u32 p_peek32(u32 addr)
{
#ifdef GX9_TARGET_ARM
    if (addr < 0x03E80000u) return 0u;
    return *(volatile u32 *)addr;
#else
    (void)addr;
    return 0u;
#endif
}

/* ---- Filesystem API (GX9 FW 1.5 on ARM, host assets/ on GX9_HOST_SIM) ---- */
#ifdef GX9_HOST_SIM
static FILE *s_hf = NULL;

static const char *map_host_path(const char *path)
{
    if (!path) return "";
    /* Map a:\NOVALUTS.BIN -> /Users/mujtaba/Documents/nova-gx9/assets/NOVALUTS.BIN */
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '\\' || *p == '/') base = p + 1;
    }
    static char buf[256];
    snprintf(buf, sizeof(buf), "/Users/mujtaba/Documents/nova-gx9/assets/%s", base);
    return buf;
}

int p_fopen(const char *path)
{
    if (s_hf) { fclose(s_hf); s_hf = NULL; }
    s_hf = fopen(map_host_path(path), "rb");
    return s_hf ? 0 : -1;
}

int p_fread(void *dst, u32 len)
{
    if (!s_hf) return -1;
    return (int)fread(dst, 1, len, s_hf);
}

int p_fseek(u32 off)
{
    if (!s_hf) return -1;
    return fseek(s_hf, (long)off, SEEK_SET) == 0 ? 0 : -1;
}

int p_fsize(void)
{
    if (!s_hf) return -1;
    long cur = ftell(s_hf);
    fseek(s_hf, 0, SEEK_END);
    long end = ftell(s_hf);
    fseek(s_hf, cur, SEEK_SET);
    return (int)end;
}

void p_fclose(void)
{
    if (s_hf) { fclose(s_hf); s_hf = NULL; }
}
#else /* GX9_TARGET_ARM */
typedef int (*gx9_open_t)(gx9_file_t *, const char *, int, int);
typedef int (*gx9_read_t)(gx9_file_t *, void *, u32);
typedef int (*gx9_close_t)(gx9_file_t *);
typedef s64 (*gx9_seek_t)(gx9_file_t *, int, s64, int);

static gx9_file_t s_f;
static u8 s_fopen_ok = 0;

int p_fopen(const char *path)
{
    gx9_open_t fn = (gx9_open_t)(GX9_FS_OPEN | 1u);
    if (s_fopen_ok) p_fclose();
    if (fn(&s_f, path, 2, 0) == 0) {
        s_fopen_ok = 1;
        return 0;
    }
    return -1;
}

int p_fread(void *dst, u32 len)
{
    if (!s_fopen_ok) return -1;
    gx9_read_t fn = (gx9_read_t)(GX9_FS_READ | 1u);
    return fn(&s_f, dst, len);
}

int p_fseek(u32 off)
{
    if (!s_fopen_ok) return -1;
    gx9_seek_t fn = (gx9_seek_t)(GX9_FS_SEEK | 1u);
    return (fn(&s_f, 0, (s64)off, 0) >= 0) ? 0 : -1;
}

int p_fsize(void)
{
    if (!s_fopen_ok) return -1;
    gx9_seek_t fn = (gx9_seek_t)(GX9_FS_SEEK | 1u);
    s64 end = fn(&s_f, 0, 0, 2);
    fn(&s_f, 0, 0, 0);
    return (end >= 0) ? (int)end : -1;
}

void p_fclose(void)
{
    if (!s_fopen_ok) return;
    gx9_close_t fn = (gx9_close_t)(GX9_FS_CLOSE | 1u);
    fn(&s_f);
    s_fopen_ok = 0;
}
#endif

/* ---- Lease buffer for canister label textures ----
 * On host simulator: static 4 x 24 KiB buffer.
 * On GX9 ARM: uses can.c's built-in resident slot (0 extra BSS so payload fits 608 KiB slot
 * with >50 KiB headroom; future pass can lease from GX9 MPL via pget_mpl 0x040DDD3C). */
#ifdef GX9_HOST_SIM
static u8 s_lease_buf[4 * 24 * 1024] __attribute__((aligned(8)));
static u8 s_lease_busy = 0;

void *p_lease(u32 sz)
{
    if (s_lease_busy || sz > sizeof(s_lease_buf)) return (void *)0;
    s_lease_busy = 1;
    return s_lease_buf;
}

void p_unlease(void *p)
{
    if (p == s_lease_buf) s_lease_busy = 0;
}
#else
void *p_lease(u32 sz) { (void)sz; return (void *)0; }
void  p_unlease(void *p) { (void)p; }
#endif

u32 p_ticks(void) { return gx9_hal_ticks(); }
int p_battery_bars(void) { return 3; }
void p_state_text(int what, char *dst)
{
    if (!dst) return;
    if (what == 5) { dst[0] = '1'; dst[1] = '6'; dst[2] = ':'; dst[3] = '5'; dst[4] = '8'; dst[5] = 0; }
    else dst[0] = 0;
}
int nm_language(void) { return 0; }

/* ---- Real NOVALUTS.BIN Loader + Film/LUT Engine ---- */
#define LUT_REC_SIZE 2212u
static const char GX9_LUT_PATH[] = "a:\\NOVALUTS.BIN";

static u8  s_lut_work[2187];
static u8  s_film_tab[2187];
static u8  s_comp_tab[2187];
/* Lock-free 3-buffer pinned 3D LUT hand-off (UI core -> ISP core 0x0403F31E):
 * 3 slots guarantee a free buffer even while one is published and another is pinned by the hook.
 * {serial30, idx} is published in ONE atomic 32-bit word after dcache_clean + DSB SY + DMB ISH. */
#define GX9_LUT_NBUF 3u
static u16 s_packed_lut[GX9_LUT_NBUF][729 * 2] __attribute__((aligned(4)));
static volatile u32 s_lut_pub     = 0u; /* (serial30 << 2) | idx ; 0 = none published */
static volatile u32 s_lut_reading = 0u; /* idx + 1 while hook copies, 0 = idle */
static u32 s_lut_serial_ctr       = 1u;
static volatile int s_lut_active  = 0;
static u8  s_vlog_preview[256];

static inline void gx9_dmb_ish(void)
{
#ifdef GX9_TARGET_ARM
    __asm__ volatile ("dmb ish" ::: "memory");
#else
    __asm__ volatile ("" ::: "memory");
#endif
}

static int name19_eq(const char *a, const char *b)
{
    for (int i = 0; i < 19; i++) {
        if (a[i] != b[i]) return 0;
        if (!a[i]) return 1;
    }
    return 1;
}

void gx9_luts_scan(void)
{
    u8 hd[8];
    u8 rec_hdr[24];
    n_luts = 0;
    n_pack_luts = 0;
    if (p_fopen(GX9_LUT_PATH) == 0) {
        if (p_fread(hd, 8) == 8 && hd[0] == 'N' && hd[1] == 'L' && hd[2] == 'U' && hd[3] == 'T'
            && (u32)(hd[6] | (hd[7] << 8)) == LUT_REC_SIZE) {
            int count = (int)(hd[4] | (hd[5] << 8));
            if (count > MAXLUT) count = MAXLUT;
            for (int i = 0; i < count; i++) {
                if (p_fseek(8u + (u32)i * LUT_REC_SIZE)) break;
                if (p_fread(rec_hdr, 24) != 24) break;
                for (int k = 0; k < 19; k++) lut_name[i][k] = (char)rec_hdr[k];
                lut_name[i][19] = 0;
                lut_group[i] = rec_hdr[20];
                n_luts++;
            }
        }
        p_fclose();
    }
    n_pack_luts = n_luts;
}

void feat_init(void)
{
    p_memset(&cfg, 0, sizeof(cfg));
    cfg.look_strength = 100;
    cfg.opacity = 92;
    cfg.theme = 0;
    cfg.touch = 1;
    for (int i = 0; i < 256; i++) s_vlog_preview[i] = (u8)i;
    lut9_identity(s_film_tab);
    lut9_identity(s_comp_tab);
    /* Per-boot signature nonce: avoids colliding with cached 0x06359738 after GX9 soft power-off! */
    u32 nonce = (gx9_hal_ticks() ^ 0x00A53C19u) & 0x00FFFFFFu;
#ifdef GX9_TARGET_ARM
    if (gx9_hal_fw_identity_ok() && *(volatile u32 *)0x0403EC98u == GX9_LUT_SIG_CACHE) {
        u32 cached = *(volatile u32 *)GX9_LUT_SIG_CACHE;
        if ((nonce & 0x00FFFFFFu) == (cached & 0x00FFFFFFu)) nonce ^= 0x0055AA33u;
    }
#endif
    if (nonce == 0u) nonce = 1u;
    s_lut_serial_ctr = nonce;
    s_lut_pub        = 0u;
    s_lut_reading    = 0u;
    s_lut_active     = 0;
    gx9_luts_scan();
}

int feat_lut_table(int idx, u8 *dst)
{
    if (!dst || idx < 0 || idx >= n_pack_luts) return 0;
    if (p_fopen(GX9_LUT_PATH) != 0) return 0;
    int ok = (!p_fseek(8u + (u32)idx * LUT_REC_SIZE + 24u) && p_fread(dst, 2187) == 2187);
    p_fclose();
    return ok;
}

int feat_film_lut_index(int lk, int var)
{
    if (lk <= 0 || lk > n_looks) return -1;
    const look *L = &looks[lk - 1];
    if (L->lut < 0) return -1;
    int idx = L->lut, shift = 0;
    if (!(idx < n_pack_luts && L->lutname && name19_eq(lut_name[idx], L->lutname))) {
        idx = -2;
        for (int i = 0; L->lutname && i < n_pack_luts; i++) {
            if (name19_eq(lut_name[i], L->lutname)) { idx = i; break; }
        }
        if (idx < 0) return -2;
        shift = 1;
    }
    if (var > 0 && var <= L->nvar && !shift && L->var[var - 1] >= 0 && L->var[var - 1] < n_pack_luts) {
        idx = L->var[var - 1];
    }
    return idx;
}

int look_count(void) { return n_looks; }
const look *look_get(int idx1) { return (idx1 >= 1 && idx1 <= n_looks) ? &looks[idx1 - 1] : &looks[0]; }
int feat_film_is_lut(int lk) { return lk > 0 && lk <= n_looks && looks[lk - 1].lut >= 0; }
int feat_film_nvar(int lk) { return (lk > 0 && lk <= n_looks) ? looks[lk - 1].nvar : 0; }
const char *feat_film_var_name(int lk, int var) { int i = feat_film_lut_index(lk, var); return i >= 0 ? lut_name[i] : "-"; }

int feat_film_table(int lk, int var, u8 *dst)
{
    int i = feat_film_lut_index(lk, var);
    return (i >= 0) && feat_lut_table(i, dst);
}

/* Tone curve preview (Q14 in/out) from NOVA's real 9x9x9 LUT via lut9_luma_q4 */
int feat_film_curve_y(const u8 *tab, int s, int x)
{
    if (!tab) return x;
    if (x < 0) x = 0;
    if (x > 16384) x = 16384;
    int c16 = (x * 255) / 1024;
    int a = c16 >> 4, f = c16 & 15;
    int l0 = lut9_luma_q4(tab, a);
    int l1 = lut9_luma_q4(tab, a < 255 ? a + 1 : 255);
    int out16 = (l0 * (16 - f) + l1 * f) >> 4;
    out16 = c16 + ((out16 - c16) * s) / 100;
    return (out16 * 1024) / 255;
}

/* Decode 42-byte Panasonic tone record for Lumix look curve preview */
int look_curve_y(int idx, int x)
{
    if (idx <= 0 || idx > n_looks) return x;
    const u8 *rec = looks[idx - 1].rec;
    int x28 = 0, y28 = 0, px = 0, py = 0;
    for (int i = 0; i < 28; i++) {
        int nib = (rec[i >> 1] >> ((i & 1) * 4)) & 15;
        int w = 1 << nib;
        int inc = rec[14 + i];
        int nx = x28 + w * 4;
        int ny = y28 + inc * 64;
        if (x <= nx) {
            int dx = nx - px;
            return dx > 0 ? py + ((ny - py) * (x - px)) / dx : ny;
        }
        px = nx; py = ny; x28 = nx; y28 = ny;
    }
    return x;
}

int tone_active(void)
{
    return cfg.t_contrast || cfg.t_shadows || cfg.t_highlights || cfg.t_black || cfg.t_white || cfg.t_mid;
}

extern int  gx9_lut_hook_install(void);
extern void gx9_lut_hook_remove(void);
extern int  gx9_video_set_bitrate(int level);
extern int  gx9_video_get_bitrate(void);
extern const char *gx9_video_status(void);
extern int  gx9_opengate_set(int mode);
extern int  gx9_opengate_get(void);
extern const char *gx9_opengate_status(void);
extern void gx9_guide_set(int mode, int dim_pct);

void feat_apply_engine(void)
{
    int have_film = (cfg.look > 0 && feat_film_is_lut(cfg.look) && feat_film_table(cfg.look, cfg.film_var, s_film_tab));
    int have_lut  = (cfg.lut > 0 && feat_lut_table(cfg.lut - 1, s_lut_work));
    if (!have_film && !have_lut) {
        s_lut_active = 0;
        gx9_lut_hook_remove();
        return;
    }
    if (have_film) {
        p_memcpy(s_comp_tab, s_film_tab, 2187);
        if (cfg.look_strength < 100) lut9_strength(s_comp_tab, s_comp_tab, cfg.look_strength);
    } else {
        lut9_identity(s_comp_tab);
    }
    if (have_lut) {
        if (ui_lut_strength < 100) lut9_strength(s_lut_work, s_lut_work, ui_lut_strength);
        lut9_compose(s_comp_tab, s_lut_work, s_comp_tab);
    }
    /* Lock-free 3-buffer pinned publish: pick slot neither published nor pinned by ISP hook,
     * pack -> dcache_clean (+ DSB SY) -> DMB ISH -> single atomic 32-bit {serial30, idx} publish. */
    u32 pub_idx = s_lut_pub & 3u;
    gx9_dmb_ish();
    u32 rd = s_lut_reading;
    u32 idx = 0u;
    while (idx < GX9_LUT_NBUF
           && ((s_lut_pub != 0u && idx == pub_idx) || (rd != 0u && idx == rd - 1u))) {
        idx++;
    }
    if (idx >= GX9_LUT_NBUF) idx = (pub_idx + 1u) % GX9_LUT_NBUF;
    gx9_hal_pack_lut3d(s_packed_lut[idx], s_comp_tab);
    gx9_hal_dcache_clean(s_packed_lut[idx], sizeof(s_packed_lut[idx]));
    s_lut_serial_ctr = (s_lut_serial_ctr + 1u) & 0x3FFFFFFFu;
    if ((s_lut_serial_ctr & 0x00FFFFFFu) == 0u) s_lut_serial_ctr = (s_lut_serial_ctr + 1u) & 0x3FFFFFFFu;
    if (s_lut_serial_ctr == 0u) s_lut_serial_ctr = 1u;
    gx9_dmb_ish();
    s_lut_pub = (s_lut_serial_ctr << 2) | idx;
    gx9_dmb_ish();
    s_lut_active = 1;
    gx9_lut_hook_install();
}

void feat_apply_look(void) { feat_apply_engine(); }
void feat_apply_assist(void) { gx9_guide_set(cfg.guides, cfg.guide_dim ? cfg.guide_dim : 60); }
void feat_apply_camui(void) {}
void feat_apply_ecm(void) {}
void feat_apply_native(void) {}
void feat_apply_rec_limit(void) {}
void feat_apply_sscan(void) {}
void feat_apply_video(void)
{
    gx9_video_set_bitrate(cfg.br4k);
    cfg.br4k = gx9_video_get_bitrate();
    gx9_opengate_set(cfg.open_gate);
    cfg.open_gate = gx9_opengate_get();
}
void feat_grain_changed(void) {}
void feat_reset_all(void) { gx9_opengate_set(0); gx9_video_set_bitrate(0); feat_init(); }
void feat_note(const char *msg, u32 ms) { (void)msg; (void)ms; }
const char *feat_status(void)
{
    const char *og = gx9_opengate_status();
    if (og) return og;
    const char *vs = gx9_video_status();
    if (vs) return vs;
    return s_lut_active ? "GX9 LUT ACTIVE" : "GX9 1.5 READY";
}
const char *feat_cfg_state(void) { return "GX9 RAM"; }
void feat_film_loading(void) {}
int feat_lut_base(int idx) { (void)idx; return 0; }
int feat_lut_is_card(int idx) { (void)idx; return 0; }
int feat_lut_preview(int idx, u8 *dst) { return feat_lut_table(idx, dst); }
void feat_lut_select(int idx) { cfg.lut = idx; feat_apply_engine(); }
void feat_lut_set_base(int idx, int vlog) { (void)idx; (void)vlog; }
const u8 *feat_vlog_preview(void) { return s_vlog_preview; }
int feat_webcam_running(void) { return 0; }
void feat_webcam_toggle(void) {}
void og_uv_changed(void) {}

/* Lock-free pinned reader for GX9 image-pipeline hook (0x0403F31E on ISP core).
 * Must be paired with gx9_lut_release() when non-NULL is returned. */
const u16 *gx9_lut_acquire(u32 *serial_out)
{
    if (!s_lut_active) return (const u16 *)0;
    for (int tries = 0; tries < 8; tries++) {
        u32 p = s_lut_pub;
        if (p == 0u) return (const u16 *)0;
        u32 idx = p & 3u;
        if (idx >= GX9_LUT_NBUF) return (const u16 *)0;
        s_lut_reading = idx + 1u;
        gx9_dmb_ish();
        if (s_lut_pub == p) {
            if (serial_out) *serial_out = p >> 2;
            return s_packed_lut[idx];
        }
    }
    s_lut_reading = 0u;
    return (const u16 *)0;
}

void gx9_lut_release(void)
{
    gx9_dmb_ish();
    s_lut_reading = 0u;
}

/* ---- GX80-only S9 / G9P stubs (intentionally disabled on GX9) ---- */
const char * const G9P_ISOLO[] = { "Auto", (const char *)0 };
const char * const G9P_ISOHI[] = { "Auto", (const char *)0 };
const char * const G9P_MINSS[] = { "Auto", (const char *)0 };
void g9p_ae_changed(void) {}
void g9p_inf_fn(void) {}
void g9p_inf_night(void) {}
void g9p_pg_afscope(void) {}
void g9p_pg_camset(void) {}
void g9p_pg_eo(void) {}
void g9p_pg_fn(void) {}
void g9p_pg_night(void) {}

int  s9_enabled = 0;
int  s9_is_open(void) { return 0; }
int  s9_animating(void) { return 0; }
void s9_init(void) {}
void s9_open(void) {}
void s9_close(void) {}
void s9_tick(void) {}
void s9_draw(void) {}
void s9_bar(void) {}
void s9_guide(void) {}
void s9_toast(const char *s) { (void)s; }
void s9_back_from_nova(void) {}
int  s9_key(u32 k) { (void)k; return 0; }
int  s9_touch(int x, int y, int ev) { (void)x; (void)y; (void)ev; return 0; }
