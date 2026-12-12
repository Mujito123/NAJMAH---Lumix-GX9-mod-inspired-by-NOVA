/* gx9_hal.c — GX9 v1.5 Hardware Abstraction Layer for NOVA Full UI Engine */
#include "gx9_hal.h"

#ifdef GX9_TARGET_ARM

typedef int  (*fs_open_fn)(gx9_file_t *, const char *, int, int);
typedef int  (*fs_close_fn)(gx9_file_t *);
typedef void (*dly_fn)(u32);
typedef u32  (*ticks_fn)(void);
typedef u32  (*egl_wait_fn)(void);
typedef void (*dcache_fn)(void *, u32);
typedef void (*icache_fn)(void);
typedef u32  (*irq_lock_fn)(void);
typedef void (*irq_rest_fn)(u32);

int gx9_hal_safe_mode_requested(void)
{
    gx9_file_t f;
    fs_open_fn fn_open = (fs_open_fn)(GX9_FS_OPEN | 1u);
    fs_close_fn fn_close = (fs_close_fn)(GX9_FS_CLOSE | 1u);
    if (fn_open(&f, GX9_SAFE_FILE, 2, 0) == 0) {
        fn_close(&f);
        return 1;
    }
    return 0;
}

void gx9_hal_sleep_ms(u32 ms)
{
    ((dly_fn)(GX9_DLY_TSK | 1u))(ms);
}

u32 gx9_hal_ticks(void)
{
    return ((ticks_fn)(GX9_SYS_TICKS | 1u))();
}

void gx9_hal_egl_wait_client(void)
{
    ((egl_wait_fn)(GX9_EGL_WAIT_CLIENT | 1u))();
}

void gx9_hal_dcache_clean(void *addr, u32 len)
{
    /* Firmware 0x0432688C ends with DMB SY (0xF57FF05F), NOT DSB SY!
     * Real GX9 hardware requires DSB SY so uncached display DMA (0x19A2C800/0x19DB0800)
     * and ISP LUT readers observe completed writes (prevents garbled screen & first-shot tear). */
    ((dcache_fn)GX9_DCACHE_CLEAN)(addr, len); /* ARM mode: no |1 */
    __asm__ volatile ("dsb sy" ::: "memory");
}

void gx9_hal_dcache_clean_inv(void *addr, u32 len)
{
    ((dcache_fn)GX9_DCACHE_CLEAN_INV)(addr, len); /* ARM mode: no |1 */
    __asm__ volatile ("dsb sy" ::: "memory");
}

void gx9_hal_icache_inval_smp(void)
{
    ((icache_fn)GX9_ICACHE_INVAL)(); /* local core ARM helper */
    __asm__ volatile (
        "dsb ish\n\t"
        "mcr p15, 0, %0, c7, c1, 0\n\t"  /* ICIALLUIS (all 4 Cortex-A7 cores) */
        "mcr p15, 0, %0, c7, c1, 6\n\t"  /* BPIALLIS  */
        "dsb ish\n\t"
        "isb\n\t"
        : : "r"(0) : "memory"
    );
}

u32 gx9_hal_irq_lock(void)
{
    return ((irq_lock_fn)GX9_IRQ_LOCK)(); /* ARM mode */
}

void gx9_hal_irq_restore(u32 st)
{
    ((irq_rest_fn)GX9_IRQ_RESTORE)(st); /* ARM mode */
}

u32 gx9_hal_read_keys(void)
{
    return *(volatile u32 *)GX9_KEY_MASK_ADDR;
}

/* Fail-closed GX9 v1.5 recording-in-progress check (identical to firmware 0x041A7D1C(0), 319 callers).
 * Verifies the firmware literal & ldrb.w instructions before trusting RAM addresses; returns 1 on mismatch. */
int gx9_hal_is_recording(void)
{
    if (*(volatile u32 *)0x041A7F5Cu != GX9_STATE_S2) return 1;
    if (*(volatile u32 *)0x041A7CE6u != 0x1A85F891u)  return 1; /* ldrb.w r1, [r1, #0xa85] */
    if (*(volatile u32 *)0x041A7CF6u != 0x1521F891u)  return 1; /* ldrb.w r1, [r1, #0x521] */
    if (*(volatile u32 *)0x041A7D00u != 0x1A86F891u)  return 1; /* ldrb.w r1, [r1, #0xa86] */
    return (*(volatile u8 *)GX9_REC_MOVIE_ADDR != 0u)
        || (*(volatile u8 *)GX9_REC_4KP_ADDR   != 0u)
        || (*(volatile u8 *)GX9_REC_SUB_ADDR   != 0u);
}

/* Fail-closed GX9 v1.5 4K Photo / Post-Focus drive-mode check (identical to firmware 0x041A598C()).
 * Verifies firmware literals & opcodes before reading RAM; returns 1 (fail-closed) on mismatch. */
int gx9_hal_is_4kphoto_drive(void)
{
    if (*(volatile u32 *)0x041A5D8Cu != 0x0613C1F0u) return 1;
    if (*(volatile u32 *)0x041A7F60u != 0x05EC7648u) return 1;
    if (*(volatile u32 *)0x041A5992u != 0x29097A41u) return 1; /* ldrb r1,[r0,#9]; cmp r1,#9 */
    if (*(volatile u32 *)0x041A5996u != 0x290AD001u) return 1; /* beq +2; cmp r1,#10 */
    if (*(volatile u32 *)0x041A7E10u != 0x47707880u) return 1; /* ldrb r0,[r0,#2]; bx lr */
    u8 dm = *(volatile u8 *)GX9_DRIVE_MODE_ADDR;
    if (dm != 9u && dm != 10u) return 0;
    return (*(volatile u8 *)GX9_DRIVE_SUB_ADDR != 2u) ? 1 : 0;
}

/* Fail-closed GX9 / GX7 Mk III (MC282) FW 1.5 (0x0151) identity gate.
 * Refuses cleanly on any non-MC282 body or non-1.5 firmware version before touching hooks. */
int gx9_hal_fw_identity_ok(void)
{
    if (*(volatile u16 *)GX9_FW_VER_ADDR        != 0x0151u)     return 0; /* FW v1.5 */
    if (*(volatile u32 *)GX9_MC282_ADDR         != 0x3832434Du) return 0; /* "MC28" */
    if (*(volatile u16 *)(GX9_MC282_ADDR + 4u)  != 0x0032u)     return 0; /* "2\0" */
    if (*(volatile u32 *)GX9_MODEL_STR_ADDR     != 0x472D4344u) return 0; /* "DC-G" (GX9 / GX7MK3) */
    return 1;
}

/* Fail-closed playback/auto-review UI mode check (0x05EC0B4C == 0x3001).
 * Prevents re-grading an already-graded photo if review re-enters 0x0403F31E. */
int gx9_hal_is_playback(void)
{
    if (*(volatile u32 *)0x041B2F30u != GX9_UI_MODE_ADDR) return 0;
    return (*(volatile u16 *)GX9_UI_MODE_ADDR == GX9_UI_MODE_PLAYBACK) ? 1 : 0;
}

#else /* Host build stubs for visual simulator / unit tests */

static u32 s_host_ms = 0;
int  gx9_hal_fw_identity_ok(void) { return 1; }
int  gx9_hal_safe_mode_requested(void) { return 0; }
int  gx9_hal_is_recording(void) { return 0; }
int  gx9_hal_is_4kphoto_drive(void) { return 0; }
int  gx9_hal_is_playback(void) { return 0; }
void gx9_hal_sleep_ms(u32 ms) { s_host_ms += ms; }
u32  gx9_hal_ticks(void) { s_host_ms += 16; return s_host_ms; }
void gx9_hal_egl_wait_client(void) {}
void gx9_hal_dcache_clean(void *addr, u32 len) { (void)addr; (void)len; }
void gx9_hal_dcache_clean_inv(void *addr, u32 len) { (void)addr; (void)len; }
void gx9_hal_icache_inval_smp(void) {}
u32  gx9_hal_irq_lock(void) { return 0; }
void gx9_hal_irq_restore(u32 st) { (void)st; }
u32  gx9_hal_read_keys(void) { return 0; }

#endif /* GX9_TARGET_ARM */

/* Portable 8-sublattice Venus Engine 3D LUT packer (identical to NOVA lut3d.c & FuchaZ gx9_lut.h) */
static const u8 s_grp_order[8] = { 0, 4, 1, 2, 5, 6, 3, 7 };

void gx9_hal_pack_lut3d(u16 *packed_dst, const u8 *nova_lut_2187)
{
    u32 n = 0, d, g, i, j, k;
    for (d = 0; d < 8; d++) {
        u32 pb = d & 1u, pc = (d >> 1) & 1u, pa = (d >> 2) & 1u;
        for (g = 0; g < 8; g++) {
            u32 want = s_grp_order[g];
            for (i = pa; i <= 8; i += 2)
                for (k = pc; k <= 8; k += 2)
                    for (j = pb; j <= 8; j += 2) {
                        u32 m = ((u32)(i == 8) << 2) | ((u32)(j == 8) << 1) | (u32)(k == 8);
                        if (m != want) continue;
                        const u8 *e = nova_lut_2187 + ((i * 9u + k) * 9u + j) * 3u;
                        packed_dst[2u * n]      = (u16)(e[0] & 63u);
                        packed_dst[2u * n + 1u] = (u16)((e[2] & 63u) | ((u32)(e[1] & 63u) << 6));
                        n++;
                    }
        }
    }
}

void gx9_hal_apply_lut3d(u8 *reg_image, const u16 *packed_src, u32 serial, u8 flags)
{
    u8 *sec = reg_image + GX9_LUT3D_SEC;
    volatile u32 *dst = (volatile u32 *)(sec + GX9_LUT3D_NODES_AT);
    const u32 *src = (const u32 *)packed_src;
    for (u32 i = 0; i < 729u; i++) {
        dst[i] = src[i];
    }
#ifdef GX9_TARGET_ARM
    /* Ensure all 729 nodes are visible before updating flags/mode/signature */
    __asm__ volatile ("dmb ish" ::: "memory");
#endif
    sec[GX9_LUT3D_FLAGS] = flags;
    *(volatile u16 *)(sec + GX9_LUT3D_VALUE) = 0u;
    *(volatile u32 *)(sec + GX9_LUT3D_MODE)  = 7u;

    sec[GX9_LUT3D_SIG + 0] = (u8)(serial);
    sec[GX9_LUT3D_SIG + 1] = (u8)(serial >> 8);
    sec[GX9_LUT3D_SIG + 2] = (u8)(serial >> 16);
    sec[GX9_LUT3D_SIG + 3] = 'L';
    *(volatile u16 *)(sec + GX9_LUT3D_SIG + 4) = (u16)(0x5800u | (serial >> 24));
    *(volatile u16 *)(sec + GX9_LUT3D_SIG + 6) = 0x4C33u; /* "3L" */
#ifdef GX9_TARGET_ARM
    __asm__ volatile ("dmb ish" ::: "memory");
#endif
}
