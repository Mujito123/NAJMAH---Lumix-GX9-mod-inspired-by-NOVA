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
    ((dcache_fn)GX9_DCACHE_CLEAN)(addr, len); /* ARM mode: no |1 */
}

void gx9_hal_dcache_clean_inv(void *addr, u32 len)
{
    ((dcache_fn)GX9_DCACHE_CLEAN_INV)(addr, len); /* ARM mode: no |1 */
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

#else /* Host build stubs for visual simulator / unit tests */

static u32 s_host_ms = 0;
int  gx9_hal_safe_mode_requested(void) { return 0; }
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
    sec[GX9_LUT3D_FLAGS] = flags;
    *(volatile u16 *)(sec + GX9_LUT3D_VALUE) = 0u;
    *(volatile u32 *)(sec + GX9_LUT3D_MODE)  = 7u;

    sec[GX9_LUT3D_SIG + 0] = (u8)(serial);
    sec[GX9_LUT3D_SIG + 1] = (u8)(serial >> 8);
    sec[GX9_LUT3D_SIG + 2] = (u8)(serial >> 16);
    sec[GX9_LUT3D_SIG + 3] = 'L';
    *(volatile u16 *)(sec + GX9_LUT3D_SIG + 4) = (u16)(0x5800u | (serial >> 24));
    *(volatile u16 *)(sec + GX9_LUT3D_SIG + 6) = 0x4C33u; /* "3L" */
}
