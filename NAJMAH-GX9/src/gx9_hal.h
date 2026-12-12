/* gx9_hal.h — Panasonic Lumix DC-GX9 (MC282, FW 1.5) HAL for NOVA Full UI Engine
 *
 * Uses verified MMU runtime VAs cross-checked across:
 *   - angelevil-code/gx9-nova-menu (port/gx9/sdk/gx9.h, port/gx9/novahold/sites.h)
 *   - FuchaZ/gx9-firmware-lab (port/gx9_plat.h, port/gx9_lut.h)
 */
#ifndef GX9_HAL_H
#define GX9_HAL_H

typedef unsigned int   u32;
typedef unsigned short u16;
typedef unsigned char  u8;
typedef long long      s64;

/* ---- GX9 FW 1.5 Memory Map (MMU runtime VAs) ---- */
#define GX9_PROGRAM_BASE     0x03E80000u
#define GX9_POSTBOOT1_BASE   0x047F0000u
#define GX9_PAYLOAD_BASE     0x04758000u  /* 608 KiB RAM slot (0x04758000..0x047F0000) */
#define GX9_PAYLOAD_MAX_SIZE (608u * 1024u)

/* ---- GX9 Display Takeover (hardware-verified intact=29/29, panelw=864) ---- */
#define GX9_PANEL_W          864u
#define GX9_PANEL_H          480u
#define GX9_OSD_W            1280u
#define GX9_OSD_H            720u
#define GX9_OSD_STRIDE       5120u        /* 1280 * 4 bytes ARGB32 */

#define GX9_FUNNEL           0x0480A442u  /* swap funnel entry in postboot1 */
#define GX9_FUNNEL_ORIG      0xB5704A40u  /* ldr r2,[pc,#0x100]; push {r4,r5,r6,lr} */
#define GX9_FUNNEL_CONT      0x0480A446u
#define GX9_FUNNEL_LIT_ADDR  0x0480A544u
#define GX9_FUNNEL_LIT_VALUE 0x07DF5BFCu
#define GX9_EGL_WAIT_CLIENT  0x047F83AEu

#define GX9_STUB_SLOT        0x03E9F098u  /* 104 B near trampoline slot inside loader page */
#define GX9_STUB_SLOT_LEN    104u
#define GX9_STUB_SLOT_FILL   0xFFu

#define GX9_RO_SCR_LCD       0x07F98248u  /* +0x2C -> surface record S */
#define GX9_SCR_REC_OFF      0x2Cu
#define GX9_FB_A             0x09DB0800u
#define GX9_FB_B             0x09A2C800u
#define GX9_BUS_BIT          0x10000000u

/* ---- GX9 Input (combined key mask u32, read-only) ---- */
#define GX9_KEY_MASK_ADDR    0x062191A8u
#define GX9_KEY_UP           0x0008u      /* HW-confirmed */
#define GX9_KEY_DOWN         0x0010u      /* HW-confirmed */
#define GX9_KEY_RIGHT        0x0020u      /* Needs HW verification */
#define GX9_KEY_LEFT         0x0040u      /* Needs HW verification */
#define GX9_KEY_FN2          0x0080u      /* Inferred — needs HW dump */
#define GX9_KEY_PLAY         0x0100u      /* Needs HW verification */
#define GX9_KEY_AFAE         0x0400u      /* HW-confirmed */
#define GX9_KEY_DISP         0x0800u      /* Needs HW verification */
#define GX9_KEY_SET          0x1000u      /* HW-confirmed */

/* ---- GX9 Kernel (Thumb — call with |1) ---- */
#define GX9_DLY_TSK          0x041B2F34u  /* void (u32 ms) */
#define GX9_SYS_TICKS        0x04079CE8u  /* u32 (void) */

/* ---- GX9 Filesystem (Thumb — call with |1) ---- */
typedef struct { u8 raw[0x20]; } gx9_file_t;
#define GX9_FS_OPEN          0x04209A2Cu
#define GX9_FS_READ          0x04209BEAu
#define GX9_FS_WRITE         0x04209C28u
#define GX9_FS_CLOSE         0x04209BDCu
#define GX9_FS_SEEK          0x04209C64u  /* NOTE: 0x04209CE8 is fs_tell, NOT seek */

/* ---- GX9 Cache & IRQ (ARM mode — DO NOT |1) ---- */
#define GX9_DCACHE_CLEAN_INV 0x04326778u
#define GX9_DCACHE_CLEAN     0x0432688Cu
#define GX9_ICACHE_INVAL     0x043269A0u
#define GX9_IRQ_LOCK         0x04326468u
#define GX9_IRQ_RESTORE      0x041B1C30u

/* ---- GX9 3D LUT Register Image ---- */
#define GX9_LUT3D_SEC        0x14E4u
#define GX9_LUT3D_FLAGS      0x04u        /* 0x05 or 0x07 */
#define GX9_LUT3D_VALUE      0x06u        /* 0 */
#define GX9_LUT3D_MODE       0x08u        /* 7 = custom */
#define GX9_LUT3D_NODES_AT   0x0Cu        /* 729 x {u16 Y, u16 (Cr | Cb<<6)} */
#define GX9_LUT3D_SIG        0xB70u       /* 8-byte change signature */

/* ---- GX9 Live Camera State & Identity (verified against program.bin) ---- */
#define GX9_MODEL_STR_ADDR   0x03F1C020u  /* "DC-GX9" / "DC-GX7MK3" prefix "DC-G" (0x472D4344) */
#define GX9_FW_VER_ADDR      0x03F60002u  /* u16 == 0x0151 (GX9 v1.5) */
#define GX9_MC282_ADDR       0x04077110u  /* "MC282\0" (universal GX9 / GX7 Mk III model code) */
#define GX9_UI_MODE_ADDR     0x05EC0B4Cu  /* u16: 0x1001 = Live View, 0x3001 = Playback/Review */
#define GX9_UI_MODE_PLAYBACK 0x3001u
#define GX9_LUT_SIG_CACHE    0x06359738u  /* per-unit LUT signature cache (literal @ 0x0403EC98) */

#define GX9_STATE_S2         0x06137C90u  /* HW-verified mirror base (literal @ 0x041A7F5C) */
#define GX9_REC_MOVIE_ADDR   0x061381B1u  /* S2 + 0x521: normal movie recording active */
#define GX9_REC_4KP_ADDR     0x06138715u  /* S2 + 0xA85: 4K Photo / Post-Focus burst active */
#define GX9_REC_SUB_ADDR     0x06138716u  /* S2 + 0xA86: secondary movie recording state */
#define GX9_DRIVE_MODE_ADDR  0x0613C1F9u  /* [0x041A5D8C]+9: 9=4K Photo, 10=Post-Focus */
#define GX9_DRIVE_SUB_ADDR   0x05EC75E2u  /* [0x041A7F60]-0x68+2: 2 suppresses 4K Photo */

/* ---- Safety Gates ---- */
#define GX9_SAFE_FILE        "a:\\GX9SAFE.TXT"
#define GX9_FUSE_MAX_FAILS   3u

/* HAL API */
int  gx9_hal_fw_identity_ok(void);
int  gx9_hal_safe_mode_requested(void);
int  gx9_hal_is_recording(void);
int  gx9_hal_is_4kphoto_drive(void);
int  gx9_hal_is_playback(void);
void gx9_hal_sleep_ms(u32 ms);
u32  gx9_hal_ticks(void);
void gx9_hal_egl_wait_client(void);
void gx9_hal_dcache_clean(void *addr, u32 len);
void gx9_hal_dcache_clean_inv(void *addr, u32 len);
void gx9_hal_icache_inval_smp(void);
u32  gx9_hal_irq_lock(void);
void gx9_hal_irq_restore(u32 st);
u32  gx9_hal_read_keys(void);
void gx9_hal_pack_lut3d(u16 *packed_dst, const u8 *nova_lut_2187);
void gx9_hal_apply_lut3d(u8 *reg_image, const u16 *packed_src, u32 serial, u8 flags);

#endif /* GX9_HAL_H */
