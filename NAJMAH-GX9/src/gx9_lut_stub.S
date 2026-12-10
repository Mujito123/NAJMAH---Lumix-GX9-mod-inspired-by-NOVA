@ gx9_lut_stub.S -- Position-independent near trampoline for GX9 3D LUT call site 0x0403F31E
@
@ Copied to STUB_LUT_SLOT (0x03E9F0CC, right after 48-byte display stub at 0x03E9F098..0x03E9F0C8).
@ Distance from 0x0403F31E -> 0x03E9F0CC is -0x1A0252 (~1.6 MiB), well within +-16 MiB BL range.
@
@ Original instruction at 0x0403F31E (verified in real GX9 1.5 program.bin):
@   ff f7 37 fb   bl 0x0403E990   (r0 = u8 *sec = image + 0x14E4)
@
@ Trampoline contract:
@   1. Save {r0-r3, r12, lr} (8-byte aligned stack)
@   2. Call gx9_lut_inject_cb(r0 = sec) via Llut_cb
@   3. Restore {r0-r3, r12, lr}
@   4. Tail-call original 0x0403E990 (r0 = sec intact, lr = 0x0403F323 intact)

    .syntax unified
    .thumb

    .section .stublut,"ax",%progbits
    .balign 4
    .global stub_lut_start
stub_lut_start:
    push    {r0-r3,r12,lr}          @ 0x00  preserve sec (r0) and return address (lr)
    ldr     r3, Llut_cb             @ 0x04  r3 = gx9_lut_inject_cb | 1 (patched at install)
    blx     r3                      @ 0x06  gx9_lut_inject_cb(sec)
    pop     {r0-r3,r12,lr}          @ 0x08  restore original r0..r3, r12, lr
    ldr     r3, Llut_orig           @ 0x0c  r3 = 0x0403E991 (original LUT apply fn | 1)
    bx      r3                      @ 0x0e  tail-call 0x0403E990(sec); returns directly to 0x0403F323
    .balign 4
Llut_cb:
    .word   0                       @ 0x10  <- patched with gx9_lut_inject_cb | 1
Llut_orig:
    .word   0x0403E991              @ 0x14  <- original GX9 LUT apply function (Thumb)
    .global stub_lut_end
stub_lut_end:

    .section .note.GNU-stack,"",%progbits
