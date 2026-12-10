@ stub.S -- the near trampoline, copied to 0x03E9F098 (STUB_SLOT) at run time.
@
@ Why a copied blob and not a linked function: the payload is linked at 0x00A13000, which is
@ ~62 MiB away from postboot1, far outside the +-16 MiB range of a Thumb-2 B.W. So the payload
@ carries these bytes as data, writes them into the 104 B of padding inside the loader-hook slot
@ (0x03E9F098), then B.Ws the swap funnel to that address.
@
@ The blob is POSITION INDEPENDENT: every absolute value is loaded from a literal inside the blob
@ (`ldr rX, Lxx`, PC-relative). The one literal the payload must fill in is Lhook, which it writes
@ as (function address | 1) -- Thumb bit, PAYLOAD-RULES 9 -- after copying the blob.
@
@ Contract (upstream NOVA's disp_swap_tramp, repo/developer/src/disp.c:55-89):
@   hook_swap(r0 = EGLSurface, r1 = int *idxp) -> 1 = suppress, 0 = let the swap happen
@   suppress : *idxp already holds the current index, eglWaitClient() has drained the GPU queue,
@              so returning 1 without running the funnel IS a successful "swap" from the caller's
@              point of view, while the scan-out address never changes.
@   pass     : replay the two displaced instructions and continue at 0x0480A446.
@
@ SP stays 8-byte aligned: `push {r0-r3,r12,lr}` is 24 B and the replayed `push {r4,r5,r6,lr}` is 16 B.

    .syntax unified
    .thumb

    .section .stubh,"ax",%progbits
    .balign 4
    .global stub_h_start
stub_h_start:
    push    {r0-r3,r12,lr}          @ 0x00  8-aligned frame; r0/r1 survive the C call
    ldr     r3, Lhook               @ 0x04  r3 = hook_swap | 1  (filled in by the payload)
    blx     r3                      @ 0x06  hook_swap(surface, idxp) -> r0
    cmp     r0, #0                  @ 0x08
    bne     Lsup                    @ 0x0a  non-zero => suppress the exchange
    pop     {r0-r3,r12,lr}          @ 0x0c  pass through: restore the entry registers exactly
    ldr     r2, Lsite               @ 0x10  replay #1: ldr r2,[pc,#0x100] (the literal's ADDRESS)
    ldr     r2, [r2]                @ 0x12  ... and read the live value (0x07DF5BFC, asserted at install)
    push    {r4,r5,r6,lr}           @ 0x14  replay #2
    ldr     r3, Lcont               @ 0x16  use r3 (caller-saved, dead at 0x0480A446) so r2 stays 0x07DF5BFC!
    bx      r3                      @ 0x18  continue at FUNNEL_CONT (0x0480A446)
Lsup:
    pop     {r0-r3,r12,lr}          @ 0x1a
    movs    r0, #1                  @ 0x1e  the funnel always returns 1: this is a "successful" swap
    bx      lr                      @ 0x20  return to the funnel's caller (0x047F421D)
    .balign 4
Lhook:
    .word   0                       @ 0x24  <- payload patches this with hook_swap|1
Lsite:
    .word   0x0480A544              @ 0x28  FUNNEL_LIT_ADDR (hard-coded on purpose, see sites.h)
Lcont:
    .word   0x0480A447              @ 0x2c  FUNNEL_CONT | 1
    .global stub_h_end
stub_h_end:

    .section .note.GNU-stack,"",%progbits
