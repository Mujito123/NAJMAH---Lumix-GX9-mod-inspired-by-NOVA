/* gx9_nova.ld — Linker script for NOVA UI RAM payload on Lumix DC-GX9 (FW 1.5)
 *
 * Targets the hardware-verified 608 KiB RAM landing zone at 0x84758000.
 * Refuses to link if image + BSS exceeds 608 KiB (0x847F0000 = postboot1 base).
 */
ENTRY(nova_gx9_entry)

MEMORY {
    GX9_RAM (rwx) : ORIGIN = 0x04758000, LENGTH = 608K
}

SECTIONS {
    .text : {
        KEEP(*(.text.entry))
        *(.stubh*)
        *(.stublut*)
        *(.text*)
        *(.rodata*)
    } > GX9_RAM

    .data : {
        *(.data*)
    } > GX9_RAM

    .bss (NOLOAD) : {
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        __bss_end = .;
    } > GX9_RAM

    _end = .;
    ASSERT(_end <= 0x047F0000, "NOVA GX9 payload exceeds 608 KiB RAM slot (collides with postboot1)")
}
