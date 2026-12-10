/* gx9_nova_04758000.ld — Exact GXLD linker script for 0x04758000 (608 KiB slot) */
ENTRY(nova_gx9_entry)

MEMORY {
    GX9_RAM (rwx) : ORIGIN = 0x04758000, LENGTH = 608K
}

SECTIONS {
    _img_start = .;
    .gxld_hdr : {
        KEEP(*(.gxld_hdr))
    } > GX9_RAM

    .text : {
        ASSERT(. == ORIGIN(GX9_RAM) + 8, "nova_gx9_entry MUST start at ORIGIN + 8 for GXLD ABI");
        KEEP(*(.text.entry))
        *(.stubh*)
        *(.stublut*)
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > GX9_RAM

    .data : {
        *(.data*)
        . = ALIGN(4);
        _data_end = .;
    } > GX9_RAM

    _gxld_file_size = ABSOLUTE(_data_end) - ORIGIN(GX9_RAM);

    .bss (NOLOAD) : {
        . = ALIGN(4);
        __bss_start = .;
        *(.bss*)
        *(.far*)
        *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > GX9_RAM

    _end = .;
    ASSERT(_end <= 0x047F0000, "NOVA GX9 payload exceeds 608 KiB RAM slot (collides with postboot1)")

    /DISCARD/ : {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.eh_frame*)
        *(.comment*)
    }
}
