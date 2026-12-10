@ gx9_hdr.S -- Exact 8-byte GXLD header placed at ORIGIN (+0), so nova_gx9_entry lands at ORIGIN+8
@ Matches loader_gx9.S:
@   [BASE + 0] == "GXLD" (0x444C5847)
@   [BASE + 4] == total image size in bytes (4-byte aligned)
@   [BASE + 8] == nova_gx9_entry (called via `add.w r1, r6, #9; blx r1`)

    .section .gxld_hdr,"a",%progbits
    .balign 4
    .global gxld_header
gxld_header:
    .ascii "GXLD"
    .word  _gxld_file_size
