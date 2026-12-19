/* As side-channel-toolkit's embedded/leakage/link.x: code at 0, data at 0x2000_0000, as on a
   Cortex-M. Nothing is collected: every exported probe stays in the image, and the whole of
   voleith with them, about 2 MB of code: FLASH and RAM are larger than a Cortex-M4's, which the
   interpreter allows (a real board needs the sections collected). */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 16M
  RAM : ORIGIN = 0x20000000, LENGTH = 1M
}
ENTRY(leakage_entry);
SECTIONS
{
  .text : { *(.text .text.*) } > FLASH
  .rodata : { *(.rodata .rodata.*) } > FLASH
  .data : { *(.data .data.*) } > RAM AT > FLASH
  .bss (NOLOAD) : { *(.bss .bss.* COMMON) } > RAM
  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.*) }
}
