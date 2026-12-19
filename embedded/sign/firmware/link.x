/* Code at 0, data at 0x2000_0000, as on a Cortex-M. RAM is larger than an STM32F415's 192 kB, so
   that the run shows what the signing needs rather than failing: the runner reports the heap's
   peak and the stack's depth to compare with a board. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 4M
  RAM : ORIGIN = 0x20000000, LENGTH = 1M
}
ENTRY(sign_entry);
SECTIONS
{
  .text : { *(.text .text.*) } > FLASH
  .rodata : { *(.rodata .rodata.*) } > FLASH
  .data : { *(.data .data.*) } > RAM AT > FLASH
  .bss (NOLOAD) : { *(.bss .bss.* COMMON) } > RAM
  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.*) }
}
