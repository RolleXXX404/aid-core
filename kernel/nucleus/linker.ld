/*
 * AID Nucleus — раскладка образа (веха M1).
 *
 * Ядро — static-PIE, связанное с адресом верхней половины VA (IMAGE_BASE в
 * kernel/mm/src/layout.rs). Загрузчик кладёт образ по любому физическому адресу,
 * кратному 2 МиБ (протокол arm64 Image): boot.S применяет R_AARCH64_RELATIVE со
 * смещением «физический адрес − адрес связывания», а после включения MMU ядро
 * применяет их ещё раз со смещением KASLR. Части образа выровнены на 64 КиБ,
 * поэтому права W^X задаются страницами и при 4K, и при 16K (раздел 7.5).
 */
OUTPUT_ARCH(aarch64)
ENTRY(_start)

PHDRS
{
    text    PT_LOAD FLAGS(5);    /* R X */
    rodata  PT_LOAD FLAGS(4);    /* R   */
    data    PT_LOAD FLAGS(6);    /* R W */
    dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS
{
    . = 0xffffc00000000000;
    __image_start = .;

    .text : {
        KEEP(*(.text.head))      /* заголовок arm64 Image — строго первым */
        *(.text.boot)
        *(.text .text.*)
    } :text

    . = ALIGN(0x10000);
    __rodata_start = .;
    .rodata : { *(.rodata .rodata.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .hash : { *(.hash) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .rela.dyn : ALIGN(8) {
        __rela_start = .;
        *(.rela .rela.*)
        __rela_end = .;
    } :rodata

    . = ALIGN(0x10000);
    __data_start = .;
    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) } :data
    .dynamic : { *(.dynamic) } :data :dynamic
    .got : { *(.got .got.*) } :data
    .got.plt : { *(.got.plt) } :data
    .data : { *(.data .data.*) } :data

    .bss : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :data

    . = ALIGN(0x10000);
    __image_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
        *(.interp)
    }
}

__image_size = ABSOLUTE(__image_end - __image_start);
__link_base = ABSOLUTE(__image_start);
