// SPDX-License-Identifier: Apache-2.0
// AID Nucleus — копирование и заполнение памяти ядра (AID Labs, H22).
//
// На цели aarch64-unknown-none-softfloat (без NEON, strict-align) компилятор встраивает
// копию не длиннее 32 байт, а всякую длиннее — вызов memcpy (заполнение — memset): каждая
// копия сообщения IPC (64 байта), capability (56), итога вызова. Обобщённые memcpy и memset
// из compiler_builtins — слабые символы и копируют по 8 байт за 4 инструкции; эти сильные
// заменяют их парами ldp/stp.
//
// Каждый доступ выровнен по своему размеру: функции годятся и до включения MMU, где вся
// память — Device и невыровненный доступ — отказ. Невыровненный приёмник выравнивается
// побайтно; если после этого источник сдвинут на k байт, слово приёмника собирается
// сдвигами из двух выровненных слов источника (как в compiler_builtins). Крайние слова
// источника читаются целиком: байты за границей буфера лежат в том же выровненном слове,
// то есть в той же странице, — чтение их не задевает чужую страницу.
//
// memcpy(x0 = куда, x1 = откуда, x2 = байт) -> x0; области не перекрываются.
// memset(x0 = куда, w1 = байт, x2 = байт) -> x0.

    .section .text.aid_mem, "ax"

    .global memcpy
    .type   memcpy, %function
    .p2align 4
memcpy:
    mov     x3, x0
    orr     x4, x3, x1
    tst     x4, #7
    b.ne    .Lcpy_unaligned
.Lcpy_words:
    // x3 и x1 выровнены на 8; x2 — сколько осталось.
    subs    x2, x2, #16
    b.lo    .Lcpy_tail8
.Lcpy_loop16:
    ldp     x4, x5, [x1], #16
    stp     x4, x5, [x3], #16
    subs    x2, x2, #16
    b.hs    .Lcpy_loop16
.Lcpy_tail8:
    // x2 = остаток − 16; младшие 4 бита — сам остаток (0..15).
    tbz     x2, #3, .Lcpy_tail_bytes
    ldr     x4, [x1], #8
    str     x4, [x3], #8
.Lcpy_tail_bytes:
    ands    x2, x2, #7
    b.eq    .Lcpy_done
.Lcpy_bytes:
    ldrb    w4, [x1], #1
    strb    w4, [x3], #1
    subs    x2, x2, #1
    b.ne    .Lcpy_bytes
.Lcpy_done:
    ret
.Lcpy_unaligned:
    cbz     x2, .Lcpy_done
.Lcpy_head:
    // Приёмник — до границы слова побайтно.
    tst     x3, #7
    b.eq    .Lcpy_dst_aligned
    ldrb    w4, [x1], #1
    strb    w4, [x3], #1
    subs    x2, x2, #1
    b.ne    .Lcpy_head
    ret
.Lcpy_dst_aligned:
    tst     x1, #7
    b.eq    .Lcpy_words
    cmp     x2, #8
    b.lo    .Lcpy_bytes
    // Источник сдвинут на k = x1 mod 8 байт (1..7): сдвиги 8k вправо и 64 − 8k влево
    // (lsl берёт сдвиг по модулю 64).
    and     x5, x1, #7
    lsl     x5, x5, #3
    neg     x6, x5
    and     x7, x1, #-8
    ldr     x8, [x7], #8
.Lcpy_shift_loop:
    ldr     x9, [x7], #8
    lsr     x10, x8, x5
    lsl     x11, x9, x6
    orr     x10, x10, x11
    str     x10, [x3], #8
    mov     x8, x9
    add     x1, x1, #8
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    .Lcpy_shift_loop
    cbnz    x2, .Lcpy_bytes
    ret
    .size   memcpy, . - memcpy

    .global memset
    .type   memset, %function
    .p2align 4
memset:
    mov     x3, x0
    and     w1, w1, #0xff
    orr     w1, w1, w1, lsl #8
    orr     w1, w1, w1, lsl #16
    orr     x1, x1, x1, lsl #32
.Lset_head:
    tst     x3, #7
    b.eq    .Lset_words
    cbz     x2, .Lset_done
    strb    w1, [x3], #1
    sub     x2, x2, #1
    b       .Lset_head
.Lset_words:
    subs    x2, x2, #16
    b.lo    .Lset_tail8
.Lset_loop16:
    stp     x1, x1, [x3], #16
    subs    x2, x2, #16
    b.hs    .Lset_loop16
.Lset_tail8:
    tbz     x2, #3, .Lset_tail_bytes
    str     x1, [x3], #8
.Lset_tail_bytes:
    ands    x2, x2, #7
    b.eq    .Lset_done
.Lset_bytes:
    strb    w1, [x3], #1
    subs    x2, x2, #1
    b.ne    .Lset_bytes
.Lset_done:
    ret
    .size   memset, . - memset
