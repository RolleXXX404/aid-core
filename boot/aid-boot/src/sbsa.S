// SPDX-License-Identifier: Apache-2.0
// Ранний сторож SBSA v0/v1, после EBS и отключения MMU. x20 — BootInfo,
// x21 — подтверждённый адрес control, x22 — интервал в тактах, ненулевой
// и не длиннее 48 бит. x19–x22 сохраняются. Метка владения появляется
// только после успешного чтения WCS. Ни стека, ни обращений к UEFI.
.macro aid_arm_sbsa marker
    cbz     x21, 9f
    cbz     x22, 9f
    lsr     x1, x22, #48
    cbnz    x1, 9f
    ldr     w0, [x21]
    tbnz    w0, #0, 9f
    ldr     w0, [x21, #0xfcc]
    ubfx    w0, w0, #16, #4
    cmp     w0, #1
    b.hi    9f
    lsr     x1, x22, #32
    cbnz    w0, 7f
    cbnz    w1, 9f
7:  str     w22, [x21, #8]
    cbz     w0, 8f
    str     w1, [x21, #12]
    dsb     sy
    ldr     w2, [x21, #12]
    cmp     w2, w1
    b.ne    9f
8:  dsb     sy
    ldr     w2, [x21, #8]
    cmp     w2, w22
    b.ne    9f
    mov     w0, #1
    str     w0, [x21]
    dsb     sy
    ldr     w1, [x21]
    tbz     w1, #0, 9f
    str     w0, [x20, #\marker]
    dsb     sy
9:
.endm
