// SPDX-License-Identifier: Apache-2.0
// AID Nucleus — вход в ядро (веха M0).
//
// Протокол arm64 Image: MMU выключен, x0 = физический адрес DTB, EL2 или EL1.
// Ядро — static-PIE: пока релокации не применены, код пользуется только
// PC-относительной адресацией (adr/adrp, ldr по метке) и не трогает стек.
// Константы в фигурных скобках подставляет global_asm! из arch/mod.rs.

.macro aid_mov32 reg, val
    movz    \reg, #((\val) & 0xffff)
    movk    \reg, #(((\val) >> 16) & 0xffff), lsl #16
.endm

.macro aid_adr reg, sym
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
.endm

.macro aid_mov64 reg, val
    movz    \reg, #((\val) & 0xffff)
    movk    \reg, #(((\val) >> 16) & 0xffff), lsl #16
    movk    \reg, #(((\val) >> 32) & 0xffff), lsl #32
    movk    \reg, #(((\val) >> 48) & 0xffff), lsl #48
.endm

// Режим K: минимальная заглушка AID-hyp в EL2 перед переходом в EL1. Портит x3.
.macro aid_el2_stub
    aid_mov32 x3, {HCR_EL2_RW}
    msr     hcr_el2, x3
    mrs     x3, cnthctl_el2
    orr     x3, x3, #3                  // EL1PCTEN | EL1PCEN
    msr     cnthctl_el2, x3
    msr     cntvoff_el2, xzr
    aid_mov32 x3, {CPTR_EL2_INIT}
    msr     cptr_el2, x3
    msr     hstr_el2, xzr
    // MDCR_EL2.HPMN = PMCR_EL0.N: все счётчики PMU доступны EL1 (если PMU есть).
    mrs     x3, id_aa64dfr0_el1
    sbfx    x3, x3, #8, #4
    cmp     x3, #1
    b.lt    14f
    mrs     x3, pmcr_el0
    ubfx    x3, x3, #11, #5
    msr     mdcr_el2, x3
14: msr     vttbr_el2, xzr
    mrs     x3, midr_el1                // EL1 видит настоящие MIDR/MPIDR
    msr     vpidr_el2, x3
    mrs     x3, mpidr_el1
    msr     vmpidr_el2, x3
    // GICv3: разрешить EL1 системный интерфейс (ICC_SRE_EL2: SRE, DFB, DIB, Enable),
    // если он у ЦП-ядра есть (ID_AA64PFR0_EL1.GIC); без него — GICv2 по MMIO.
    mrs     x3, id_aa64pfr0_el1
    ubfx    x3, x3, #24, #4
    cbz     x3, 16f
    mrs     x3, s3_4_c12_c9_5
    orr     x3, x3, #0xf
    msr     s3_4_c12_c9_5, x3
    isb
16: aid_mov32 x3, {SCTLR_EL1_INIT}
    msr     sctlr_el1, x3
    msr     cpacr_el1, xzr              // FP/SIMD в ядре — ловушка (ядро softfloat)
    mov     x3, #{SPSR_EL1H_MASKED}
    msr     spsr_el2, x3
.endm

// Режим H: ядро в EL2 с VHE (как arch::enter_vhe). Портит x3.
.macro aid_vhe_setup
    // Записи TLB режима EL2 (E2H = 0) от прошивки — пока E2H ещё 0: после него `tlbi alle2`
    // бьёт уже по EL2&0 (находка 10 запуска на плате).
    tlbi    alle2
    dsb     nsh
    isb
    aid_mov64 x3, {HCR_EL2_VHE}
    msr     hcr_el2, x3
    isb
    aid_mov32 x3, {SCTLR_EL1_INIT}
    msr     sctlr_el2, x3               // при E2H = 1 — раскладка SCTLR_EL1
    msr     cptr_el2, xzr               // FP/SIMD/SVE/SME в ядре — ловушка
    isb
.endm

// ---------------------------------------------------------------- заголовок
.section .text.head, "ax"
.global _start
_start:
    b       aid_primary_entry           // code0
    .long   0                           // code1
    .quad   0                           // text_offset
    .quad   __image_size                // image_size — вместе с .bss
    .quad   {IMAGE_FLAGS}               // LE, страница не задана, база где угодно
    .quad   0                           // res2
    .quad   0                           // res3
    .quad   0                           // res4
    .long   0x644d5241                  // магия "ARM\x64"
    .long   0                           // res5: PE-заголовка пока нет

// ------------------------------------------------- загрузочное ЦП-ядро
.section .text.boot, "ax"
.global aid_primary_entry
aid_primary_entry:
    msr     daifset, #0xf
    mov     x19, x0                     // x19 = DTB
    aid_adr x20, _start                 // физический адрес образа
    ldr     x1, .Laid_link_base         // адрес связывания (абсолютный символ)
    sub     x20, x20, x1                // x20 = смещение загрузки
    mrs     x21, currentel
    ubfx    x21, x21, #2, #2            // x21 = EL входа
    msr     spsel, #1

    // Известное состояние SCTLR текущего EL: MMU и кэш данных выключены, кэш инструкций
    // включён (ADR 050) — до включения сброшен: в нём могли остаться строки прошивки по тем же
    // адресам. TPIDR = 0 («номер ЦП-ядра ещё не задан», см. percore.rs).
    ic      iallu
    dsb     nsh
    isb
    cmp     x21, #2
    b.ne    1f
    aid_mov32 x1, {SCTLR_EL2_INIT}
    msr     sctlr_el2, x1
    msr     tpidr_el2, xzr
    b       2f
1:  aid_mov32 x1, {SCTLR_EL1_INIT}
    msr     sctlr_el1, x1
    msr     tpidr_el1, xzr
2:  isb

    // Обнулить .bss — там же загрузочный стек.
    aid_adr x1, __bss_start
    aid_adr x2, __bss_end
3:  cmp     x1, x2
    b.hs    4f
    stp     xzr, xzr, [x1], #16
    b       3b
4:
    // Релокации под физический адрес (лист без стека).
    mov     x0, x20
    bl      aid_relocate
    cbz     x0, 7f
6:  wfe                                 // чужой тип релокации: aidctl ловит это при сборке
    b       6b
7:
    // Весь стек BSP пока свободен. После входа в Rust даже под
    // локальной переменной могут находиться живые данные кадра.
    // Защитная половина кончается перед aid_boot_stack.
    aid_adr x1, __boot_stack_top
    aid_adr x2, aid_boot_stack
    aid_mov64 x3, {STACK_END}
    aid_mov64 x4, {STACK_PAINT}
    stp     x3, x4, [x2], #16
.Lboot_paint:
    stp     x4, x4, [x2], #16
    cmp     x2, x1
    b.lo    .Lboot_paint
    mov     sp, x1
    mov     x29, xzr                    // конец цепочки кадров для бэктрейса
    mov     x30, xzr

    // Ранние векторы под EL входа.
    cmp     x21, #2
    b.ne    8f
    aid_adr x1, aid_vectors_el2
    msr     vbar_el2, x1
    b       9f
8:  aid_adr x1, aid_vectors_el1
    msr     vbar_el1, x1
9:  isb

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      aid_boot_main               // не возвращается
10: wfe
    b       10b

    .balign 8
.Laid_link_base:
    .quad   __link_base                 // абсолютный символ: релокации не требует

// ------------------------------------------------------------- релокации
// extern "C" fn aid_relocate(delta: usize) -> usize
// R_AARCH64_RELATIVE: *(r_offset + delta) = r_addend + delta. Лист без стека,
// портит x1–x5. Возвращает 0 или 1, если встретилась релокация другого типа.
// Зовётся дважды: при старте (delta = физический адрес − адрес связывания) и
// после включения MMU (delta = сдвиг KASLR); адреса таблицы — PC-относительные.
.global aid_relocate
aid_relocate:
    aid_adr x1, __rela_start
    aid_adr x2, __rela_end
1:  cmp     x1, x2
    b.hs    3f
    ldp     x3, x4, [x1], #24           // r_offset, r_info
    ldur    x5, [x1, #-8]               // r_addend
    cmp     w4, #{R_AARCH64_RELATIVE}
    b.ne    2f
    add     x5, x5, x0
    str     x5, [x3, x0]
    b       1b
2:  mov     x0, #1
    ret
3:  mov     x0, #0
    ret

// ---------------------------------------------------------- включение MMU
// extern "C" fn aid_mmu_on(mair, tcr, ttbr0, ttbr1, sctlr, cont, sp, arg) -> !
// MMU текущего EL: в режиме H имена *_EL1 перенаправляются в *_EL2. Код
// исполняется по физическому адресу — его отображает тождественная таблица в
// TTBR0; дальше стек и продолжение — уже по виртуальным адресам ядра.
.global aid_mmu_on
aid_mmu_on:
    msr     mair_el1, x0
    msr     tcr_el1, x1
    msr     ttbr0_el1, x2
    msr     ttbr1_el1, x3
    isb
    tlbi    vmalle1                     // записи, оставшиеся от прошивки
    dsb     nsh
    isb
    msr     sctlr_el1, x4
    isb
    ic      iallu                       // инструкции, выбранные до MMU
    dsb     nsh
    isb
    mov     sp, x6
    mov     x0, x7
    mov     x29, xzr
    mov     x30, xzr
    br      x5

// ---------------------------------------------------- снимок ID-регистров
// extern "C" fn aid_read_id_regs(regs: *mut IdRegs)
// Лист без стека: портит только x1, x2; x0 сохраняется.
.global aid_read_id_regs
aid_read_id_regs:
    mrs     x1, midr_el1
    str     x1, [x0, #{IR_MIDR}]
    mrs     x1, mpidr_el1
    str     x1, [x0, #{IR_MPIDR}]
    mrs     x1, revidr_el1
    str     x1, [x0, #{IR_REVIDR}]
    mrs     x1, id_aa64pfr0_el1
    str     x1, [x0, #{IR_PFR0}]
    mrs     x1, id_aa64pfr1_el1
    str     x1, [x0, #{IR_PFR1}]
    mrs     x1, id_aa64dfr0_el1
    str     x1, [x0, #{IR_DFR0}]
    mrs     x1, id_aa64isar0_el1
    str     x1, [x0, #{IR_ISAR0}]
    mrs     x1, id_aa64isar1_el1
    str     x1, [x0, #{IR_ISAR1}]
    mrs     x1, s3_0_c0_c6_2            // ID_AA64ISAR2_EL1 (на v8.0 — RAZ)
    str     x1, [x0, #{IR_ISAR2}]
    mrs     x1, id_aa64mmfr0_el1
    str     x1, [x0, #{IR_MMFR0}]
    mrs     x1, id_aa64mmfr1_el1
    str     x1, [x0, #{IR_MMFR1}]
    mrs     x1, s3_0_c0_c7_2            // ID_AA64MMFR2_EL1
    str     x1, [x0, #{IR_MMFR2}]
    mrs     x1, s3_0_c0_c7_3            // ID_AA64MMFR3_EL1
    str     x1, [x0, #{IR_MMFR3}]
    mrs     x1, s3_0_c0_c4_4            // ID_AA64ZFR0_EL1
    str     x1, [x0, #{IR_ZFR0}]
    mrs     x1, s3_0_c0_c4_5            // ID_AA64SMFR0_EL1
    str     x1, [x0, #{IR_SMFR0}]
    mrs     x1, ctr_el0
    str     x1, [x0, #{IR_CTR}]
    mrs     x1, clidr_el1
    str     x1, [x0, #{IR_CLIDR}]
    mrs     x1, dczid_el0
    str     x1, [x0, #{IR_DCZID}]
    // CCSIDR: CSSELR = (уровень − 1) << 1 | InD → L1 D/U, L1 I, L2, L3.
    mov     x2, #0
    msr     csselr_el1, x2
    isb
    mrs     x1, ccsidr_el1
    str     x1, [x0, #{IR_CCSIDR}]
    mov     x2, #1
    msr     csselr_el1, x2
    isb
    mrs     x1, ccsidr_el1
    str     x1, [x0, #({IR_CCSIDR} + 8)]
    mov     x2, #2
    msr     csselr_el1, x2
    isb
    mrs     x1, ccsidr_el1
    str     x1, [x0, #({IR_CCSIDR} + 16)]
    mov     x2, #4
    msr     csselr_el1, x2
    isb
    mrs     x1, ccsidr_el1
    str     x1, [x0, #({IR_CCSIDR} + 24)]
    ret

// ------------------------------------------- зондирование вторичного ядра
// Вход из PSCI CPU_ON: MMU выключен, x0 = физический адрес ProbeSlot.
// Снять ID-регистры, вытолкнуть их в память и выключиться (этап S1).
.global aid_probe_entry
aid_probe_entry:
    msr     daifset, #0xf
    mov     x19, x0
    bl      aid_read_id_regs
    // Основное ЦП-ядро читает слот без кэша — сбросить строки до PoC.
    mrs     x1, ctr_el0
    ubfx    x1, x1, #16, #4
    mov     x2, #4
    lsl     x2, x2, x1                  // x2 = строка D-кэша
    sub     x3, x2, #1
    bic     x1, x19, x3
    add     x4, x19, #{PS_SIZE}
11: dc      civac, x1
    add     x1, x1, x2
    cmp     x1, x4
    b.lo    11b
    dsb     sy
    aid_mov32 x2, {PROBE_DONE}
    add     x1, x19, #{PS_STATUS}
    stlr    x2, [x1]                    // пара к Acquire загрузочного ЦП-ядра
    dc      civac, x1
    dsb     sy
    // PSCI CPU_OFF через тот же канал, что у основного ЦП-ядра.
    ldr     x1, [x19, #{PS_CONDUIT}]
    aid_mov32 x0, {PSCI_CPU_OFF}
    cbz     x1, 12f
    smc     #0
    b       13f
12: hvc     #0
13: wfe                                 // CPU_OFF не возвращается
    b       13b

// ------------------------------------------------ режим K: переход в EL1
// extern "C" fn aid_drop_to_el1(entry: extern "C" fn(usize) -> !, sp: usize, arg: usize) -> !
// Минимальная настройка EL2 (заглушка AID-hyp) и ERET в EL1h.
.global aid_drop_to_el1
aid_drop_to_el1:
    mov     x19, x0
    mov     x20, x2
    aid_el2_stub
    aid_adr x3, aid_el1_trampoline
    msr     elr_el2, x3
    msr     sp_el1, x1
    eret

aid_el1_trampoline:
    aid_adr x1, aid_vectors_el1
    msr     vbar_el1, x1
    msr     tpidr_el1, xzr
    isb
    mov     x0, x20
    mov     x29, xzr
    mov     x30, xzr
    blr     x19
15: wfe
    b       15b

// ---------------------------------------------- вторичное ЦП-ядро (M1.5)
// Вход из PSCI CPU_ON: MMU выключен, x0 = физический адрес SecondaryBoot.
// Rust здесь нельзя: после второй релокации указатели в данных виртуальные. Поэтому
// EL2 под режим (H — VHE, K — заглушка и ERET в EL1), затем MMU по тем же таблицам,
// что у загрузочного ЦП-ядра, и переход в Rust по VA — всё на ассемблере.
.global aid_secondary_entry
aid_secondary_entry:
    msr     daifset, #0xf
    msr     spsel, #1
    mov     x19, x0
    // Заказанная задержка входа (отладочное ядро, aid.smp_delay): ждать её до чтения
    // остальных полей блока — опоздавшее ЦП-ядро (AUD2-03). Счётчик — виртуальный: доступен
    // и в EL1, и в EL2.
    ldr     x9, [x19, #{SB_DELAY}]
    cbz     x9, 31f
    mrs     x10, cntvct_el0
    add     x9, x9, x10
30: mrs     x10, cntvct_el0
    cmp     x10, x9
    b.lo    30b
31:
    ic      iallu                       // перед включением кэша инструкций (SCTLR_*_INIT)
    dsb     nsh
    isb
    mrs     x1, currentel
    ubfx    x1, x1, #2, #2
    cmp     x1, #2
    b.ne    20f
    aid_mov32 x3, {SCTLR_EL2_INIT}
    msr     sctlr_el2, x3
    msr     tpidr_el2, xzr
    aid_adr x3, aid_vectors_el2
    msr     vbar_el2, x3
    isb
    ldr     x1, [x19, #{SB_MODE}]
    cbnz    x1, 21f
    aid_vhe_setup                       // режим H: остаёмся в EL2
    b       22f
21: aid_el2_stub                        // режим K: заглушка EL2 и ERET в EL1
    adr     x3, 20f
    msr     elr_el2, x3
    eret
20: aid_mov32 x3, {SCTLR_EL1_INIT}      // EL1 (режимы K и E)
    msr     sctlr_el1, x3
    msr     tpidr_el1, xzr
    msr     cpacr_el1, xzr
    aid_adr x3, aid_vectors_el1
    msr     vbar_el1, x3
    isb
22: ldr     x0, [x19, #{SB_MAIR}]
    ldr     x1, [x19, #{SB_TCR}]
    ldr     x2, [x19, #{SB_TTBR0}]
    ldr     x3, [x19, #{SB_TTBR1}]
    ldr     x4, [x19, #{SB_SCTLR}]
    ldr     x5, [x19, #{SB_ENTRY}]
    ldr     x6, [x19, #{SB_STACK}]
    ldr     x7, [x19, #{SB_INDEX}]
    b       aid_mmu_on                  // не возвращается: entry(index) по VA

// ------------------------------------------------------- вход в EL0 (M2.1)
// ------------------------------------------------------- загрузочный стек
// Стек загрузочного ЦП-ядра — верхняя половина блока, выровненного на удвоенный размер;
// нижняя половина — защитная: таблицы ядра её не отображают (ADR 039). Образ лежит по
// адресу, кратному 2 МиБ, — выравнивание блока одинаково и до MMU, и после.
.section .bss.aid_boot_stack, "aw", %nobits
.balign {BOOT_STACK_ALIGN}
.global aid_boot_guard
aid_boot_guard:
    .space  {BOOT_STACK_SIZE}
.global aid_boot_stack
aid_boot_stack:
    .space  {BOOT_STACK_SIZE}
.global __boot_stack_top
__boot_stack_top:
// Запасной стек загрузочного ЦП-ядра: на нём вход исключения сообщает о переполнении.
.balign 16
.global aid_overflow_stack0
aid_overflow_stack0:
    .space  {OVERFLOW_STACK_SIZE}
.global aid_overflow_stack0_top
aid_overflow_stack0_top:
