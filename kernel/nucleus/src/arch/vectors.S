// SPDX-License-Identifier: Apache-2.0
// AID Nucleus — таблицы векторов исключений (вехи M0, M2.3).
//
// Две таблицы с общим телом: aid_vectors_el1 (режимы K и E) и aid_vectors_el2
// (ранняя загрузка в EL2, режим H и заглушка EL2 режима K). Отличаются только
// имена системных регистров: ELR/SPSR/ESR/FAR текущего EL.
//
// Исключение в ядре (текущий EL) сохраняет TrapFrame на стеке ядра и зовёт
// aid_exception(frame, kind). Исключение из EL0 (нижний EL) сохраняет регистры прямо
// в TCB потока: пока поток в EL0, SP_ELx указывает на конец его кадра (раздел 6.1).
// Затем вход переходит на стек ЦП-ядра (его вершина лежит в TCB сразу за кадром) и
// зовёт aid_user_exception(frame, kind) — она возвращает кадр потока, в который
// вернуться. kind = номер вектора (0..15) | (EL таблицы << 8).
//
// Варианты с суффиксом _su — для ЦП-ядер с эрратой спекулятивной непривилегированной
// загрузки (Cortex-A520 #2966298, Cortex-A510 #3117295): перед возвратом в EL0 —
// локальный TLBI и DSB. Самомодификации кода нет (ADR 018): таблицу и точку возврата
// ЦП-ядро выбирает себе по MIDR (arch::vectors, arch::resume).
//
// Варианты входа из EL0 против Spectre-BHB и Spectre v2 (AUD3-01, Arm «Spectre-BHB:
// Speculative Target Reuse Attacks» 1.8-r0p2): _bhb — цикл из K ветвлений и DSB SY; ISB
// (K — свой у ЦП-ядра, aid_mitig_arg), _clr — CLRBHB (HINT #22) и ISB, _fws/_fwh — вызов
// прошивки SMC/HVC (номер функции — aid_mitig_arg: SMCCC_ARCH_WORKAROUND_1 или _3). До
// первого косвенного перехода ядра: сразу после сохранения регистров потока.

.macro aid_ventry idx, tag, common
    .balign 0x80
    sub     sp, sp, #{TF_SIZE}
    stp     x0, x1, [sp]
    mov     x0, #((\tag << 8) | \idx)
    b       \common
.endm

// Вход исключения в ядре (текущий EL, SP_ELx): до первой записи в стек — проверка
// переполнения (ADR 039). Стек ЦП-ядра — верхняя половина блока, выровненного на
// удвоенный размер: у указателя внутри стека бит STACK_SHIFT — 1, а ушедшего в защитную
// половину — 0. Свободного регистра нет, поэтому x0 на время проверки прячется в sp (как в
// Linux): sp = sp + x0, x0 = sp − x0 — это указатель после кадра; затем обратно.
.macro aid_kentry idx, tag, common, el
    .balign 0x80
    sub     sp, sp, #{TF_SIZE}
    add     sp, sp, x0
    sub     x0, sp, x0
    tbz     x0, #{STACK_SHIFT}, aid_stack_overflow_\el
    sub     x0, sp, x0
    sub     sp, sp, x0
    stp     x0, x1, [sp]
    mov     x0, #((\tag << 8) | \idx)
    b       \common
.endm

.macro aid_vtable name, el, tag, sfx
    .balign 0x800
    .global \name
\name:
    aid_ventry 0, \tag, aid_exc_common_\el      // текущий EL, SP_EL0
    aid_ventry 1, \tag, aid_exc_common_\el
    aid_ventry 2, \tag, aid_exc_common_\el
    aid_ventry 3, \tag, aid_exc_common_\el
    aid_kentry 4, \tag, aid_exc_common_\el, \el      // текущий EL, SP_ELx
    aid_kentry 5, \tag, aid_exc_common_\el, \el
    aid_kentry 6, \tag, aid_exc_common_\el, \el
    aid_kentry 7, \tag, aid_exc_common_\el, \el
    aid_ventry 8, \tag, aid_user_common_\el\()\sfx    // нижний EL, AArch64: регистры — в TCB
    aid_ventry 9, \tag, aid_user_common_\el\()\sfx
    aid_ventry 10, \tag, aid_user_common_\el\()\sfx
    aid_ventry 11, \tag, aid_user_common_\el\()\sfx
    aid_ventry 12, \tag, aid_user_common_\el\()\sfx   // нижний EL, AArch32 (недостижимо)
    aid_ventry 13, \tag, aid_user_common_\el\()\sfx
    aid_ventry 14, \tag, aid_user_common_\el\()\sfx
    aid_ventry 15, \tag, aid_user_common_\el\()\sfx
.endm

// x0, x1 уже сохранены входом вектора; sp — начало кадра.
.macro aid_save_regs el
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]
    mrs     x1, sp_el0
    str     x1, [sp, #{TF_SP_EL0}]
    mrs     x1, elr_\el
    str     x1, [sp, #{TF_ELR}]
    mrs     x1, spsr_\el
    str     x1, [sp, #{TF_SPSR}]
    mrs     x1, esr_\el
    str     x1, [sp, #{TF_ESR}]
    mrs     x1, far_\el
    str     x1, [sp, #{TF_FAR}]
    mrs     x1, tpidr_el0
    stp     x1, xzr, [sp, #{TF_TLS}]
.endm

// sp — начало кадра; после ERET sp указывает на его конец. spec = 1 — обход эрраты
// спекулятивной непривилегированной загрузки: после последнего обращения к памяти и до
// возврата в EL0 — TLBI любого адреса и DSB NSH.
.macro aid_restore_eret el, spec=0
    ldr     x1, [sp, #{TF_ELR}]
    msr     elr_\el, x1
    ldr     x1, [sp, #{TF_SPSR}]
    msr     spsr_\el, x1
    ldr     x1, [sp, #{TF_SP_EL0}]
    msr     sp_el0, x1
    ldr     x1, [sp, #{TF_TLS}]
    msr     tpidr_el0, x1
    ldp     x0, x1, [sp]
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    add     sp, sp, #{TF_SIZE}
    .if \spec
    tlbi    vale1, xzr
    dsb     nsh
    .endif
    eret
    // Против спекуляции за ERET (раздел 6.3): сюда исполнение не доходит.
    dsb     nsh
    isb
.endm

// Стек ЦП-ядра исчерпан (aid_kentry): sp — мусор, x0 — указатель стека после кадра.
// Регистры прерванного кода дальше не нужны, кроме x29 (цепочка кадров для бэктрейса):
// переход на запасной стек ЦП-ядра (aid_overflow_sp, номер — из TPIDR) и отчёт. Номер ещё не
// задан — запасной стек загрузочного ЦП-ядра; запасного стека нет — остановиться.
.macro aid_stack_overflow el
aid_stack_overflow_\el:
    mov     x1, x0
    mrs     x2, tpidr_\el
    sub     x2, x2, #1
    cmp     x2, #{MAX_CORES}
    csel    x2, x2, xzr, lo
    adrp    x3, aid_overflow_sp
    add     x3, x3, :lo12:aid_overflow_sp
    ldr     x3, [x3, x2, lsl #3]
    cbz     x3, 2f
    mov     sp, x3
    mrs     x2, elr_\el
    mrs     x3, far_\el
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    mov     x3, x29
    bl      aid_stack_overflow
2:  wfe
    b       2b
.endm

.macro aid_exc_common el
aid_exc_common_\el:
    aid_save_regs \el
    // Запись кадра (x29, ELR + 4): бэктрейс проходит сквозь исключение, а
    // символизация «адрес − 4» указывает ровно на сбойную инструкцию.
    ldr     x1, [sp, #{TF_ELR}]
    add     x1, x1, #4
    stp     x29, x1, [sp, #{TF_FPREC}]
    add     x29, sp, #{TF_FPREC}
    mov     x1, x0
    mov     x0, sp
    bl      aid_exception
    aid_restore_eret \el
.endm

// Митигация на входе из EL0: x0 — вид вектора, регистры потока уже в кадре. Параметр
// ЦП-ядра — aid_mitig_arg[TPIDR] (TPIDR = номер + 1; запись 0 — наибольший K).
.macro aid_mitigate el, mit
    .if \mit == 1
    mrs     x2, tpidr_\el
    adrp    x3, aid_mitig_arg
    add     x3, x3, :lo12:aid_mitig_arg
    ldr     x2, [x3, x2, lsl #3]
    cbz     x2, 2f
1:  b       3f
3:  subs    x2, x2, #1
    b.ne    1b
    dsb     sy
    isb
2:
    .endif
    .if \mit == 2
    hint    #22
    isb
    .endif
    .if \mit >= 3
    mov     x19, x0
    mrs     x2, tpidr_\el
    adrp    x3, aid_mitig_arg
    add     x3, x3, :lo12:aid_mitig_arg
    ldr     x0, [x3, x2, lsl #3]
    .if \mit == 3
    smc     #0
    .else
    hvc     #0
    .endif
    mov     x0, x19
    .endif
.endm

.macro aid_user_common el, sfx, spec, mit=0
aid_user_common_\el\()\sfx:
    aid_save_regs \el
    aid_mitigate \el, \mit
    // Цепочка кадров ядра начинается здесь: в стек пользователя бэктрейс не идёт.
    stp     xzr, xzr, [sp, #{TF_FPREC}]
    mov     x29, xzr
    mov     x1, x0
    mov     x0, sp
    ldr     x2, [sp, #{TF_KSTACK}]
    mov     sp, x2
    // Кадр EL0 сохранён и SP уже указывает на стек ядра. Сама
    // обработка SError идёт с A=1, чтобы не войти в неё повторно.
    and     x2, x1, #3
    cmp     x2, #3
    b.eq    1f
    msr     daifclr, #4
1:
    bl      aid_user_exception
// extern "C" fn aid_resume_<el>(frame: *mut TrapFrame) -> !
// Вернуться в EL0 в поток с кадром frame (кадр лежит в его TCB).
.global aid_resume_\el\()\sfx
aid_resume_\el\()\sfx:
    // До ERET SP временно указывает в TCB, вход исключения недопустим.
    // Прерывания IRQ и FIQ уже замаскированы.
    msr     daifset, #4
    // Включая быстрый IPC и поток без UCB. TPIDR_EL0 остаётся за TLS.
    ldr     x2, [x0, #{TCB_UCB}]
    msr     tpidrro_el0, x2
    mov     sp, x0
    aid_restore_eret \el, \spec
.endm

.section .text.vectors, "ax"
aid_vtable aid_vectors_el1, el1, 1,
aid_vtable aid_vectors_el2, el2, 2,
aid_vtable aid_vectors_el1_su, el1, 1, _su
aid_vtable aid_vectors_el2_su, el2, 2, _su
aid_vtable aid_vectors_el1_bhb, el1, 1, _bhb
aid_vtable aid_vectors_el2_bhb, el2, 2, _bhb
aid_vtable aid_vectors_el1_clr, el1, 1, _clr
aid_vtable aid_vectors_el2_clr, el2, 2, _clr
aid_vtable aid_vectors_el1_fws, el1, 1, _fws
aid_vtable aid_vectors_el2_fws, el2, 2, _fws
aid_vtable aid_vectors_el1_fwh, el1, 1, _fwh
aid_vtable aid_vectors_el2_fwh, el2, 2, _fwh
aid_exc_common el1
aid_exc_common el2
aid_stack_overflow el1
aid_stack_overflow el2
aid_user_common el1, , 0
aid_user_common el2, , 0
aid_user_common el1, _su, 1
aid_user_common el2, _su, 1
aid_user_common el1, _bhb, 0, 1
aid_user_common el2, _bhb, 0, 1
aid_user_common el1, _clr, 0, 2
aid_user_common el2, _clr, 0, 2
aid_user_common el1, _fws, 0, 3
aid_user_common el2, _fws, 0, 3
aid_user_common el1, _fwh, 0, 4
aid_user_common el2, _fwh, 0, 4

// Вершины запасных стеков ЦП-ядер (0 — нет): их заполняет ядро при запуске ЦП-ядер.
.section .bss.aid_overflow_sp, "aw", %nobits
.balign 8
.global aid_overflow_sp
aid_overflow_sp:
    .space  8 * {MAX_CORES}

// Параметр митигации входа из EL0 по ЦП-ядрам (AUD3-01): K цикла BHB или номер функции
// прошивки; индекс — TPIDR (номер ЦП-ядра + 1), запись 0 — на случай ещё не заданного TPIDR.
.section .bss.aid_mitig_arg, "aw", %nobits
.balign 8
.global aid_mitig_arg
aid_mitig_arg:
    .space  8 * ({MAX_CORES} + 1)
