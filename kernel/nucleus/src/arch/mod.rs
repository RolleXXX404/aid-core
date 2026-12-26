// SPDX-License-Identifier: Apache-2.0
//! Архитектурный слой AArch64 (раздел 6): вход, векторы, системные регистры.
//! Единственное место ядра с ассемблером.

pub mod exception;
pub mod psci;

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use aid_hwgraph::IdRegs;

pub use exception::TrapFrame;

use crate::smp::{PROBE_DONE, ProbeSlot, SecondaryBoot};

/// SCTLR_EL1 с выключенными MMU и кэшем данных, но с кэшем инструкций (I, бит 12): RES1-биты
/// ARMv8.0 (11, 20, 22, 23, 28, 29). Без MMU выборка инструкций при I = 1 кэшируется
/// (Normal, Write-Through), а данные остаются Device-nGnRnE: на Orange Pi 6 Plus без кэша
/// инструкций ядро до MMU шло больше минуты (ADR 050).
pub const SCTLR_EL1_INIT: u32 = 0x30d0_1800;
/// SCTLR_EL2 при `E2H = 0`: так же — RES1-биты и кэш инструкций.
pub const SCTLR_EL2_INIT: u32 = 0x30c5_1830;
/// Размер стека ЦП-ядра (и загрузочного): он же — размер защитной половины под ним.
pub const BOOT_STACK_SIZE: usize = aid_mm::layout::STACK_SIZE as usize;
const _: () = assert!(BOOT_STACK_SIZE >= 32 && BOOT_STACK_SIZE.is_multiple_of(16));
/// Маркеры общие у входа до Rust и подготовки стека вторичного ЦП.
pub const STACK_PAINT: u64 = 0x57ac_57ac_57ac_57ac;
pub const STACK_END: u64 = 0x57ac_e2d0_57ac_e2d0;
/// Запасной стек ЦП-ядра: на нём вход исключения сообщает о переполнении стека.
pub const OVERFLOW_STACK_SIZE: usize = 16 << 10;

const HCR_EL2_RW: u64 = 1 << 31;
const HCR_EL2_TGE: u64 = 1 << 27;
const HCR_EL2_E2H: u64 = 1 << 34;

const _: () = assert!(offset_of!(ProbeSlot, regs) == 0);

global_asm!(
    include_str!("boot.S"),
    IMAGE_FLAGS = const 0b1000,
    SCTLR_EL1_INIT = const SCTLR_EL1_INIT,
    SCTLR_EL2_INIT = const SCTLR_EL2_INIT,
    R_AARCH64_RELATIVE = const 1027,
    BOOT_STACK_SIZE = const BOOT_STACK_SIZE,
    STACK_PAINT = const STACK_PAINT,
    STACK_END = const STACK_END,
    BOOT_STACK_ALIGN = const 2 * BOOT_STACK_SIZE,
    OVERFLOW_STACK_SIZE = const OVERFLOW_STACK_SIZE,
    IR_MIDR = const offset_of!(IdRegs, midr),
    IR_MPIDR = const offset_of!(IdRegs, mpidr),
    IR_REVIDR = const offset_of!(IdRegs, revidr),
    IR_PFR0 = const offset_of!(IdRegs, pfr0),
    IR_PFR1 = const offset_of!(IdRegs, pfr1),
    IR_DFR0 = const offset_of!(IdRegs, dfr0),
    IR_ISAR0 = const offset_of!(IdRegs, isar0),
    IR_ISAR1 = const offset_of!(IdRegs, isar1),
    IR_ISAR2 = const offset_of!(IdRegs, isar2),
    IR_MMFR0 = const offset_of!(IdRegs, mmfr0),
    IR_MMFR1 = const offset_of!(IdRegs, mmfr1),
    IR_MMFR2 = const offset_of!(IdRegs, mmfr2),
    IR_MMFR3 = const offset_of!(IdRegs, mmfr3),
    IR_ZFR0 = const offset_of!(IdRegs, zfr0),
    IR_SMFR0 = const offset_of!(IdRegs, smfr0),
    IR_CTR = const offset_of!(IdRegs, ctr),
    IR_CLIDR = const offset_of!(IdRegs, clidr),
    IR_DCZID = const offset_of!(IdRegs, dczid),
    IR_CCSIDR = const offset_of!(IdRegs, ccsidr),
    PS_SIZE = const size_of::<ProbeSlot>(),
    PS_STATUS = const offset_of!(ProbeSlot, status),
    PS_CONDUIT = const offset_of!(ProbeSlot, conduit),
    PROBE_DONE = const PROBE_DONE,
    PSCI_CPU_OFF = const psci::CPU_OFF,
    HCR_EL2_RW = const HCR_EL2_RW,
    HCR_EL2_VHE = const HCR_EL2_E2H | HCR_EL2_TGE | HCR_EL2_RW,
    SB_MODE = const offset_of!(SecondaryBoot, mode),
    SB_MAIR = const offset_of!(SecondaryBoot, mair),
    SB_TCR = const offset_of!(SecondaryBoot, tcr),
    SB_TTBR0 = const offset_of!(SecondaryBoot, ttbr0),
    SB_TTBR1 = const offset_of!(SecondaryBoot, ttbr1),
    SB_SCTLR = const offset_of!(SecondaryBoot, sctlr),
    SB_ENTRY = const offset_of!(SecondaryBoot, entry),
    SB_STACK = const offset_of!(SecondaryBoot, stack),
    SB_INDEX = const offset_of!(SecondaryBoot, index),
    SB_DELAY = const offset_of!(SecondaryBoot, delay),
    CPTR_EL2_INIT = const 0x33ff,
    SPSR_EL1H_MASKED = const 0x3c5,
);

global_asm!(
    include_str!("vectors.S"),
    TF_SIZE = const size_of::<TrapFrame>(),
    TF_SP_EL0 = const offset_of!(TrapFrame, sp_el0),
    TF_ELR = const offset_of!(TrapFrame, elr),
    TF_SPSR = const offset_of!(TrapFrame, spsr),
    TF_ESR = const offset_of!(TrapFrame, esr),
    TF_FAR = const offset_of!(TrapFrame, far),
    TF_TLS = const offset_of!(TrapFrame, tpidr_el0),
    TF_FPREC = const offset_of!(TrapFrame, fp_rec),
    TF_KSTACK = const crate::thread::KSTACK_OFFSET,
    TCB_UCB = const crate::thread::UCB_OFFSET,
    STACK_SHIFT = const aid_mm::layout::STACK_SHIFT,
    MAX_CORES = const crate::smp::MAX_CORES,
);

// memcpy и memset ядра — парами ldp/stp, доступы выровнены по размеру (годятся и до MMU):
// сильные символы вместо слабых обобщённых из compiler_builtins (AID Labs, H22). Проверка —
// самопроверка `mem` (selftest.rs).
global_asm!(include_str!("mem.S"));

// Сохранение и восстановление FP/SIMD (раздел 6.5). Ядро собрано softfloat и само этих
// регистров не трогает; инструкции разрешены только здесь.
global_asm!(
    ".arch_extension fp",
    ".arch_extension simd",
    ".section .text.aid_fp, \"ax\"",
    ".global aid_fp_save",
    "aid_fp_save:",
    "    stp q0, q1, [x0, #0]",
    "    stp q2, q3, [x0, #32]",
    "    stp q4, q5, [x0, #64]",
    "    stp q6, q7, [x0, #96]",
    "    stp q8, q9, [x0, #128]",
    "    stp q10, q11, [x0, #160]",
    "    stp q12, q13, [x0, #192]",
    "    stp q14, q15, [x0, #224]",
    "    stp q16, q17, [x0, #256]",
    "    stp q18, q19, [x0, #288]",
    "    stp q20, q21, [x0, #320]",
    "    stp q22, q23, [x0, #352]",
    "    stp q24, q25, [x0, #384]",
    "    stp q26, q27, [x0, #416]",
    "    stp q28, q29, [x0, #448]",
    "    stp q30, q31, [x0, #480]",
    "    mrs x1, fpcr",
    "    mrs x2, fpsr",
    "    str x1, [x0, #{FP_CTRL}]",
    "    str x2, [x0, #{FP_CTRL} + 8]",
    "    ret",
    ".global aid_fp_restore",
    "aid_fp_restore:",
    "    ldp q0, q1, [x0, #0]",
    "    ldp q2, q3, [x0, #32]",
    "    ldp q4, q5, [x0, #64]",
    "    ldp q6, q7, [x0, #96]",
    "    ldp q8, q9, [x0, #128]",
    "    ldp q10, q11, [x0, #160]",
    "    ldp q12, q13, [x0, #192]",
    "    ldp q14, q15, [x0, #224]",
    "    ldp q16, q17, [x0, #256]",
    "    ldp q18, q19, [x0, #288]",
    "    ldp q20, q21, [x0, #320]",
    "    ldp q22, q23, [x0, #352]",
    "    ldp q24, q25, [x0, #384]",
    "    ldp q26, q27, [x0, #416]",
    "    ldp q28, q29, [x0, #448]",
    "    ldp q30, q31, [x0, #480]",
    "    ldr x1, [x0, #{FP_CTRL}]",
    "    ldr x2, [x0, #{FP_CTRL} + 8]",
    "    msr fpcr, x1",
    "    msr fpsr, x2",
    "    ret",
    // Микроядро калибровки FP (раздел 4.4): x0 (≥ 1) итераций по 8 независимых FMA двойной
    // точности (цепочка на каждый аккумулятор, значения не меняются: x·1 + 0). Само разрешает
    // FP (CPACR.FPEN) и возвращает прежнее значение, q0–q9 и FPSR сохраняет на стеке — для
    // ленивого владельца FP (6.5) вызов прозрачен. Прерывания замаскированы вызывающим.
    ".global aid_bench_fma",
    "aid_bench_fma:",
    "    mrs x9, cpacr_el1",
    "    orr x10, x9, #(3 << 20)",
    "    msr cpacr_el1, x10",
    "    isb",
    "    sub sp, sp, #176",
    "    stp q0, q1, [sp, #0]",
    "    stp q2, q3, [sp, #32]",
    "    stp q4, q5, [sp, #64]",
    "    stp q6, q7, [sp, #96]",
    "    stp q8, q9, [sp, #128]",
    "    mrs x11, fpsr",
    "    str x11, [sp, #160]",
    "    fmov d0, #1.0",
    "    fmov d1, #1.0",
    "    fmov d2, #1.0",
    "    fmov d3, #1.0",
    "    fmov d4, #1.0",
    "    fmov d5, #1.0",
    "    fmov d6, #1.0",
    "    fmov d7, #1.0",
    "    fmov d8, #1.0",
    "    fmov d9, xzr",
    "2:  fmadd d0, d0, d8, d9",
    "    fmadd d1, d1, d8, d9",
    "    fmadd d2, d2, d8, d9",
    "    fmadd d3, d3, d8, d9",
    "    fmadd d4, d4, d8, d9",
    "    fmadd d5, d5, d8, d9",
    "    fmadd d6, d6, d8, d9",
    "    fmadd d7, d7, d8, d9",
    "    subs x0, x0, #1",
    "    b.ne 2b",
    "    ldr x11, [sp, #160]",
    "    msr fpsr, x11",
    "    ldp q0, q1, [sp, #0]",
    "    ldp q2, q3, [sp, #32]",
    "    ldp q4, q5, [sp, #64]",
    "    ldp q6, q7, [sp, #96]",
    "    ldp q8, q9, [sp, #128]",
    "    add sp, sp, #176",
    "    msr cpacr_el1, x9",
    "    isb",
    "    ret",
    FP_CTRL = const offset_of!(crate::thread::FpState, fpcr),
);

const _: () = assert!(offset_of!(crate::thread::FpState, fpcr) == 512);
const _: () = assert!(offset_of!(crate::thread::FpState, fpsr) == 520);

unsafe extern "C" {
    static _start: u8;
    static aid_boot_guard: u8;
    static aid_boot_stack: u8;
    static __boot_stack_top: u8;
    static aid_overflow_stack0_top: u8;
    static aid_overflow_sp: [AtomicU64; crate::smp::MAX_CORES];
    fn aid_read_id_regs(regs: *mut IdRegs);
    fn aid_drop_to_el1(entry: extern "C" fn(usize) -> !, sp: usize, arg: usize) -> !;
    pub fn aid_probe_entry();
    pub fn aid_secondary_entry();
    fn aid_resume_el1(frame: *mut TrapFrame) -> !;
    fn aid_resume_el2(frame: *mut TrapFrame) -> !;
    fn aid_resume_el1_su(frame: *mut TrapFrame) -> !;
    fn aid_resume_el2_su(frame: *mut TrapFrame) -> !;
    fn aid_fp_save(state: *mut crate::thread::FpState);
    fn aid_fp_restore(state: *const crate::thread::FpState);
    fn aid_bench_fma(iters: u64);
    fn aid_relocate(delta: usize) -> usize;
    #[allow(clippy::too_many_arguments)]
    fn aid_mmu_on(
        mair: u64,
        tcr: u64,
        ttbr0: u64,
        ttbr1: u64,
        sctlr: u64,
        cont: usize,
        sp: usize,
        arg: usize,
    ) -> !;
    static aid_vectors_el1: u8;
    static aid_vectors_el2: u8;
    static aid_vectors_el1_su: u8;
    static aid_vectors_el2_su: u8;
    static aid_vectors_el1_bhb: u8;
    static aid_vectors_el2_bhb: u8;
    static aid_vectors_el1_clr: u8;
    static aid_vectors_el2_clr: u8;
    static aid_vectors_el1_fws: u8;
    static aid_vectors_el2_fws: u8;
    static aid_vectors_el1_fwh: u8;
    static aid_vectors_el2_fwh: u8;
    static aid_mitig_arg: [AtomicU64; crate::smp::MAX_CORES + 1];
    static __rodata_start: u8;
    static __data_start: u8;
    static __image_end: u8;
}

/// Текущий уровень исключений.
pub fn current_el() -> u8 {
    let v: u64;
    // SAFETY: чтение CurrentEL не имеет побочных эффектов.
    unsafe { asm!("mrs {}, currentel", out(reg) v, options(nomem, nostack, preserves_flags)) };
    ((v >> 2) & 3) as u8
}

/// MPIDR_EL1 текущего ЦП-ядра.
pub fn mpidr() -> u64 {
    let v: u64;
    // SAFETY: чтение ID-регистра.
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Счётчик без барьера: для учёта времени планировщиком, где чтение на несколько
/// инструкций раньше ничего не меняет, а ISB стоит десятки тактов.
pub fn counter_relaxed() -> u64 {
    let v: u64;
    // SAFETY: как в counter.
    unsafe { asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Физический счётчик (CNTPCT_EL0); ISB — чтобы чтение не выполнилось раньше времени.
pub fn counter() -> u64 {
    let v: u64;
    // SAFETY: счётчик доступен в EL2 и в EL1 (EL1PCTEN выставлен или EL2 нет).
    unsafe {
        asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

static TRACE_SS: AtomicBool = AtomicBool::new(false);

/// Единственная запись на BSP после опроса и до запуска вторичных ЦП.
/// При ECV на всех участниках отметки прямого IPC можно читать без ISB.
pub(super) fn trace_clock(system: aid_hwgraph::FeatureSet) -> bool {
    let ss = system.contains(aid_hwgraph::Feature::Ecv) && !crate::bootargs::ecv_off();
    TRACE_SS.store(ss, Ordering::Relaxed);
    ss
}

#[inline(always)]
pub fn trace_tick() -> u64 {
    if !TRACE_SS.load(Ordering::Relaxed) {
        return counter();
    }
    let v: u64;
    // SAFETY: CNTPCTSS_EL0 только при FEAT_ECV у всех опрошенных ЦП.
    // Тот же физический счётчик и те же права доступа, что у CNTPCT_EL0.
    unsafe { asm!("mrs {}, s3_3_c14_c0_5", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Частота системного счётчика, Гц.
pub fn counter_freq() -> u64 {
    let v: u64;
    // SAFETY: чтение CNTFRQ_EL0.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Указатель кадра (x29) вызывающей функции — начало бэктрейса.
#[inline(always)]
pub fn frame_pointer() -> usize {
    let v: usize;
    // SAFETY: копирование регистра.
    unsafe { asm!("mov {}, x29", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Физическая база образа (MMU выключен, адреса совпадают).
pub fn image_base() -> usize {
    (&raw const _start) as usize
}

static LOAD_DELTA: AtomicUsize = AtomicUsize::new(0);

/// Запомнить смещение загрузки (физический адрес − адрес связывания) из boot.S.
pub fn set_load_delta(delta: usize) {
    LOAD_DELTA.store(delta, Ordering::Relaxed);
}

/// Адрес связывания для физического адреса кода — его понимают ELF и aidctl.
pub fn link_address(addr: u64) -> u64 {
    addr.wrapping_sub(LOAD_DELTA.load(Ordering::Relaxed) as u64)
}

/// Адрес, с которым связан образ.
pub fn link_base() -> usize {
    image_base().wrapping_sub(LOAD_DELTA.load(Ordering::Relaxed))
}

/// Регистр данных ЦП-ядра текущего EL: TPIDR_EL2 в режиме H, иначе TPIDR_EL1.
pub fn tpidr() -> u64 {
    let v: u64;
    // SAFETY: чтение системного регистра своего EL.
    unsafe {
        if current_el() == 2 {
            asm!("mrs {}, tpidr_el2", out(reg) v, options(nomem, nostack, preserves_flags));
        } else {
            asm!("mrs {}, tpidr_el1", out(reg) v, options(nomem, nostack, preserves_flags));
        }
    }
    v
}

pub fn set_tpidr(v: u64) {
    // SAFETY: запись системного регистра своего EL; им пользуется только percore.
    unsafe {
        if current_el() == 2 {
            asm!("msr tpidr_el2, {}", in(reg) v, options(nomem, nostack, preserves_flags));
        } else {
            asm!("msr tpidr_el1, {}", in(reg) v, options(nomem, nostack, preserves_flags));
        }
    }
}

/// Границы загрузочного стека.
pub fn boot_stack() -> (usize, usize) {
    (
        (&raw const aid_boot_stack) as usize,
        (&raw const __boot_stack_top) as usize,
    )
}

/// Глубина от вершины стека до первого изменённого слова. Сам SP
/// ограничивает чтение, включая случай встраивания в большой кадр.
///
/// # Safety
/// [lo, hi) — выровненный на 16 стек текущего ЦП, целиком доступный
/// для чтения. IRQ закрыты. Содержимое стека остаётся внутри asm.
pub unsafe fn stack_used(lo: usize, hi: usize) -> usize {
    let at: usize;
    // SAFETY: границы и исключительность — в контракте. Идём от lo
    // восьмибайтовыми словами строго ниже min(hi, SP). При стёртой
    // метке или выходе SP ниже lo результат равен полному размеру.
    unsafe {
        asm!(
            "mov {limit}, sp",
            "cmp {limit}, {hi}",
            "csel {limit}, {limit}, {hi}, lo",
            "mov {at}, {lo}",
            "cmp {at}, {limit}",
            "b.hs 3f",
            "ldr {word}, [{at}]",
            "cmp {word}, {end}",
            "b.ne 3f",
            "2: add {at}, {at}, #8",
            "cmp {at}, {limit}",
            "b.hs 3f",
            "ldr {word}, [{at}]",
            "cmp {word}, {paint}",
            "b.eq 2b",
            "3:",
            lo = in(reg) lo, hi = in(reg) hi,
            end = in(reg) STACK_END, paint = in(reg) STACK_PAINT,
            at = out(reg) at, word = out(reg) _, limit = out(reg) _,
            options(nostack, readonly)
        )
    }
    hi - at
}

/// Защитная половина под загрузочным стеком — таблицы ядра её не отображают.
pub fn boot_guard() -> (usize, usize) {
    (
        (&raw const aid_boot_guard) as usize,
        (&raw const aid_boot_stack) as usize,
    )
}

/// Вершина запасного стека загрузочного ЦП-ядра.
pub fn boot_overflow_top() -> usize {
    (&raw const aid_overflow_stack0_top) as usize
}

/// Запасной стек ЦП-ядра `index` (вершина): на нём вход исключения сообщит о
/// переполнении стека ЦП-ядра.
pub fn set_overflow_stack(index: usize, top: usize) {
    // SAFETY: таблица вершин — в .bss vectors.S, `MAX_CORES` атомарных слов; её читает
    // только вход исключения при переполнении.
    if let Some(slot) = unsafe { aid_overflow_sp.get(index) } {
        slot.store(top as u64, Ordering::Release);
    }
}

/// Снимок ID-регистров текущего ЦП-ядра.
pub fn read_id_regs() -> IdRegs {
    let mut regs = IdRegs::ZERO;
    // SAFETY: процедура пишет ровно в поля IdRegs по смещениям offset_of!.
    unsafe { aid_read_id_regs(&mut regs) };
    regs
}

/// Режим H: включить VHE (`HCR_EL2.E2H = TGE = 1`), оставаясь в EL2.
///
/// # Safety
/// Только в EL2 при выключенном MMU, на ЦП-ядре с FEAT_VHE.
pub unsafe fn enter_vhe() {
    let hcr = HCR_EL2_E2H | HCR_EL2_TGE | HCR_EL2_RW;
    // SAFETY: условия описаны в контракте функции. После E2H регистры SCTLR_EL2
    // и CPTR_EL2 читаются в раскладке EL1, поэтому задаются заново: MMU выключен,
    // FP/SIMD/SVE/SME в ядре — ловушка (ядро softfloat).
    unsafe {
        asm!(
            // Записи TLB режима EL2 (E2H = 0), оставшиеся от UEFI, — пока E2H ещё 0: после
            // него и `alle2`, и `vmalle1` бьют уже по EL2&0 (находка 10 запуска на плате).
            "tlbi alle2",
            "dsb nsh",
            "isb",
            "msr hcr_el2, {hcr}",
            "isb",
            "msr sctlr_el2, {sctlr}",
            "msr cptr_el2, xzr",
            "isb",
            hcr = in(reg) hcr,
            sctlr = in(reg) SCTLR_EL1_INIT as u64,
            options(nostack),
        )
    };
}

/// Режим K: настроить заглушку EL2 и перейти в EL1, продолжив с `entry(arg)`
/// на стеке `sp`.
pub fn drop_to_el1(entry: extern "C" fn(usize) -> !, sp: usize, arg: usize) -> ! {
    // SAFETY: зовётся из EL2 при выключенном MMU; asm не возвращается.
    unsafe { aid_drop_to_el1(entry, sp, arg) }
}

/// SCTLR текущего EL с включёнными MMU и кэшами: M, C, SA, SA0, I, WXN поверх RES1-битов.
pub const SCTLR_MMU_ON: u64 =
    SCTLR_EL1_INIT as u64 | 1 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 12) | (1 << 19);

/// Части образа по текущим адресам: код, только чтение, данные вместе с .bss.
pub fn image_sections() -> [(usize, usize); 3] {
    let base = image_base();
    let rodata = (&raw const __rodata_start) as usize;
    let data = (&raw const __data_start) as usize;
    let end = (&raw const __image_end) as usize;
    [(base, rodata), (rodata, data), (data, end)]
}

/// Выбор митигации Spectre v2 / BHB ЦП-ядра `index` (AUD3-01): код варианта входа (0 — без,
/// 1 — цикл, 2 — CLRBHB, 3 — прошивка), состояния v2 и BHB для журнала (`State`), K или номер
/// функции. 0xff — ещё не выбрано.
static MITIG_ENTRY: [core::sync::atomic::AtomicU8; crate::smp::MAX_CORES] =
    [const { core::sync::atomic::AtomicU8::new(0xff) }; crate::smp::MAX_CORES];
static MITIG_V2: [core::sync::atomic::AtomicU8; crate::smp::MAX_CORES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; crate::smp::MAX_CORES];
static MITIG_BHB: [core::sync::atomic::AtomicU8; crate::smp::MAX_CORES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; crate::smp::MAX_CORES];

/// Выбрать митигацию входа из EL0 этого ЦП-ядра (ЦП-ядро `index` — текущее): профиль по MIDR и
/// ID-регистрам (`aid_hwgraph::mitigations`), прошивку спрашивать только когда профиль её
/// требует, и только по SMCCC с обнаружением (`psci::smccc_arch_available`).
/// `su` — у ЦП-ядра вариант эрраты `_su` (вход без митигации): нужная митигация тогда честно
/// записывается незакрытой (затронутые эрратой Cortex-A520/A510 в таблице BHB Arm не числятся —
/// так бывает только с `aid.errata=spec-unpriv` в QEMU).
fn select_mitigation(index: usize, su: bool) -> aid_hwgraph::mitigations::Choice {
    use aid_hwgraph::mitigations::{self as m, Bhb, Entry, State};
    let r = read_id_regs();
    let need = m::need(aid_hwgraph::Midr(r.midr), r.pfr0, r.mmfr1, r.isar2);
    let wa1 = !su && need.v2_firmware && psci::smccc_arch_available(m::WORKAROUND_1);
    let wa3 = !su
        && matches!(need.bhb, Bhb::Firmware | Bhb::Unknown)
        && !need.clrbhb
        && psci::smccc_arch_available(m::WORKAROUND_3);
    let mut c = m::choose(need, wa1, wa3);
    if su && c.entry != Entry::Plain {
        let off = |s: State| if s == State::On { State::Unmitigated } else { s };
        c = m::Choice { entry: Entry::Plain, v2: off(c.v2), bhb: off(c.bhb) };
    }
    let (loops, arg) = match c.entry {
        Entry::Loop(k) => (true, u64::from(k)),
        Entry::Firmware(fid) => (false, u64::from(fid)),
        Entry::Plain | Entry::Clrbhb => (false, 0),
    };
    // SAFETY: таблица из ассемблера — массив атомарных слов (8 байт, выровнен); запись — своя
    // для этого ЦП-ядра, читает её только вход из EL0 этого же ЦП-ядра.
    let args = unsafe { &aid_mitig_arg };
    if let Some(a) = args.get(index + 1) {
        a.store(arg, Ordering::Relaxed);
    }
    // Запись 0 (TPIDR ещё не задан): наибольший K таблицы Arm — цикл не бывает нулевым.
    if loops {
        args[0].store(132, Ordering::Relaxed);
    }
    let state = |s: m::State| s as u8;
    if let (Some(v), Some(b)) = (MITIG_V2.get(index), MITIG_BHB.get(index)) {
        v.store(state(c.v2), Ordering::Relaxed);
        b.store(state(c.bhb), Ordering::Relaxed);
    }
    c
}

/// Записать вариант входа, который ЦП-ядро `index` действительно поставило (по выбранной
/// таблице векторов, а не по намерению): журнал показывает то, что исполняется.
fn record_entry(index: usize, code: u8) {
    if let Some(e) = MITIG_ENTRY.get(index) {
        e.store(code, Ordering::Release);
    }
}

/// Выбранная митигация ЦП-ядра `index`: (вариант входа, K или номер функции, v2, BHB) — для
/// журнала (`@aid:mitigations`); `None` — ещё не выбрана.
pub fn mitigation(index: usize) -> Option<(u8, u64, u8, u8)> {
    let e = MITIG_ENTRY.get(index)?.load(Ordering::Acquire);
    if e == 0xff {
        return None;
    }
    // SAFETY: как в `select_mitigation`: массив атомарных слов из ассемблера.
    let arg = unsafe { &aid_mitig_arg }.get(index + 1).map_or(0, |a| a.load(Ordering::Relaxed));
    Some((e, arg, MITIG_V2.get(index)?.load(Ordering::Relaxed), MITIG_BHB.get(index)?.load(Ordering::Relaxed)))
}

/// Таблица векторов текущего режима для этого ЦП-ядра (`index` — его номер): EL2 (режим H) или
/// EL1 (режимы K и E), с обходом эрраты спекулятивной непривилегированной загрузки, если она у
/// него есть, иначе — с митигацией Spectre v2 / BHB на входе из EL0 (AUD3-01). Обе разом не
/// нужны: затронутые эрратой Cortex-A520/A510 в таблице Spectre-BHB Arm не числятся.
pub fn vectors(el2: bool, index: usize) -> usize {
    let su = spec_unpriv_load();
    let c = select_mitigation(index, su);
    if su {
        record_entry(index, 0);
        return if el2 {
            (&raw const aid_vectors_el2_su) as usize
        } else {
            (&raw const aid_vectors_el1_su) as usize
        };
    }
    use aid_hwgraph::mitigations::Entry;
    let smc = psci::conduit() == Some(psci::Conduit::Smc);
    record_entry(
        index,
        match c.entry {
            Entry::Plain => 0,
            Entry::Loop(_) => 1,
            Entry::Clrbhb => 2,
            Entry::Firmware(_) => 3,
        },
    );
    match (c.entry, el2) {
        (Entry::Plain, true) => (&raw const aid_vectors_el2) as usize,
        (Entry::Plain, false) => (&raw const aid_vectors_el1) as usize,
        (Entry::Loop(_), true) => (&raw const aid_vectors_el2_bhb) as usize,
        (Entry::Loop(_), false) => (&raw const aid_vectors_el1_bhb) as usize,
        (Entry::Clrbhb, true) => (&raw const aid_vectors_el2_clr) as usize,
        (Entry::Clrbhb, false) => (&raw const aid_vectors_el1_clr) as usize,
        (Entry::Firmware(_), true) if smc => (&raw const aid_vectors_el2_fws) as usize,
        (Entry::Firmware(_), true) => (&raw const aid_vectors_el2_fwh) as usize,
        (Entry::Firmware(_), false) if smc => (&raw const aid_vectors_el1_fws) as usize,
        (Entry::Firmware(_), false) => (&raw const aid_vectors_el1_fwh) as usize,
    }
}

/// У этого ЦП-ядра эррата спекулятивной непривилегированной загрузки: таблица векторов и
/// возврат в EL0 — варианты `_su` (vectors.S).
pub fn spec_unpriv_load() -> bool {
    let midr: u64;
    // SAFETY: чтение MIDR_EL1 — без побочных эффектов.
    unsafe { asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack, preserves_flags)) };
    crate::bootargs::force_spec_unpriv()
        || aid_hwgraph::errata(aid_hwgraph::Midr(midr))
            .contains(aid_hwgraph::Errata::SPEC_UNPRIV_LOAD)
}

/// Применить релокации заново со смещением `delta`; `false` — чужой тип релокации.
///
/// # Safety
/// Все цели релокаций должны быть доступны на запись по текущим адресам.
pub unsafe fn relocate(delta: usize) -> bool {
    // SAFETY: условия — в контракте функции.
    unsafe { aid_relocate(delta) == 0 }
}

/// Значения регистров для включения MMU.
#[derive(Clone, Copy)]
pub struct MmuRegs {
    pub mair: u64,
    pub tcr: u64,
    pub ttbr0: u64,
    pub ttbr1: u64,
    pub sctlr: u64,
}

/// Включить MMU и перейти на `cont(arg)` по виртуальному адресу со стеком `sp`.
///
/// # Safety
/// Таблицы корректны: TTBR0 тождественно отображает исполняемый код, TTBR1 —
/// продолжение и стек; MMU сейчас выключен.
pub unsafe fn mmu_on(r: &MmuRegs, cont: usize, sp: usize, arg: usize) -> ! {
    // SAFETY: условия — в контракте функции; asm не возвращается.
    unsafe { aid_mmu_on(r.mair, r.tcr, r.ttbr0, r.ttbr1, r.sctlr, cont, sp, arg) }
}

/// Включить MMU по тождественной карте и продолжить с того же места (ADR 050): TTBR0 —
/// тождественная карта, TTBR1 не обходится (`EPD1` в `r.tcr`). Дальше код, стек и данные — по
/// тем же (физическим) адресам, но с кэшами.
///
/// # Safety
/// MMU выключен; TTBR0 тождественно отображает исполняемый код (без записи — WXN), стек и все
/// данные, к которым идёт доступ до `mmu_ttbr1`; строки кэша для них устаревшие — выброшены.
pub unsafe fn mmu_on_here(r: &MmuRegs) {
    // SAFETY: условия — в контракте; после SCTLR код продолжается по тем же адресам.
    unsafe {
        asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr0}",
            "msr ttbr1_el1, xzr",
            "isb",
            "tlbi vmalle1", // записи, оставшиеся от прошивки
            "dsb nsh",
            "isb",
            "msr sctlr_el1, {sctlr}",
            "isb",
            "ic iallu",
            "dsb nsh",
            "isb",
            mair = in(reg) r.mair,
            tcr = in(reg) r.tcr,
            ttbr0 = in(reg) r.ttbr0,
            sctlr = in(reg) r.sctlr,
            options(nostack),
        )
    };
}

/// MMU уже включён ранней тождественной картой: подключить TTBR1 (`r.ttbr1`, `r.tcr` — уже без
/// `EPD1`) и перейти на `cont(arg)` по виртуальному адресу со стеком `sp`. Кэш не трогается:
/// таблицы и данные писались через него и согласованы.
///
/// # Safety
/// TTBR0 — тождественная карта, по которой сейчас идёт код; TTBR1 отображает продолжение и
/// стек; MAIR и гранула те же, что при `mmu_on_here`.
pub unsafe fn mmu_ttbr1(r: &MmuRegs, cont: usize, sp: usize, arg: usize) -> ! {
    // SAFETY: условия — в контракте функции; asm не возвращается.
    unsafe {
        asm!(
            "msr ttbr1_el1, {ttbr1}",
            "isb",
            "msr tcr_el1, {tcr}",
            "isb",
            "dsb ish", // не ISHST: эррата Cortex-A720 (`store_barrier`)
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            "mov sp, {sp}",
            "mov x29, xzr",
            "mov x30, xzr",
            "br {cont}",
            ttbr1 = in(reg) r.ttbr1,
            tcr = in(reg) r.tcr,
            sp = in(reg) sp,
            cont = in(reg) cont,
            in("x0") arg,
            options(noreturn, nostack),
        )
    }
}

/// Запустить счётчик тактов PMU на этом ЦП-ядре (калибровка, раздел 4.4): `false` — PMU нет
/// (ID_AA64DFR0_EL1.PMUVer 0 или 0xF — свой у производителя). Счёт и в EL2: фильтр `NSH`, а в
/// режиме H (ядро в EL2) ещё и снять `MDCR_EL2.HPMD` и `HCCD` (запреты счёта в EL2). Делитель
/// `PMCR_EL0.D` (такт раз в 64) снимается: прошивка могла его оставить. Что такты — такты ядра,
/// калибровка проверяет сама (зависимое сложение — один такт).
pub fn pmu_cycles_start() -> bool {
    if !pmu_present() {
        return false;
    }
    // SAFETY: регистры PMU этого ЦП-ядра; счётчик тактов ядро больше ни для чего не берёт.
    unsafe {
        if current_el() == 2 {
            asm!(
                "mrs {t}, mdcr_el2",
                "bic {t}, {t}, #(1 << 17)", // HPMD
                "bic {t}, {t}, #(1 << 23)", // HCCD
                "msr mdcr_el2, {t}",
                t = out(reg) _,
                options(nomem, nostack, preserves_flags)
            );
        }
        asm!(
            "msr pmccfiltr_el0, {filt}",
            "mrs {t}, pmcr_el0",
            "orr {t}, {t}, #1",          // E: счётчики включены
            "bic {t}, {t}, #(1 << 3)",   // D: без делителя на 64
            "msr pmcr_el0, {t}",
            "msr pmcntenset_el0, {cyc}", // счётчик тактов (бит 31)
            "isb",
            filt = in(reg) 1u64 << 27,
            cyc = in(reg) 1u64 << 31,
            t = out(reg) _,
            options(nomem, nostack, preserves_flags)
        );
    }
    true
}

/// PMU по ID-регистрам (ID_AA64DFR0_EL1.PMUVer не 0 и не 0xF). Наличие — не разрешение:
/// трогать его — только если прошивка его описала (`Platform::pmu`), иначе доступ может
/// перехватываться в EL3 (ADR 052).
pub fn pmu_present() -> bool {
    let dfr0: u64;
    // SAFETY: чтение ID-регистра.
    unsafe { asm!("mrs {}, id_aa64dfr0_el1", out(reg) dfr0, options(nomem, nostack, preserves_flags)) };
    let ver = (dfr0 >> 8) & 0xf;
    ver != 0 && ver != 0xf
}

/// Счётчик тактов PMU (после `pmu_cycles_start`).
pub fn pmu_cycles() -> u64 {
    let c: u64;
    // SAFETY: чтение счётчика тактов; ISB — чтобы замер не обогнал код перед ним.
    unsafe { asm!("isb", "mrs {}, pmccntr_el0", out(reg) c, options(nomem, nostack, preserves_flags)) };
    c
}

/// Микроядро калибровки: `iters` (≥ 1) итераций по 8 зависимых сложений — цепочка, её время
/// задаёт задержка АЛУ (≈ 1 такт на сложение у любого ядра): частота и задержка.
pub fn bench_dep_add(iters: u64) {
    // SAFETY: только регистры; цикл конечен (iters ≥ 1).
    unsafe {
        asm!(
            "2:",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "add {a}, {a}, {b}",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) iters.max(1) => _,
            a = inout(reg) 0u64 => _,
            b = in(reg) 1u64,
            options(nomem, nostack)
        )
    };
}

/// Микроядро калибровки: `iters` (≥ 1) итераций по 8 независимых сложений — их время задаёт
/// ширина исполнения (сколько АЛУ работают одновременно): производительность ядра.
pub fn bench_indep_add(iters: u64) {
    // SAFETY: только регистры; цикл конечен (iters ≥ 1).
    unsafe {
        asm!(
            "2:",
            "add {a0}, {a0}, {b}",
            "add {a1}, {a1}, {b}",
            "add {a2}, {a2}, {b}",
            "add {a3}, {a3}, {b}",
            "add {a4}, {a4}, {b}",
            "add {a5}, {a5}, {b}",
            "add {a6}, {a6}, {b}",
            "add {a7}, {a7}, {b}",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) iters.max(1) => _,
            a0 = inout(reg) 0u64 => _,
            a1 = inout(reg) 0u64 => _,
            a2 = inout(reg) 0u64 => _,
            a3 = inout(reg) 0u64 => _,
            a4 = inout(reg) 0u64 => _,
            a5 = inout(reg) 0u64 => _,
            a6 = inout(reg) 0u64 => _,
            a7 = inout(reg) 0u64 => _,
            b = in(reg) 1u64,
            options(nomem, nostack)
        )
    };
}

/// Микроядро калибровки FP: `iters` итераций по 8 независимых FMA (`aid_bench_fma`).
pub fn bench_fma(iters: u64) {
    // SAFETY: функция сама разрешает и возвращает FP, сохраняет и восстанавливает свои регистры
    // FP/SIMD и FPSR; стек — 176 байт, выровнен; цикл конечен (iters ≥ 1).
    unsafe { aid_bench_fma(iters.max(1)) };
}

/// Микроядро калибровки ветвлений: `iters` (≥ 1) итераций по 9 предсказанных взятых ветвлений
/// (8 условных вперёд через `nop` и обратное в цикл) — пропускная способность переходов.
pub fn bench_branch(iters: u64) {
    // SAFETY: только регистры и флаги; цикл конечен (iters ≥ 1).
    unsafe {
        asm!(
            "2:",
            "cbnz {b}, 3f",
            "nop",
            "3: cbnz {b}, 4f",
            "nop",
            "4: cbnz {b}, 5f",
            "nop",
            "5: cbnz {b}, 6f",
            "nop",
            "6: cbnz {b}, 7f",
            "nop",
            "7: cbnz {b}, 8f",
            "nop",
            "8: cbnz {b}, 9f",
            "nop",
            "9: cbnz {b}, 10f",
            "nop",
            "10: subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) iters.max(1) => _,
            b = in(reg) 1u64,
            options(nomem, nostack)
        )
    };
}

/// Цепочка указателей для замера задержки загрузки из L1 (4 КиБ — меньше любого L1D): слово в
/// начале каждой 64-байтной строки указывает на начало следующей, последняя — на первую.
/// Строит её `bench_chase` сам (атомарными записями одних и тех же значений — построение с
/// нескольких ЦП-ядер сразу безопасно), поэтому в ней только нули или указатели в неё же.
pub struct Chain([AtomicUsize; Chain::WORDS]);

impl Chain {
    const WORDS: usize = 512;
    const STRIDE: usize = 8;

    pub const fn new() -> Self {
        Self([const { AtomicUsize::new(0) }; Self::WORDS])
    }

    /// Связать строки в кольцо (одни и те же значения при каждом вызове) и вернуть адрес слова
    /// `at` (кратно `STRIDE`, по модулю длины) — начала обхода.
    fn build(&self, at: usize) -> usize {
        let words = &self.0;
        for i in (0..Self::WORDS).step_by(Self::STRIDE) {
            let next = &words[(i + Self::STRIDE) % Self::WORDS];
            words[i].store(core::ptr::from_ref(next) as usize, Ordering::Relaxed);
        }
        core::ptr::from_ref(&words[(at - at % Self::STRIDE) % Self::WORDS]) as usize
    }
}

/// Микроядро калибровки памяти: `iters` (≥ 1) итераций по 8 зависимых загрузок по цепочке
/// (обход указателей) — время задаёт задержка загрузки из L1.
pub fn bench_chase(chain: &Chain, iters: u64) {
    let start = chain.build(0);
    // SAFETY: каждое слово с шагом STRIDE только что записано этим ЦП-ядром указателем на
    // такое же слово той же цепочки (другие ЦП-ядра пишут те же значения): обход не выходит из
    // `chain`, которая жива (заимствована) на всё время цикла; загрузки — по 8 байт, выровнены.
    unsafe {
        asm!(
            "2:",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "ldr {p}, [{p}]",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) iters.max(1) => _,
            p = inout(reg) start => _,
            options(readonly, nostack)
        )
    };
}

/// Микроядро калибровки параллелизма загрузок (ADR 052b): `iters` (≥ 1) итераций по 16
/// загрузок — четыре независимые цепочки (та же цепочка с четырёх мест), каждая — подряд
/// блоком из четырёх зависимых загрузок. Упорядоченное ядро встаёт на второй загрузке блока (её
/// адрес — итог первой) и до следующей цепочки не доходит: около ¾ задержки L1 на загрузку.
/// Внеочередное видит следующие цепочки в окне и ведёт их разом — около четверти. Чередовать
/// цепочки нельзя: тогда параллелизм выстраивает порядок команд, и неблокирующие загрузки
/// упорядоченного ядра (A520) его используют (седьмой запуск на плате).
pub fn bench_chase_par(chain: &Chain, iters: u64) {
    let quarter = Chain::WORDS / 4;
    let start = chain.build(0);
    let at = |k: usize| start + k * quarter * core::mem::size_of::<usize>();
    // SAFETY: как в bench_chase — слова с шагом STRIDE указывают на такие же слова той же
    // цепочки, четыре начала — её слова (четверти длины кратны STRIDE); загрузки по 8 байт,
    // выровнены; `chain` заимствована на всё время цикла.
    unsafe {
        asm!(
            "2:",
            "ldr {p0}, [{p0}]",
            "ldr {p0}, [{p0}]",
            "ldr {p0}, [{p0}]",
            "ldr {p0}, [{p0}]",
            "ldr {p1}, [{p1}]",
            "ldr {p1}, [{p1}]",
            "ldr {p1}, [{p1}]",
            "ldr {p1}, [{p1}]",
            "ldr {p2}, [{p2}]",
            "ldr {p2}, [{p2}]",
            "ldr {p2}, [{p2}]",
            "ldr {p2}, [{p2}]",
            "ldr {p3}, [{p3}]",
            "ldr {p3}, [{p3}]",
            "ldr {p3}, [{p3}]",
            "ldr {p3}, [{p3}]",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) iters.max(1) => _,
            p0 = inout(reg) at(0) => _,
            p1 = inout(reg) at(1) => _,
            p2 = inout(reg) at(2) => _,
            p3 = inout(reg) at(3) => _,
            options(readonly, nostack)
        )
    };
}

/// VBAR текущего EL (в режиме H запись в VBAR_EL1 перенаправляется в VBAR_EL2).
pub fn set_vbar(addr: usize) {
    // SAFETY: адрес — таблица векторов ядра, выровненная на 2 КиБ.
    unsafe { asm!("msr vbar_el1, {}", "isb", in(reg) addr, options(nostack, preserves_flags)) };
}

/// Взвести физический таймер текущего EL на значение счётчика `deadline` (в режиме H имена
/// CNTP_* — таймер EL2).
pub fn timer_arm(deadline: u64) {
    // SAFETY: регистры таймера текущего EL; в режиме K доступ разрешён EL1PCEN.
    unsafe {
        asm!(
            "msr cntp_cval_el0, {d}",
            "msr cntp_ctl_el0, {on}",
            "isb",
            d = in(reg) deadline,
            on = in(reg) 1u64,
            options(nostack, preserves_flags)
        )
    };
}

/// Выключить таймер (линия прерывания снимается).
pub fn timer_disarm() {
    // SAFETY: как в timer_arm.
    unsafe {
        asm!(
            "msr cntp_ctl_el0, xzr",
            "isb",
            options(nostack, preserves_flags)
        )
    };
}

fn timer_control() -> u64 {
    let ctl: u64;
    // SAFETY: чтение CNTP_CTL_EL0.
    unsafe { asm!("mrs {}, cntp_ctl_el0", out(reg) ctl, options(nomem, nostack, preserves_flags)) };
    ctl
}

pub fn timer_armed() -> bool {
    timer_control() & 1 != 0
}

/// ISTATUS определён только при ENABLE.
pub fn timer_due() -> bool {
    timer_control() & 5 == 5
}

/// Обнулить целые блоки Normal WB. Результат — размер блока или
/// ноль, если пришлось вызвать обычный memset.
///
/// # Safety
/// После MMU. Диапазон принадлежит вызывающему целиком, доступен
/// для записи, ещё не опубликован и не используется устройством.
pub unsafe fn zero_frame(base: usize, len: usize) -> usize {
    if !crate::bootargs::zva_off() {
        let dczid: u64;
        // SAFETY: чтение DCZID_EL0 доступно ядру. Берём размер на ЦП,
        // который будет обнулять кадр, в текущем режиме исполнения.
        unsafe { asm!("mrs {}, dczid_el0", out(reg) dczid, options(nomem, nostack, preserves_flags)) };
        if let Some(stride) = aid_hwgraph::idregs::zva_stride(dczid, base, len) {
            let mut addr = base;
            while addr < base + len {
                // SAFETY: DZP снят, обе границы выровнены и сложение
                // проверено. Каждый блок целиком в выделенном кадре.
                unsafe { asm!("dc zva, {}", in(reg) addr, options(nostack, preserves_flags)) };
                addr += stride;
            }
            return stride;
        }
    }
    // SAFETY: вызывающий владеет всеми len байтами.
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, len) };
    0
}

/// Сделать недействительными строки D-кэша до PoC (DC IVAC) — для памяти,
/// которую писали при выключенном MMU: в кэше могут жить её старые копии.
pub fn dcache_invalidate(start: usize, end: usize) {
    let ctr: u64;
    // SAFETY: чтение CTR_EL0.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    let line = 4usize << ((ctr >> 16) & 0xf);
    let mut addr = start & !(line - 1);
    while addr < end {
        // SAFETY: инвалидация строки не меняет содержимого памяти.
        unsafe { asm!("dc ivac, {}", in(reg) addr, options(nostack, preserves_flags)) };
        addr += line;
    }
    // SAFETY: барьер.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Сбросить весь TLB текущего режима трансляции на всех ЦП-ядрах.
pub fn tlb_flush_all() {
    // SAFETY: только барьеры и инвалидация TLB.
    unsafe {
        asm!(
            "dsb ish", // не ISHST: эррата Cortex-A720 (`store_barrier`)
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        )
    };
}

/// Включить нижнюю половину для пространства пользователя: TTBR0 (с ASID в битах
/// 63:48) и обход TTBR0 (TCR.EPD0 = 0). Записи пользователя — nG, привязаны к ASID,
/// поэтому TLB чистить не нужно.
pub fn set_user_ttbr0(ttbr0: u64) {
    // SAFETY: таблицы пользователя построены ядром; ядро в верхней половине не затронуто.
    unsafe {
        asm!(
            "msr ttbr0_el1, {t}",
            "isb",
            "mrs {c}, tcr_el1",
            "bic {c}, {c}, #(1 << 7)",
            "msr tcr_el1, {c}",
            "isb",
            t = in(reg) ttbr0,
            c = out(reg) _,
            options(nostack, preserves_flags)
        )
    };
}

/// Вернуться в EL0 в поток с кадром `frame`. SP_ELx после этого указывает на конец
/// кадра: следующее исключение из EL0 сохранит регистры прямо в TCB потока.
///
/// # Safety
/// `frame` — кадр TCB готового потока этого ЦП-ядра; TTBR0 — таблицы его процесса;
/// поле стека ядра в TCB — стек этого ЦП-ядра.
pub unsafe fn resume(frame: *mut TrapFrame) -> ! {
    // SAFETY: условия — в контракте; asm не возвращается.
    unsafe {
        match (current_el() == 2, spec_unpriv_load()) {
            (true, false) => aid_resume_el2(frame),
            (false, false) => aid_resume_el1(frame),
            (true, true) => aid_resume_el2_su(frame),
            (false, true) => aid_resume_el1_su(frame),
        }
    }
}

/// Разрешить EL0 доступ к FP/SIMD (CPACR.FPEN = 0b11; в режиме H имя перенаправлено
/// в CPTR_EL2 с раскладкой CPACR).
/// Разрешить или запретить FP/SIMD для EL0. Без ISB: изменение вступит в силу с ERET в
/// EL0 (он синхронизирует контекст), а само ядро FP не использует.
pub fn fp_el0(enable: bool) {
    // SAFETY: только поле FPEN; ядро FP не использует.
    unsafe {
        if enable {
            asm!(
                "mrs {t}, cpacr_el1",
                "orr {t}, {t}, #(3 << 20)",
                "msr cpacr_el1, {t}",
                t = out(reg) _,
                options(nomem, nostack, preserves_flags)
            )
        } else {
            asm!(
                "mrs {t}, cpacr_el1",
                "bic {t}, {t}, #(3 << 20)",
                "msr cpacr_el1, {t}",
                t = out(reg) _,
                options(nomem, nostack, preserves_flags)
            )
        }
    };
}

/// TTBR0 другого процесса, когда обходы по TTBR0 уже разрешены. Без ISB: смену
/// синхронизирует ERET в EL0, а до него ядро память пользователя не трогает; таблицы и
/// прежнего, и нового процесса живы, так что спекулятивный обход по любым безопасен.
pub fn switch_user_ttbr0(ttbr0: u64) {
    // SAFETY: таблицы пользователя построены ядром; ядро в верхней половине не затронуто.
    unsafe { asm!("msr ttbr0_el1, {}", in(reg) ttbr0, options(nostack, preserves_flags)) };
}

pub fn fp_enable() {
    // SAFETY: только поле FPEN; ядро FP не использует.
    unsafe {
        asm!(
            "mrs {t}, cpacr_el1",
            "orr {t}, {t}, #(3 << 20)",
            "msr cpacr_el1, {t}",
            "isb",
            t = out(reg) _,
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// Сохранить регистры FP/SIMD (доступ должен быть разрешён: `fp_enable`).
pub fn fp_save(state: &mut crate::thread::FpState) {
    // SAFETY: запись 528 байт в выровненную структуру; FP разрешён вызывающим.
    unsafe { aid_fp_save(state) };
}

/// Загрузить регистры FP/SIMD (доступ должен быть разрешён: `fp_enable`).
pub fn fp_restore(state: &crate::thread::FpState) {
    // SAFETY: чтение 528 байт из выровненной структуры; FP разрешён вызывающим.
    unsafe { aid_fp_restore(state) };
}

/// Маскирование индекса против Spectre v1 (раздел 6.9): `CMP + CSEL`, затем `CSDB` —
/// дальнейший код не увидит спекулятивного значения индекса, пока условие не разрешено.
pub struct Nospec;

impl aid_cap::IndexGuard for Nospec {
    #[inline(always)]
    fn clamp(i: usize, len: usize) -> usize {
        let r: usize;
        // SAFETY: только регистры и флаги; `hint #20` — CSDB, на ЦП-ядрах без него — NOP.
        unsafe {
            asm!(
                "cmp {i}, {len}",
                "csel {r}, {i}, xzr, lo",
                "hint #20",
                i = in(reg) i,
                len = in(reg) len,
                r = lateout(reg) r,
                options(pure, nomem, nostack),
            )
        };
        r
    }
}

/// Индекс из ввода программы в таблицу ядра из `len` записей (раздел 6.9, AUD-05): вне
/// таблицы — `None`; внутри — индекс после `Nospec::clamp` (`CMP + CSEL + CSDB`): ЦП-ядро,
/// спекулятивно прошедшее мимо неверно предсказанной проверки, читает запись 0, а не память за
/// таблицей. Всякий индекс от программы (аргумент вызова, поле заявки кольца) в таблицу ядра вне
/// CSpace — только через эту функцию (CSpace маскирует свой индекс сама, `aid_cap::CSpace`).
#[inline(always)]
pub fn index_nospec(i: u64, len: usize) -> Option<usize> {
    let i = usize::try_from(i).ok()?;
    if i < len {
        Some(<Nospec as aid_cap::IndexGuard>::clamp(i, len))
    } else {
        None
    }
}

/// Сбросить строки D-кэша до PoU и сделать I-кэш недействительным — перед исполнением
/// кода, записанного через данные (загрузчик программ, JIT).
pub fn sync_icache(start: usize, end: usize) {
    let ctr: u64;
    // SAFETY: чтение CTR_EL0.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    let line = 4usize << ((ctr >> 16) & 0xf);
    let mut addr = start & !(line - 1);
    while addr < end {
        // SAFETY: очистка строки не меняет памяти.
        unsafe { asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags)) };
        addr += line;
    }
    // SAFETY: барьеры и инвалидация I-кэша.
    unsafe {
        asm!(
            "dsb ish",
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        )
    };
}

/// Отключить обход TTBR0 (TCR.EPD0) и обнулить TTBR0: нижняя половина больше не нужна.
pub fn disable_ttbr0() {
    // SAFETY: ядро исполняется из верхней половины (TTBR1); после смены — сброс TLB.
    unsafe {
        asm!(
            "mrs {t}, tcr_el1",
            "orr {t}, {t}, #(1 << 7)",
            "msr tcr_el1, {t}",
            "isb",
            "msr ttbr0_el1, xzr",
            "isb",
            t = out(reg) _,
            options(nostack, preserves_flags)
        )
    };
    tlb_flush_all();
}

/// Отключить обходы по TTBR0 (TCR.EPD0 = 1), не сбрасывая TLB: записи помечены ASID и
/// чужим процессам не видны. Так простаивающее ЦП-ядро не держит таблиц процесса.
pub fn park_ttbr0() {
    // SAFETY: ядро исполняется из верхней половины (TTBR1); меняется только EPD0.
    unsafe {
        asm!(
            "mrs {t}, tcr_el1",
            "orr {t}, {t}, #(1 << 7)",
            "msr tcr_el1, {t}",
            "isb",
            t = out(reg) _,
            options(nostack, preserves_flags)
        )
    };
}

/// Сбросить записи ASID из TLB всех ЦП-ядер (адресное пространство разобрано).
pub fn tlb_flush_asid(asid: u16) {
    // SAFETY: только обслуживание TLB; в режиме H (E2H = TGE = 1) операция действует
    // на режим трансляции EL2&0.
    unsafe {
        asm!(
            "dsb ish", // не ISHST: эррата Cortex-A720 (`store_barrier`)
            "tlbi aside1is, {a}",
            "dsb ish",
            "isb",
            a = in(reg) u64::from(asid) << 48,
            options(nostack, preserves_flags)
        )
    };
}

/// Вытолкнуть строки D-кэша до PoC (DC CVAC) — данные для ЦП-ядра с выключенным MMU.
pub fn dcache_clean(start: usize, end: usize) {
    let ctr: u64;
    // SAFETY: чтение CTR_EL0.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    let line = 4usize << ((ctr >> 16) & 0xf);
    let mut addr = start & !(line - 1);
    while addr < end {
        // SAFETY: очистка строки не меняет содержимого памяти.
        unsafe { asm!("dc cvac, {}", in(reg) addr, options(nostack, preserves_flags)) };
        addr += line;
    }
    // SAFETY: барьер.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Все записи завершены во всей системе (DSB SY) — например, до перезагрузки, после
/// которой их прочтёт загрузчик.
pub fn dsb_sy() {
    // SAFETY: только барьер.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Записи в память видны другим ЦП-ядрам раньше последующего сигнала. Полный `DSB ISH`, а
/// не `DSB ISHST`: эррата Cortex-A720 «DSB ST может не упорядочить младшие чтения» (номер
/// 3711910/3711913 и ревизии не сверены с SDEN), обхода которой в прошивке CIX P1 может не быть
/// (`AID Labs/Запуск-на-плате.md`, находка 9); цена — сверх ожидания записей ещё и чтений, на
/// путях сигналов и таблиц ничтожна.
pub fn store_barrier() {
    // SAFETY: только барьер.
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
}

/// Записи в память, которую читает устройство (очереди и таблицы SMMU), видны ему раньше
/// последующей записи в его регистр (DMB OSHST, как `dma_wmb` в Linux).
pub fn dma_wmb() {
    // SAFETY: только барьер.
    unsafe { asm!("dmb oshst", options(nostack, preserves_flags)) };
}

/// Чтения памяти, которую пишет устройство, — не раньше чтения его регистра-указателя
/// (DMB OSHLD).
pub fn dma_rmb() {
    // SAFETY: только барьер.
    unsafe { asm!("dmb oshld", options(nostack, preserves_flags)) };
}

/// Новые записи таблиц страниц видны обходу таблиц (DSB ISH — см. `store_barrier`; ISB).
pub fn mapping_barrier() {
    // SAFETY: только барьеры.
    unsafe { asm!("dsb ish", "isb", options(nostack, preserves_flags)) };
}

/// Разрешить SError при готовых векторах и стеке текущего ЦП-ядра.
/// Маски IRQ, FIQ и отладочных исключений остаются прежними.
pub fn enable_serror() {
    let daif: u64;
    // SAFETY: вызов после установки VBAR и TPIDR, стек принадлежит ядру.
    unsafe {
        asm!("msr daifclr, #4", "isb", "mrs {}, daif", out(reg) daif, options(nostack, preserves_flags))
    };
    debug_assert_eq!(daif & (1 << 8), 0);
}

/// Разрешить IRQ (DAIF.I = 0). Смена маски — без `nomem` (как clobber "memory" в Linux): иначе
/// компилятор вправе перенести через неё обращения к памяти — запись блокировки, учёт рангов.
pub fn irq_enable() {
    // SAFETY: обработчик IRQ установлен (векторы ядра).
    unsafe { asm!("msr daifclr, #2", options(nostack, preserves_flags)) };
}

/// Запретить IRQ (DAIF.I = 1).
pub fn irq_disable() {
    // SAFETY: только маска прерываний.
    unsafe { asm!("msr daifset, #2", options(nostack, preserves_flags)) };
}

/// IRQ замаскированы (DAIF.I = 1).
pub fn irqs_masked() -> bool {
    let daif: u64;
    // SAFETY: чтение DAIF.
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack, preserves_flags)) };
    daif & (1 << 7) != 0
}

/// Замаскировать IRQ и вернуть прежнее DAIF (для критической секции).
pub fn irq_save() -> u64 {
    let daif: u64;
    // SAFETY: чтение DAIF и маска IRQ.
    unsafe {
        asm!("mrs {}, daif", "msr daifset, #2", out(reg) daif, options(nostack, preserves_flags))
    };
    daif
}

/// Вернуть DAIF, сохранённое `irq_save`.
pub fn irq_restore(daif: u64) {
    // SAFETY: восстанавливается ранее прочитанное значение.
    unsafe { asm!("msr daif, {}", in(reg) daif, options(nostack, preserves_flags)) };
}

/// Ждать события (WFE): SEV другого ЦП-ядра, событие потока таймера (`event_stream`) или
/// прерывание. Ожидание всегда с проверкой срока по счётчику — без потока событий WFE может
/// не проснуться.
pub fn wait_event() {
    // SAFETY: WFE лишь ждёт события; память не трогает, но обработчик может — без nomem.
    unsafe { asm!("wfe", options(nostack, preserves_flags)) };
}

/// Разбудить ЦП-ядра, ждущие в WFE: записи до вызова видны им раньше события (DSB ISH, затем
/// SEV).
pub fn send_event() {
    // SAFETY: барьер и SEV; память не трогают.
    unsafe { asm!("dsb ish", "sev", options(nostack, preserves_flags)) };
}

/// Поток событий таймера этого ЦП-ядра (CNTKCTL_EL1.EVNTEN, в режиме H — CNTHCTL_EL2 с той же
/// раскладкой полей): событие для WFE раз в 2^(`bit` + 1) тактов счётчика; `None` — выключить.
pub fn event_stream(bit: Option<u32>) {
    let (en, evnti) = bit.map_or((0u64, 0u64), |b| (1, u64::from(b.min(15))));
    // SAFETY: только поля EVNTEN (бит 2), EVNTDIR (бит 3, 0 — переход 0→1) и EVNTI (биты 7:4).
    unsafe {
        asm!(
            "mrs {t}, cntkctl_el1",
            "bic {t}, {t}, #0xfc",
            "orr {t}, {t}, {f}",
            "msr cntkctl_el1, {t}",
            "isb",
            t = out(reg) _,
            f = in(reg) (en << 2) | (evnti << 4),
            options(nomem, nostack, preserves_flags)
        )
    };
}

/// Ждать прерывания.
pub fn wfi() {
    // SAFETY: WFI лишь ждёт события; память не трогает, но обработчик может — без nomem.
    unsafe { asm!("wfi", options(nostack, preserves_flags)) };
}

/// Регистры процессорного интерфейса GICv3 (кодировки — LLVM знает не все имена).
pub mod icc {
    use core::arch::asm;

    macro_rules! rd {
        ($name:ident, $enc:literal) => {
            pub fn $name() -> u64 {
                let v: u64;
                // SAFETY: чтение регистра GIC CPU interface (доступ разрешён SRE).
                unsafe { asm!(concat!("mrs {}, ", $enc), out(reg) v, options(nomem, nostack, preserves_flags)) };
                v
            }
        };
    }

    macro_rules! wr {
        ($name:ident, $enc:literal) => {
            pub fn $name(v: u64) {
                // SAFETY: запись регистра GIC CPU interface; значения задаёт драйвер GIC.
                unsafe { asm!(concat!("msr ", $enc, ", {}"), "isb", in(reg) v, options(nostack, preserves_flags)) };
            }
        };
    }

    rd!(iar1, "s3_0_c12_c12_0");
    wr!(set_eoir1, "s3_0_c12_c12_1");
    wr!(set_dir, "s3_0_c12_c11_1");
    wr!(set_pmr, "s3_0_c4_c6_0");
    wr!(set_bpr1, "s3_0_c12_c12_3");
    rd!(ctlr, "s3_0_c12_c12_4");
    wr!(set_ctlr, "s3_0_c12_c12_4");
    rd!(sre_el1, "s3_0_c12_c12_5");
    wr!(set_sre_el1, "s3_0_c12_c12_5");
    wr!(set_igrpen1, "s3_0_c12_c12_7");
    wr!(set_sgi1r, "s3_0_c12_c11_5");
    rd!(sre_el2, "s3_4_c12_c9_5");
    wr!(set_sre_el2, "s3_4_c12_c9_5");
}

/// Аппаратное случайное число (RNDRRS, FEAT_RNG); `None`, если генератор не готов.
/// Звать только при наличии FEAT_RNG — иначе инструкция не определена.
pub fn random() -> Option<u64> {
    let (value, ok): (u64, u64);
    // SAFETY: чтение RNDRRS; меняет только флаги NZCV.
    unsafe {
        asm!(
            "mrs {v}, s3_3_c2_c4_1",
            "cset {ok}, ne",
            v = out(reg) value,
            ok = out(reg) ok,
            options(nomem, nostack)
        )
    };
    (ok != 0).then_some(value)
}

/// Остановить ЦП-ядро навсегда (прерывания замаскированы, поэтому WFE).
pub fn halt() -> ! {
    loop {
        // SAFETY: WFE лишь ждёт события.
        unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
    }
}
