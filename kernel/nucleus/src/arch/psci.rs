// SPDX-License-Identifier: Apache-2.0
//! PSCI через SMCCC: включение и выключение ЦП-ядер, питание системы.

use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

use aid_hwgraph::Mpidr;

pub const VERSION: u32 = 0x8400_0000;
pub const CPU_OFF: u32 = 0x8400_0002;
pub const CPU_ON: u32 = 0xc400_0003;
pub const AFFINITY_INFO: u32 = 0xc400_0004;
pub const SYSTEM_OFF: u32 = 0x8400_0008;
pub const SYSTEM_RESET: u32 = 0x8400_0009;
pub const PSCI_FEATURES: u32 = 0x8400_000a;
pub const SYSTEM_RESET2: u32 = 0xc400_0012;
/// PSCI 1.1 `MEM_PROTECT` (только 32-битный вызов): включить/выключить защиту памяти — при
/// включённой прошивка затирает ОЗУ при сбросе (кроме тёплого); ответ — прежнее состояние.
pub const MEM_PROTECT: u32 = 0x8400_0013;

pub const SUCCESS: i64 = 0;
pub const NOT_SUPPORTED: i64 = -1;

/// Канал вызова прошивки (`method` узла `/psci`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conduit {
    Hvc,
    Smc,
}

impl Conduit {
    pub const fn name(self) -> &'static str {
        match self {
            Conduit::Hvc => "HVC",
            Conduit::Smc => "SMC",
        }
    }
}

static CONDUIT: AtomicU8 = AtomicU8::new(0);
/// Объявленные прошивкой функции (`probe_features`): 0 — не опрошено, 1 — есть, 2 — нет.
static RESET2: AtomicU8 = AtomicU8::new(0);
static MEMPROT: AtomicU8 = AtomicU8::new(0);

/// SMCCC (DEN0028): версия соглашения и свойства архитектурных вызовов.
pub const SMCCC_VERSION: u32 = 0x8000_0000;
pub const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;

/// Прошивка подтвердила архитектурный вызов `fid` (`SMCCC_ARCH_WORKAROUND_1/3`, AUD3-01):
/// цепочка обнаружения без вызовов неизвестного — PSCI ≥ 1.0 → `PSCI_FEATURES(SMCCC_VERSION)`
/// → `SMCCC_VERSION` ≥ 1.1 → `SMCCC_ARCH_FEATURES(fid)` = 0. Иначе — `false`, вызова нет.
pub fn smccc_arch_available(fid: u32) -> bool {
    if conduit().is_none() || version().is_none_or(|v| v < (1, 0)) {
        return false;
    }
    if !advertised(SMCCC_VERSION) || call(SMCCC_VERSION, 0, 0, 0) < 0x1_0001 {
        return false;
    }
    call(SMCCC_ARCH_FEATURES, u64::from(fid), 0, 0) == SUCCESS
}

/// Объявлена ли функция `fid` (`PSCI_FEATURES`).
fn advertised(fid: u32) -> bool {
    call(PSCI_FEATURES, u64::from(fid), 0, 0) >= 0
}

/// Опросить `SYSTEM_RESET2` и `MEM_PROTECT` один раз, при загрузке: в конце работы (и в
/// панике) лишний вызов прошивки не нужен. Без RMW — годится и до MMU.
pub fn probe_features() -> (bool, bool) {
    let (r2, mp) = (advertised(SYSTEM_RESET2), advertised(MEM_PROTECT));
    RESET2.store(if r2 { 1 } else { 2 }, Ordering::Relaxed);
    MEMPROT.store(if mp { 1 } else { 2 }, Ordering::Relaxed);
    (r2, mp)
}

/// Выключить защиту памяти (`MEM_PROTECT(0)`), если прошивка её объявила: ответ — прежнее
/// состояние (`Some(true)` — была включена) или `None` (не объявлена, ошибка).
pub fn mem_protect_off() -> Option<bool> {
    if MEMPROT.load(Ordering::Relaxed) != 1 {
        return None;
    }
    match call(MEM_PROTECT, 0, 0, 0) {
        r if r < 0 => None,
        r => Some(r != 0),
    }
}

pub fn set_conduit(conduit: Option<Conduit>) {
    let v = match conduit {
        None => 0,
        Some(Conduit::Hvc) => 1,
        Some(Conduit::Smc) => 2,
    };
    CONDUIT.store(v, Ordering::Relaxed);
}

pub fn conduit() -> Option<Conduit> {
    match CONDUIT.load(Ordering::Relaxed) {
        1 => Some(Conduit::Hvc),
        2 => Some(Conduit::Smc),
        _ => None,
    }
}

/// Вызов функции PSCI. Результат — знаковое 32-битное значение из w0.
pub fn call(fid: u32, a1: u64, a2: u64, a3: u64) -> i64 {
    let Some(conduit) = conduit() else {
        return NOT_SUPPORTED;
    };
    let mut x0 = u64::from(fid);
    // SAFETY: вызов прошивки по SMCCC v1.0: регистры x0–x17 считаются испорченными,
    // память ядра прошивка не трогает.
    unsafe {
        match conduit {
            Conduit::Smc => asm!(
                "smc #0",
                inout("x0") x0, inout("x1") a1 => _, inout("x2") a2 => _, inout("x3") a3 => _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _,
                out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _,
                out("x15") _, out("x16") _, out("x17") _,
                options(nostack),
            ),
            Conduit::Hvc => asm!(
                "hvc #0",
                inout("x0") x0, inout("x1") a1 => _, inout("x2") a2 => _, inout("x3") a3 => _,
                out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _,
                out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _,
                out("x15") _, out("x16") _, out("x17") _,
                options(nostack),
            ),
        }
    }
    i64::from(x0 as u32 as i32)
}

/// Версия PSCI (старшая, младшая).
pub fn version() -> Option<(u16, u16)> {
    let v = call(VERSION, 0, 0, 0);
    if v < 0 {
        None
    } else {
        Some(((v >> 16) as u16, v as u16))
    }
}

/// Включить ЦП-ядро: старт с `entry` (физический адрес), `context` — в x0.
pub fn cpu_on(mpidr: Mpidr, entry: usize, context: usize) -> i64 {
    call(CPU_ON, mpidr.affinity(), entry as u64, context as u64)
}

/// Состояние ЦП-ядра: 0 — включено, 1 — выключено, 2 — включается.
pub fn affinity_info(mpidr: Mpidr) -> i64 {
    call(AFFINITY_INFO, mpidr.affinity(), 0, 0)
}

/// Выключить машину. Возвращается только при ошибке.
pub fn system_off() -> i64 {
    call(SYSTEM_OFF, 0, 0, 0)
}

/// Тёплая перезагрузка без отчёта (вложенная паника — печать может быть сломана): PSCI 1.1
/// `SYSTEM_RESET2` с видом 0 (`SYSTEM_WARM_RESET`), если прошивка его объявила, иначе
/// `SYSTEM_RESET` (по PSCI — холодный сброс). Возвращается только при ошибке. Объявленный
/// `SYSTEM_RESET2` не доказывает, что ОЗУ сохранится (платформа вправе исполнить его холодным
/// сбросом): доказательство — только узор загрузчика (ADR 048).
pub fn system_reset_warm() -> i64 {
    if has_reset2() {
        let _ = system_reset2_warm();
    }
    call(SYSTEM_RESET, 0, 0, 0)
}

/// `SYSTEM_RESET2(SYSTEM_WARM_RESET)`. Возвращается только при ошибке.
pub fn system_reset2_warm() -> i64 {
    call(SYSTEM_RESET2, 0, 0, 0)
}

/// Прошивка объявила `SYSTEM_RESET2` (по `probe_features`; не опрошено — опросить сейчас).
pub fn has_reset2() -> bool {
    match RESET2.load(Ordering::Relaxed) {
        0 => advertised(SYSTEM_RESET2),
        v => v == 1,
    }
}

/// Холодная перезагрузка (`SYSTEM_RESET`). Возвращается только при ошибке.
pub fn system_reset() -> i64 {
    call(SYSTEM_RESET, 0, 0, 0)
}

pub const fn error_name(code: i64) -> &'static str {
    match code {
        0 => "SUCCESS",
        -1 => "NOT_SUPPORTED",
        -2 => "INVALID_PARAMETERS",
        -3 => "DENIED",
        -4 => "ALREADY_ON",
        -5 => "ON_PENDING",
        -6 => "INTERNAL_FAILURE",
        -7 => "NOT_PRESENT",
        -8 => "DISABLED",
        -9 => "INVALID_ADDRESS",
        _ => "UNKNOWN",
    }
}
