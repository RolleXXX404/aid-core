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

/// Тёплая перезагрузка — ОЗУ не теряет питания (журнал ядра в ней переживёт её): PSCI 1.1
/// `SYSTEM_RESET2` с видом 0 (`SYSTEM_WARM_RESET`), если прошивка его знает, иначе
/// `SYSTEM_RESET` (вид перезагрузки выбирает прошивка). Возвращается только при ошибке.
pub fn system_reset_warm() -> i64 {
    if call(PSCI_FEATURES, u64::from(SYSTEM_RESET2), 0, 0) >= 0 {
        let _ = call(SYSTEM_RESET2, 0, 0, 0);
    }
    call(SYSTEM_RESET, 0, 0, 0)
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
