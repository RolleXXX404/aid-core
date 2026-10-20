//! Параметры ядра из `/chosen/bootargs`:
//! `aid.selftest=brk,frames,irq,timers,smp,smmu,panic,undef,rodata,nx|none` (по умолчанию
//! `brk,frames,irq,timers,smp`), `aid.halt=1`,
//! `aid.kaslr=0`, `aid.granule=4k|16k`, `aid.errata=spec-unpriv` (обход эрраты
//! спекулятивной непривилегированной загрузки на всех ЦП-ядрах — проверить его в QEMU, где
//! нет затронутых моделей). Чужие параметры (например, для Linux) пропускаются.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_mm::Granule;

use crate::kprintln;

pub const SELFTEST_BRK: u32 = 1 << 0;
pub const SELFTEST_PANIC: u32 = 1 << 1;
pub const SELFTEST_UNDEF: u32 = 1 << 2;
pub const SELFTEST_RODATA: u32 = 1 << 3;
pub const SELFTEST_NX: u32 = 1 << 4;
pub const SELFTEST_FRAMES: u32 = 1 << 5;
pub const SELFTEST_IRQ: u32 = 1 << 6;
pub const SELFTEST_TIMERS: u32 = 1 << 7;
pub const SELFTEST_SMP: u32 = 1 << 8;
/// Метка конца стека ЦП-ядра стёрта — проверка планировщика обязана паниковать.
pub const SELFTEST_STACKEND: u32 = 1 << 9;
/// DMA устройства edu через домен SMMU (QEMU `iommu=smmuv3`, `-device edu`).
pub const SELFTEST_SMMU: u32 = 1 << 10;
/// Запись под стеком ЦП-ядра — в защитную страницу: обязан быть отчёт о переполнении.
pub const SELFTEST_STACKGUARD: u32 = 1 << 11;
const SELFTEST_MASK: u32 = SELFTEST_BRK
    | SELFTEST_PANIC
    | SELFTEST_UNDEF
    | SELFTEST_RODATA
    | SELFTEST_NX
    | SELFTEST_FRAMES
    | SELFTEST_IRQ
    | SELFTEST_TIMERS
    | SELFTEST_SMP
    | SELFTEST_STACKEND
    | SELFTEST_SMMU
    | SELFTEST_STACKGUARD;
/// Самопроверки по умолчанию — дешёвые и безопасные.
const SELFTEST_DEFAULT: u32 =
    SELFTEST_BRK | SELFTEST_FRAMES | SELFTEST_IRQ | SELFTEST_TIMERS | SELFTEST_SMP;
const SMMU_OFF: u32 = 1 << 26;
const ERRATA_SPEC_UNPRIV: u32 = 1 << 27;
const GRANULE_4K: u32 = 1 << 28;
const GRANULE_16K: u32 = 1 << 29;
const KASLR_OFF: u32 = 1 << 30;
const HALT: u32 = 1 << 31;

static FLAGS: AtomicU32 = AtomicU32::new(SELFTEST_DEFAULT);

pub fn parse(args: &str) {
    let mut flags = SELFTEST_DEFAULT;
    for token in args.split_ascii_whitespace() {
        let (key, value) = token.split_once('=').unwrap_or((token, "1"));
        match key {
            "aid.selftest" => {
                flags &= !SELFTEST_MASK;
                for name in value.split(',') {
                    flags |= match name {
                        "brk" => SELFTEST_BRK,
                        "panic" => SELFTEST_PANIC,
                        "undef" => SELFTEST_UNDEF,
                        "rodata" => SELFTEST_RODATA,
                        "nx" => SELFTEST_NX,
                        "frames" => SELFTEST_FRAMES,
                        "irq" => SELFTEST_IRQ,
                        "timers" => SELFTEST_TIMERS,
                        "smp" => SELFTEST_SMP,
                        "stackend" => SELFTEST_STACKEND,
                        "smmu" => SELFTEST_SMMU,
                        "stackguard" => SELFTEST_STACKGUARD,
                        "none" | "" => 0,
                        other => {
                            kprintln!("Предупреждение: неизвестная самопроверка «{other}»");
                            0
                        }
                    };
                }
            }
            "aid.halt" if value == "1" => flags |= HALT,
            "aid.halt" => flags &= !HALT,
            "aid.smmu" if value == "off" => flags |= SMMU_OFF,
            "aid.smmu" => flags &= !SMMU_OFF,
            "aid.kaslr" if value == "0" => flags |= KASLR_OFF,
            "aid.kaslr" => flags &= !KASLR_OFF,
            "aid.errata" => {
                flags &= !ERRATA_SPEC_UNPRIV;
                for name in value.split(',') {
                    match name {
                        "spec-unpriv" => flags |= ERRATA_SPEC_UNPRIV,
                        "none" | "" => {}
                        other => kprintln!("Предупреждение: неизвестная эррата «{other}»"),
                    }
                }
            }
            "aid.granule" => {
                flags &= !(GRANULE_4K | GRANULE_16K);
                match value {
                    "4k" | "4K" => flags |= GRANULE_4K,
                    "16k" | "16K" => flags |= GRANULE_16K,
                    other => kprintln!("Предупреждение: неизвестная гранула «{other}» (4k|16k)"),
                }
            }
            _ => {}
        }
    }
    FLAGS.store(flags, Ordering::Relaxed);
}

pub fn selftests() -> u32 {
    FLAGS.load(Ordering::Relaxed) & SELFTEST_MASK
}

/// `aid.errata=spec-unpriv`: обход эрраты спекулятивной непривилегированной загрузки на всех
/// ЦП-ядрах, а не только на затронутых.
pub fn force_spec_unpriv() -> bool {
    FLAGS.load(Ordering::Relaxed) & ERRATA_SPEC_UNPRIV != 0
}

/// `aid.smmu=off`: SMMU не запускать — она остаётся в глобальном «abort», как после неудачного
/// запуска (проверка: функции за ней ни DMA, ни захвата).
pub fn smmu_off() -> bool {
    FLAGS.load(Ordering::Relaxed) & SMMU_OFF != 0
}

/// `aid.halt=1`: после загрузки не выключать машину (для отладки в gdb).
pub fn halt_after_boot() -> bool {
    FLAGS.load(Ordering::Relaxed) & HALT != 0
}

/// `aid.kaslr=0` выключает случайный сдвиг ядра (адреса совпадают с ELF — удобно в gdb).
pub fn kaslr_enabled() -> bool {
    FLAGS.load(Ordering::Relaxed) & KASLR_OFF == 0
}

/// Гранула, заданная `aid.granule`.
pub fn granule() -> Option<Granule> {
    let flags = FLAGS.load(Ordering::Relaxed);
    if flags & GRANULE_4K != 0 {
        Some(Granule::K4)
    } else if flags & GRANULE_16K != 0 {
        Some(Granule::K16)
    } else {
        None
    }
}
