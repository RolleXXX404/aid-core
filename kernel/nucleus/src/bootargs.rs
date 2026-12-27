// SPDX-License-Identifier: Apache-2.0
//! Параметры ядра из `/chosen/bootargs`:
//! `aid.selftest=brk,frames,irq,timers,smp,smmu,panic,undef,rodata,nx|none` (по умолчанию
//! `brk,frames,irq,timers,smp`), `aid.halt=1`,
//! `aid.kaslr=0`, `aid.granule=4k|16k`, `aid.errata=spec-unpriv` (обход эрраты
//! спекулятивной непривилегированной загрузки на всех ЦП-ядрах — проверить его в QEMU, где
//! нет затронутых моделей), `aid.pci_rid_mask=0x…` (только отладочное ядро: маска RID поверх
//! `iommu-map-mask` и `msi-map-mask` из DT — функции PCI с общим StreamID и DeviceID в QEMU).
//! Отладочное ядро ещё: `aid.spi_alias=<k>` (устройству k — SPI устройства k − 1, AUD2-01),
//! `aid.smp_delay=<i>` (вход ЦП-ядра i позже срока ожидания, AUD2-03),
//! `aid.smp_fail=stack|spare|data|map:<i>` (отказ подготовки стека на этапе S9)
//! и `aid.exit_pause=<мкс>`
//! (пауза в конце разбора процесса после публикации его смерти, ADR 061).
//! Журнал ядра: `aid.klog=<КиБ>` (кольцо `LOG_READ`, ADR 060; 16 … 16384, по умолчанию 256).
//! Аварийная сводка: `aid.dump=sys,cpu,mem,obj,proc,thread,pool,irq,dev|all|off` (по умолчанию
//! all). Самопроверки сводки: `diagbusy`, `diagabort`. Сторож пользовательской среды:
//! `aid.wdog=<с>|off` (только режим службы, по умолчанию 60 с).
//! Чужие параметры (например, для Linux) пропускаются.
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
/// Порты: закрытие с забранным потоком в очереди, одна выдача на наблюдателя (ADR 041).
pub const SELFTEST_PORTS: u32 = 1 << 12;
/// Заказанное нарушение порядка блокировок: отладочное ядро обязано паниковать (ADR 045).
pub const SELFTEST_LOCKRANK: u32 = 1 << 13;
/// Заказанная взаимоблокировка: очередь блокировки стоит — детектор обязан паниковать.
pub const SELFTEST_DEADLOCK: u32 = 1 << 14;
/// memcpy и memset ядра (arch/mem.S) против эталона на всех сдвигах и длинах (AID Labs H22).
pub const SELFTEST_MEM: u32 = 1 << 15;
/// ЦП-ядро 1 держит блокировку кадров, загрузочное паникует: аварийная сводка не виснет, занятые
/// разделы — BUSY, ЦП-ядро 1 — не ответило на «стоп» (ADR 060, кейс `deadlock-diag`).
pub const SELFTEST_DIAGBUSY: u32 = 1 << 16;
/// Паника посреди аварийной сводки: сводка брошена, отчёт доходит до итога (ADR 060).
pub const SELFTEST_DIAGABORT: u32 = 1 << 17;
/// Паника после первого вывода из EL0, Э5 (только отладочное ядро).
pub const SELFTEST_FBPANIC: u32 = 1 << 18;
/// Доставка LPI на каждое ЦП-ядро через команду INT, только отладочное ядро.
pub const SELFTEST_LPI: u32 = 1 << 19;
/// Проверка диспетчера SError на кадре EL0, только отладочное ядро.
pub const SELFTEST_SERROR: u32 = 1 << 20;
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
    | SELFTEST_STACKGUARD
    | SELFTEST_PORTS
    | SELFTEST_LOCKRANK
    | SELFTEST_DEADLOCK
    | SELFTEST_MEM
    | SELFTEST_DIAGBUSY
    | SELFTEST_DIAGABORT
    | SELFTEST_FBPANIC
    | SELFTEST_LPI
    | SELFTEST_SERROR;
/// Самопроверки по умолчанию — дешёвые и безопасные.
const SELFTEST_DEFAULT: u32 = SELFTEST_BRK
    | SELFTEST_FRAMES
    | SELFTEST_MEM
    | SELFTEST_IRQ
    | SELFTEST_TIMERS
    | SELFTEST_SMP
    | SELFTEST_PORTS;
/// `aid.cpumap=off` (отладочное ядро): `cpu-map` из DT не брать — кластеры по MPIDR
/// (`aid_hwgraph::topology`): так QEMU, всегда дающий `cpu-map`, проверяет запасной путь.
const CPUMAP_OFF: u32 = 1 << 23;
const BSP_LAST: u32 = 1 << 21;
/// `aid.pmu=off`: PMU не трогать, даже если прошивка его описала (калибровка — по цепочке
/// сложений, ADR 052): так QEMU проверяет путь платы, где PMU не описан.
const PMU_OFF: u32 = 1 << 22;
/// `aid.init=service`: init в режиме службы (оболочка, без проверок и без выключения).
const SERVICE: u32 = 1 << 24;
/// `aid.coherent=off`: считать DMA всех устройств некогерентным (проверка запрета, ADR 041).
const COHERENT_OFF: u32 = 1 << 25;
const SMMU_OFF: u32 = 1 << 26;
const ERRATA_SPEC_UNPRIV: u32 = 1 << 27;
const GRANULE_4K: u32 = 1 << 28;
const GRANULE_16K: u32 = 1 << 29;
const KASLR_OFF: u32 = 1 << 30;
const HALT: u32 = 1 << 31;

static FLAGS: AtomicU32 = AtomicU32::new(SELFTEST_DEFAULT);
/// Параметры могут только запретить оптимизацию.
const ZVA_OFF: u32 = 1;
const ECV_OFF: u32 = 2;
static DISABLED: AtomicU32 = AtomicU32::new(0);
/// `aid.pci_rid_mask` (0 — не задан).
static PCI_RID_MASK: AtomicU32 = AtomicU32::new(0);
/// `aid.spi_alias=<k>` (отладочное ядро, AUD2-01): устройство `k` — на SPI устройства `k − 1`
/// (0 — не задан).
static SPI_ALIAS: AtomicU32 = AtomicU32::new(0);
/// `aid.smp_delay=<i>` (отладочное ядро, AUD2-03): ЦП-ядро с номером `i` входит на 1,5 с позже
/// срока ожидания (0 — не задан: загрузочное ЦП-ядро не задерживается).
static SMP_DELAY: AtomicU32 = AtomicU32::new(0);
/// `aid.exit_pause=<мкс>` (отладочное ядро, ADR 061): разбор процесса после `publish_dead` ждёт
/// столько (0 — не ждёт). Всё, на что опирается наблюдатель смерти процесса, сделано до этой
/// точки — пауза растягивает окно, если порядок нарушат (проверка init `exit_release_test`).
static EXIT_PAUSE_US: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static SPAWN_PAUSE_US: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static RING_RACE: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static EDGE_LATE: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static LEVEL_LATE: AtomicU32 = AtomicU32::new(0);
#[cfg(debug_assertions)]
static WAIT_HANDOFF: AtomicU32 = AtomicU32::new(0);
/// `aid.pause=<с>`: пауза перед перезагрузкой или выключением (0 — без неё).
static PAUSE_S: AtomicU32 = AtomicU32::new(0);
/// `aid.qr=1`: в конце работы журнал — QR-кодами на экране (ADR 049).
static QR_LOG: AtomicU32 = AtomicU32::new(0);
/// `aid.dump=…`: разделы аварийной сводки — бит `DUMP_SET` и маска `aid_abi::diag` (без бита —
/// все разделы).
static DUMP: AtomicU32 = AtomicU32::new(0);
const DUMP_SET: u32 = 1 << 31;
/// `aid.klog=<КиБ>`: размер кольца журнала ядра (0 — по умолчанию, `KLOG_DEFAULT_KIB`).
static KLOG_KIB: AtomicU32 = AtomicU32::new(0);
const KLOG_DEFAULT_KIB: u32 = 256;
const KLOG_MIN_KIB: u32 = 16;
const KLOG_MAX_KIB: u32 = 16 << 10;
/// `aid.wdog=<с>|off`: срок сторожа пользовательской среды (0 — по умолчанию, `WDOG_OFF` — выключен).
static WDOG_S: AtomicU32 = AtomicU32::new(0);
const WDOG_OFF: u32 = u32::MAX;
const WDOG_DEFAULT_S: u32 = 60;
const WDOG_MAX_S: u32 = 86_400;
/// Предел `aid.pause`: машина не висит дольше двух минут.
const PAUSE_MAX_S: u32 = 120;

/// Строка параметров ядра после MMU (адрес — линейный): её читает init (`SYSTEM_ARGS`).
static CMDLINE: crate::racy::InitCell<&'static str> = crate::racy::InitCell::new();

/// Запомнить строку параметров (один раз, после MMU).
pub fn set_cmdline(args: &'static str) {
    let _ = CMDLINE.set(args);
}

/// Строка параметров ядра; до `set_cmdline` — пустая.
pub fn cmdline() -> &'static str {
    CMDLINE.get().copied().unwrap_or("")
}

pub fn parse(args: &str) {
    let mut flags = SELFTEST_DEFAULT;
    let mut disabled = 0;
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
                        "lpi" if cfg!(debug_assertions) => SELFTEST_LPI,
                        "serror" if cfg!(debug_assertions) => SELFTEST_SERROR,
                        "timers" => SELFTEST_TIMERS,
                        "smp" => SELFTEST_SMP,
                        "stackend" => SELFTEST_STACKEND,
                        "smmu" => SELFTEST_SMMU,
                        "stackguard" => SELFTEST_STACKGUARD,
                        "ports" => SELFTEST_PORTS,
                        "lockrank" => SELFTEST_LOCKRANK,
                        "deadlock" => SELFTEST_DEADLOCK,
                        "mem" => SELFTEST_MEM,
                        "diagbusy" => SELFTEST_DIAGBUSY,
                        "diagabort" => SELFTEST_DIAGABORT,
                        "fbpanic" if cfg!(debug_assertions) => SELFTEST_FBPANIC,
                        "none" | "" => 0,
                        other => {
                            kprintln!("Предупреждение: неизвестная самопроверка «{other}»");
                            0
                        }
                    };
                }
            }
            "aid.init" if value == "service" => flags |= SERVICE,
            "aid.profile" => crate::profile::early(value == "1"),
            "aid.cpumap" if value == "off" && cfg!(debug_assertions) => flags |= CPUMAP_OFF,
            "aid.bsp_test" if value == "last" && cfg!(debug_assertions) => flags |= BSP_LAST,
            "aid.pmu" if value == "off" => flags |= PMU_OFF,
            "aid.zva" if value == "off" => disabled |= ZVA_OFF,
            "aid.ecv" if value == "off" => disabled |= ECV_OFF,
            "aid.halt" if value == "1" => flags |= HALT,
            "aid.halt" => flags &= !HALT,
            "aid.smmu" if value == "off" => flags |= SMMU_OFF,
            "aid.smmu" => flags &= !SMMU_OFF,
            "aid.coherent" if value == "off" => flags |= COHERENT_OFF,
            "aid.coherent" => flags &= !COHERENT_OFF,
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
            "aid.pci_rid_mask" if cfg!(debug_assertions) => {
                let hex = value.trim_start_matches("0x");
                match u32::from_str_radix(hex, 16) {
                    Ok(mask) => PCI_RID_MASK.store(mask, Ordering::Relaxed),
                    Err(_) => kprintln!("Предупреждение: маска RID «{value}» не шестнадцатеричная"),
                }
            }
            "aid.spi_alias" if cfg!(debug_assertions) => match value.parse::<u32>() {
                Ok(k) => SPI_ALIAS.store(k, Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: aid.spi_alias «{value}» — не номер устройства"),
            },
            "aid.smp_delay" if cfg!(debug_assertions) => match value.parse::<u32>() {
                Ok(i) => SMP_DELAY.store(i, Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: aid.smp_delay «{value}» — не номер ЦП-ядра"),
            },
            #[cfg(debug_assertions)]
            "aid.terminate_test" if value == "wait" => WAIT_HANDOFF.store(1, Ordering::Relaxed),
            #[cfg(debug_assertions)]
            "aid.ring_race" if value == "1" => RING_RACE.store(1, Ordering::Relaxed),
            #[cfg(debug_assertions)]
            "aid.edge_late" if value == "1" => EDGE_LATE.store(1, Ordering::Relaxed),
            #[cfg(debug_assertions)]
            "aid.level_late" if value == "1" => LEVEL_LATE.store(1, Ordering::Relaxed),
            #[cfg(debug_assertions)]
            "aid.spawn_pause" => match value.parse::<u32>() {
                Ok(us) => SPAWN_PAUSE_US.store(us.min(20_000), Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: aid.spawn_pause «{value}» — не число микросекунд"),
            },
            "aid.exit_pause" if cfg!(debug_assertions) => match value.parse::<u32>() {
                Ok(us) => EXIT_PAUSE_US.store(us.min(1_000_000), Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: aid.exit_pause «{value}» — не число микросекунд"),
            },
            "aid.qr" => QR_LOG.store(u32::from(value == "1"), Ordering::Relaxed),
            "aid.dump" => {
                let mut mask = 0u32;
                for name in value.split(',') {
                    mask |= match name {
                        "all" => aid_abi::diag::ALL as u32,
                        "off" | "none" | "" => 0,
                        "objs" => aid_abi::diag::bit(aid_abi::diag::OBJ) as u32,
                        other => match aid_diag::section::by_name(other) {
                            Some(s) => aid_abi::diag::bit(s.kind) as u32,
                            None => {
                                kprintln!("Предупреждение: неизвестный раздел сводки «{other}»");
                                0
                            }
                        },
                    };
                }
                DUMP.store(DUMP_SET | mask, Ordering::Relaxed);
            }
            "aid.wdog" if value == "off" => WDOG_S.store(WDOG_OFF, Ordering::Relaxed),
            "aid.wdog" => match value.parse::<u32>() {
                Ok(s) if s > 0 => WDOG_S.store(s.min(WDOG_MAX_S), Ordering::Relaxed),
                _ => kprintln!("Предупреждение: aid.wdog «{value}» — не число секунд (1 и больше) и не off"),
            },
            "aid.klog" => match value.parse::<u32>() {
                Ok(k) => KLOG_KIB.store(k, Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: aid.klog «{value}» — не число КиБ"),
            },
            "aid.pause" => match value.parse::<u32>() {
                Ok(s) => PAUSE_S.store(s.min(PAUSE_MAX_S), Ordering::Relaxed),
                Err(_) => kprintln!("Предупреждение: пауза «{value}» — не число секунд"),
            },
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
    DISABLED.store(disabled, Ordering::Relaxed);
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

pub fn zva_off() -> bool {
    DISABLED.load(Ordering::Relaxed) & ZVA_OFF != 0
}

pub fn ecv_off() -> bool {
    DISABLED.load(Ordering::Relaxed) & ECV_OFF != 0
}

/// `aid.coherent=off`: DMA устройств (и обход таблиц SMMU) — как на некогерентной платформе:
/// ядро его не разрешает (ADR 041). Только ужесточает — годится и для release.
pub fn coherent_off() -> bool {
    FLAGS.load(Ordering::Relaxed) & COHERENT_OFF != 0
}

/// `aid.pci_rid_mask` (отладочное ядро): маска RID поверх масок карт RID из DT.
pub fn pci_rid_mask() -> Option<u32> {
    Some(PCI_RID_MASK.load(Ordering::Relaxed)).filter(|&m| m != 0)
}

/// `aid.spi_alias=<k>` (отладочное ядро): номер устройства, которому дать SPI предыдущего —
/// совпадение линий, как в DT с двумя узлами на одном SPI (AUD2-01).
pub fn spi_alias() -> Option<usize> {
    Some(SPI_ALIAS.load(Ordering::Relaxed) as usize).filter(|&k| k != 0)
}

/// `aid.exit_pause=<мкс>` (отладочное ядро): пауза разбора процесса после `publish_dead`.
pub fn exit_pause_us() -> u32 {
    EXIT_PAUSE_US.load(Ordering::Relaxed)
}

#[cfg(debug_assertions)]
pub fn spawn_pause_us() -> Option<u32> {
    let us = SPAWN_PAUSE_US.load(Ordering::Relaxed);
    (us != 0).then_some(us)
}

#[cfg(debug_assertions)]
pub fn ring_race() -> bool {
    RING_RACE.load(Ordering::Relaxed) != 0
}

/// Один раз проверить путь отложенного подтверждения маски SPI.
#[cfg(debug_assertions)]
pub fn take_spi_late(edge: bool) -> bool {
    let flag = if edge { &EDGE_LATE } else { &LEVEL_LATE };
    flag.load(Ordering::Relaxed) != 0 && flag.swap(0, Ordering::Relaxed) != 0
}

/// Заказать один возврат токена с другого ЦП (только стенд).
#[cfg(debug_assertions)]
pub fn take_wait_handoff() -> bool {
    WAIT_HANDOFF.load(Ordering::Relaxed) != 0 && WAIT_HANDOFF.swap(0, Ordering::Relaxed) != 0
}

/// `aid.smp_delay=<i>` (отладочное ядро): ЦП-ядро, которому опоздать со входом.
pub fn smp_delay() -> Option<usize> {
    Some(SMP_DELAY.load(Ordering::Relaxed) as usize).filter(|&i| i != 0)
}

/// `aid.pause=<с>`: сколько секунд держать последний экран перед перезагрузкой или
/// выключением (на плате без UART журнал виден только на экране).
pub fn end_pause_s() -> u32 {
    PAUSE_S.load(Ordering::Relaxed)
}

/// `aid.dump=sys,cpu,mem,obj,proc,thread,pool,irq,dev|all|off`: маска разделов аварийной сводки
/// (`aid_abi::diag`); по умолчанию — все.
pub fn dump_mask() -> u64 {
    let d = DUMP.load(Ordering::Relaxed);
    if d & DUMP_SET == 0 {
        aid_abi::diag::ALL
    } else {
        u64::from(d & !DUMP_SET)
    }
}

/// `aid.klog=<КиБ>`: байт кольца журнала ядра — степень двойки в пределах 16 КиБ … 16 МиБ
/// (иное значение — вниз до степени двойки, в пределы; по умолчанию 256 КиБ).
pub fn klog_bytes() -> usize {
    let k = match KLOG_KIB.load(Ordering::Relaxed) {
        0 => KLOG_DEFAULT_KIB,
        k => k.clamp(KLOG_MIN_KIB, KLOG_MAX_KIB),
    };
    (1usize << k.ilog2()) << 10
}

/// Срок сторожа пользовательской среды, с: только в режиме службы, `aid.wdog=<с>` (по умолчанию
/// 60); `aid.wdog=off` и режим проверок — `None`.
pub fn user_watchdog_s() -> Option<u32> {
    if !service_mode() {
        return None;
    }
    match WDOG_S.load(Ordering::Relaxed) {
        WDOG_OFF => None,
        0 => Some(WDOG_DEFAULT_S),
        s => Some(s),
    }
}

/// `aid.qr=1`: показать журнал QR-кодами в конце работы.
pub fn qr_log() -> bool {
    QR_LOG.load(Ordering::Relaxed) != 0
}

/// Только в отладочном ядре проверяем иную нумерацию из прошивки.
pub fn bsp_last() -> bool {
    cfg!(debug_assertions) && FLAGS.load(Ordering::Relaxed) & BSP_LAST != 0
}

/// `aid.cpumap=off`: топология — по MPIDR, без `cpu-map`.
pub fn cpumap_off() -> bool {
    FLAGS.load(Ordering::Relaxed) & CPUMAP_OFF != 0
}

/// `aid.pmu=off`: PMU не трогать (ADR 052).
pub fn pmu_off() -> bool {
    FLAGS.load(Ordering::Relaxed) & PMU_OFF != 0
}

/// `aid.init=service`: система работает, пока её не выключат (веха M-b).
pub fn service_mode() -> bool {
    FLAGS.load(Ordering::Relaxed) & SERVICE != 0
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
