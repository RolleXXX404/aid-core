//! Паника и аварийный отчёт (раздел 18.6): сообщение, бэктрейс, выключение.

use core::panic::PanicInfo;
use core::ptr::read_volatile;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_hwgraph::Mpidr;

use crate::arch::exception::{self, Vector};
use crate::arch::{self, TrapFrame, psci};
use crate::console::Quoted;
use crate::{bootargs, kprintln};

/// ЦП-ядро, печатающее отчёт о панике: MPIDR + 1, 0 — паники нет.
static PANIC_CORE: AtomicU64 = AtomicU64::new(0);

const MAX_FRAMES: usize = 32;

/// Вход в панику. Без RMW-атомиков: до MMU память — Device. Отчёт печатает одно ЦП-ядро;
/// другое, запаниковавшее следом, останавливается, чтобы не оборвать его отчёт. Паника внутри
/// паники на том же ЦП-ядре (отчёт сломан — например, упала сама печать): ничего не печатать,
/// но журнал на томе загрузки сохранить — итог и тёплая перезагрузка (иначе плата висела бы
/// без журнала).
fn enter() {
    arch::irq_disable();
    let me = (arch::mpidr() & Mpidr::AFF_MASK) + 1;
    const SAVING: u64 = 1 << 63;
    match PANIC_CORE.load(Ordering::Relaxed) {
        0 => PANIC_CORE.store(me, Ordering::Relaxed),
        core if core == me && !bootargs::halt_after_boot() => {
            // Упал и сам итог журнала (метка `SAVING`) — сброс без журнала, а не круг паник.
            PANIC_CORE.store(me | SAVING, Ordering::Relaxed);
            if crate::console::memlog_active() {
                crate::console::memlog_finish(aid_bootinfo::memlog::STATE_PANIC);
            }
            let _ = psci::system_reset_warm();
            arch::halt();
        }
        core if core == me | SAVING => {
            let _ = psci::system_reset_warm();
            arch::halt();
        }
        _ => arch::halt(),
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    enter();
    let core = arch::mpidr() & Mpidr::AFF_MASK;
    kprintln!();
    kprintln!("!!! ПАНИКА ядра на ЦП-ядре {core:#x}: {}", info.message());
    match info.location() {
        Some(loc) => {
            kprintln!("    место: {}:{}:{}", loc.file(), loc.line(), loc.column());
            kprintln!(
                "@aid:panic core={core:#x} file={} line={} msg={}",
                Quoted(loc.file()),
                loc.line(),
                Quoted(info.message())
            );
        }
        None => kprintln!("@aid:panic core={core:#x} msg={}", Quoted(info.message())),
    }
    backtrace(arch::frame_pointer());
    finish(false)
}

/// Сообщение о переполнении стека ядра (его ждёт кейс матрицы `stack-guard`).
pub const STACK_OVERFLOW: &str = "стек ядра переполнен: указатель стека в защитной странице";

/// Переполнение стека ЦП-ядра (вход исключения, ADR 039) — уже на запасном стеке. Первый
/// кадр бэктрейса — сбойная инструкция, дальше — цепочка кадров прерванного кода.
pub fn stack_overflow(sp: u64, elr: u64, far: u64, fp: u64) -> ! {
    enter();
    let core = arch::mpidr() & Mpidr::AFF_MASK;
    kprintln!();
    kprintln!("!!! ПАНИКА ядра на ЦП-ядре {core:#x}: {STACK_OVERFLOW}");
    kprintln!(
        "    SP {sp:#x}, ELR {elr:#x} (в ELF {:#x}), FAR {far:#x}",
        arch::link_address(elr)
    );
    kprintln!("@aid:panic core={core:#x} msg={}", Quoted(STACK_OVERFLOW));
    kprintln!("    стек вызовов (символы показывает aidctl):");
    kprintln!("@aid:bt n=0 pc={:#x}", arch::link_address(elr));
    walk(fp as usize, 1);
    finish(false)
}

/// Необработанное исключение: расшифровка ESR, бэктрейс сквозь исключение.
pub fn exception(frame: &TrapFrame, vector: Vector) -> ! {
    enter();
    let ec = (frame.esr >> 26) & 0x3f;
    let elr = arch::link_address(frame.elr);
    kprintln!();
    kprintln!(
        "!!! Необработанное исключение: {} ({}), EL{}",
        vector.class(),
        vector.source(),
        vector.el
    );
    kprintln!(
        "    причина: {} (EC {ec:#04x}), ESR {:#010x}",
        exception::ec_name(ec),
        frame.esr
    );
    if matches!(ec, 0x20 | 0x21 | 0x24 | 0x25) {
        let fsc = frame.esr & 0x3f;
        let access = if ec < 0x24 {
            "исполнение"
        } else if frame.esr & (1 << 6) != 0 {
            "запись"
        } else {
            "чтение"
        };
        kprintln!(
            "    {}, уровень {}, {access}, FAR {:#x}",
            exception::fault_status(fsc),
            fsc & 3,
            frame.far
        );
    }
    kprintln!(
        "    ELR {:#x} (в ELF {elr:#x}), SPSR {:#x}",
        frame.elr,
        frame.spsr
    );
    kprintln!(
        "@aid:exception el={} vector={} class={} ec={ec:#x} esr={:#x} elr={elr:#x} far={:#x}",
        vector.el,
        vector.index,
        Quoted(vector.class()),
        frame.esr,
        frame.far
    );
    backtrace((&raw const frame.fp_rec) as usize);
    finish(false)
}

/// Бэктрейс по цепочке записей кадров (x29). Адреса — адреса связывания ELF:
/// `aidctl` символизирует их (адрес возврата − 4 = инструкция вызова).
fn backtrace(fp: usize) {
    kprintln!("    стек вызовов (символы показывает aidctl):");
    walk(fp, 0);
}

/// Цепочка кадров с `fp` по стеку ЦП-ядра; номера — с `first`.
fn walk(mut fp: usize, first: usize) {
    let (lo, hi) = crate::percore::current()
        .and_then(|c| c.stack())
        .unwrap_or_else(arch::boot_stack);
    for n in first..first + MAX_FRAMES {
        if !fp.is_multiple_of(16) || fp < lo || fp > hi.saturating_sub(16) {
            break;
        }
        // SAFETY: fp выровнен и лежит внутри загрузочного стека.
        let (next, ret) = unsafe {
            (
                read_volatile(fp as *const usize),
                read_volatile((fp + 8) as *const usize),
            )
        };
        if ret == 0 {
            break;
        }
        kprintln!("@aid:bt n={n} pc={:#x}", arch::link_address(ret as u64));
        if next <= fp {
            break;
        }
        fp = next;
    }
}

/// Конец работы по просьбе программы (`POWER`, ADR 047): выключение или перезагрузка. Страж —
/// тот же, что у паники: если другое ЦП-ядро уже печатает отчёт о панике (и свой итог), это
/// останавливается, а не печатает второй `@aid:done`. Выключение — как обычный конец работы
/// (`finish`). Перезагрузка с журналом на томе загрузки — тёплая, с меткой `STATE_REBOOT`:
/// `aid-boot` сохранит журнал и загрузит систему снова; без журнала — холодная PSCI.
/// `aid.halt=1` на перезагрузку не действует: её попросил человек, это не конец прогона.
pub fn power(reboot: bool, pid: u32) -> ! {
    arch::irq_disable();
    let me = (arch::mpidr() & Mpidr::AFF_MASK) + 1;
    // После MMU (вызов из EL0) RMW-атомики разрешены.
    if PANIC_CORE
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        arch::halt();
    }
    let op = if reboot { "reboot" } else { "off" };
    kprintln!("@aid:power op={op} pid={pid}");
    if !reboot {
        finish(true);
    }
    kprintln!("@aid:done status=ok");
    if crate::console::memlog_active() {
        kprintln!("Журнал — в ОЗУ: тёплая перезагрузка, aid-boot сохранит его и загрузит систему.");
        crate::console::memlog_finish(aid_bootinfo::memlog::STATE_REBOOT);
        let ret = psci::system_reset_warm();
        kprintln!("PSCI SYSTEM_RESET не сработал: {}", psci::error_name(ret));
    }
    let ret = psci::system_reset();
    kprintln!("PSCI SYSTEM_RESET не сработал: {}", psci::error_name(ret));
    arch::halt()
}

/// Итог загрузки и выключение машины (если не задан `aid.halt=1`). С буфером журнала
/// (`aid.log=esp`) — тёплая перезагрузка вместо выключения: журнал переживёт её в ОЗУ, а
/// `aid-boot` при следующем запуске сохранит его в файл и выключит машину сам.
pub fn finish(ok: bool) -> ! {
    kprintln!("@aid:done status={}", if ok { "ok" } else { "panic" });
    let log = crate::console::memlog_active();
    if bootargs::halt_after_boot() {
        kprintln!("aid.halt=1: ЦП-ядро остановлено, машина не выключается.");
        arch::halt();
    }
    if log {
        kprintln!("Журнал — в ОЗУ: тёплая перезагрузка, aid-boot сохранит его в \\AID\\LOG.TXT.");
        use aid_bootinfo::memlog::{STATE_DONE, STATE_PANIC};
        crate::console::memlog_finish(if ok { STATE_DONE } else { STATE_PANIC });
        let ret = psci::system_reset_warm();
        kprintln!("PSCI SYSTEM_RESET не сработал: {}", psci::error_name(ret));
    }
    let ret = psci::system_off();
    kprintln!("PSCI SYSTEM_OFF не сработал: {}", psci::error_name(ret));
    arch::halt()
}
