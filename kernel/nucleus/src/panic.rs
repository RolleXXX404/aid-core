//! Паника и аварийный отчёт (раздел 18.6): сообщение, бэктрейс, выключение.

use core::panic::PanicInfo;
use core::ptr::read_volatile;
use core::sync::atomic::{AtomicBool, Ordering};

use aid_hwgraph::Mpidr;

use crate::arch::exception::{self, Vector};
use crate::arch::{self, TrapFrame, psci};
use crate::console::Quoted;
use crate::{bootargs, kprintln};

static PANICKING: AtomicBool = AtomicBool::new(false);

const MAX_FRAMES: usize = 32;

/// Паника внутри паники — сразу стоп. Без RMW-атомиков: в M0 MMU выключен,
/// а паникует только загрузочное ЦП-ядро.
fn enter() {
    if PANICKING.load(Ordering::Relaxed) {
        arch::halt();
    }
    PANICKING.store(true, Ordering::Relaxed);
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
fn backtrace(mut fp: usize) {
    let (lo, hi) = crate::percore::current()
        .and_then(|c| c.stack())
        .unwrap_or_else(arch::boot_stack);
    kprintln!("    стек вызовов (символы показывает aidctl):");
    for n in 0..MAX_FRAMES {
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

/// Итог загрузки и выключение машины (если не задан `aid.halt=1`).
pub fn finish(ok: bool) -> ! {
    kprintln!("@aid:done status={}", if ok { "ok" } else { "panic" });
    if bootargs::halt_after_boot() {
        kprintln!("aid.halt=1: ЦП-ядро остановлено, машина не выключается.");
        arch::halt();
    }
    let ret = psci::system_off();
    kprintln!("PSCI SYSTEM_OFF не сработал: {}", psci::error_name(ret));
    arch::halt()
}
