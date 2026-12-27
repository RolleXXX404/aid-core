// SPDX-License-Identifier: Apache-2.0
//! Паника и аварийный отчёт (раздел 18.6): сообщение, бэктрейс, выключение.

use core::panic::PanicInfo;
use core::ptr::read_volatile;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aid_hwgraph::Mpidr;

use crate::arch::exception::{self, Vector};
use crate::arch::{self, TrapFrame, psci};
use crate::console::Quoted;
use crate::{bootargs, kprintln};

/// ЦП-ядро, печатающее отчёт о панике: MPIDR + 1, 0 — паники нет.
static PANIC_CORE: AtomicU64 = AtomicU64::new(0);

const MAX_FRAMES: usize = 32;

/// Аварийная сводка идёт на завершающем ЦП-ядре (ADR 060): паника внутри неё — не круг паник,
/// а брошенная сводка (`Entered::DumpAborted`). `DUMPED` — сводка уже была (или брошена).
static DUMPING: AtomicBool = AtomicBool::new(false);
static DUMPED: AtomicBool = AtomicBool::new(false);
/// Сколько ждать ответа остальных ЦП-ядер на «стоп» перед сводкой, мс.
const STOP_WAIT_MS: u64 = 100;

/// Как вошли в панику.
enum Entered {
    /// Первая паника: отчёт — этого ЦП-ядра.
    First,
    /// Паника внутри аварийной сводки: сводка брошена, отчёт идёт дальше — хвост самописца,
    /// итог, QR.
    DumpAborted,
}

/// Вход в панику. До MMU — без RMW-атомиков (память Device, работает одно ЦП-ядро), после —
/// CAS: две паники разом не печатают обе. Отчёт печатает одно ЦП-ядро; остальные получают
/// «стоп» (ADR 060), а запаниковавшее следом — останавливается, чтобы не оборвать его отчёт.
/// Паника внутри паники на том же ЦП-ядре: в аварийной сводке — сводка брошена, отчёт
/// продолжается; иначе (упала сама печать) — ничего не печатать, но журнал на томе загрузки
/// сохранить — итог и тёплая перезагрузка (иначе плата висела бы без журнала).
fn enter() -> Entered {
    arch::irq_disable();
    let me = (arch::mpidr() & Mpidr::AFF_MASK) + 1;
    const SAVING: u64 = 1 << 63;
    let mmu = crate::console::lock_enabled();
    let prev = if mmu {
        match PANIC_CORE.compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => 0,
            Err(p) => p,
        }
    } else {
        let p = PANIC_CORE.load(Ordering::Relaxed);
        if p == 0 {
            PANIC_CORE.store(me, Ordering::Relaxed);
        }
        p
    };
    match prev {
        0 => {
            // Отчёт о панике — только с этого ЦП-ядра: вывод других его не перемешает.
            crate::console::freeze();
            crate::watchdog::end_boot();
            // Остальные — стоп: сводка снимает неподвижную систему (до MMU других ЦП-ядер нет).
            if mmu {
                crate::ipi::stop_others();
            }
            Entered::First
        }
        core if core == me && DUMPING.load(Ordering::Relaxed) => {
            DUMPING.store(false, Ordering::Relaxed);
            Entered::DumpAborted
        }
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

/// Аварийная сводка (ADR 060): разделы `aid.dump` строками `@aid:diag` — один раз, после MMU,
/// когда остальные ЦП-ядра ответили на «стоп» (или вышел срок).
fn crash_summary(reason: &str) {
    if !crate::console::lock_enabled() || DUMPED.load(Ordering::Relaxed) {
        return;
    }
    DUMPED.store(true, Ordering::Relaxed);
    if crate::ipi::stop_sent() {
        crate::ipi::wait_stopped(STOP_WAIT_MS);
    }
    DUMPING.store(true, Ordering::Relaxed);
    crate::diag::dump(reason);
    DUMPING.store(false, Ordering::Relaxed);
}

/// Паника в аварийной сводке: строка о брошенной сводке, затем обычный конец отчёта.
fn dump_aborted(msg: core::fmt::Arguments<'_>) -> ! {
    kprintln!("@aid:diag event=abort msg={}", Quoted(msg));
    finish(End::Panic)
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    if let Entered::DumpAborted = enter() {
        dump_aborted(format_args!("{}", info.message()));
    }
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
    finish(End::Panic)
}

/// Сообщение о переполнении стека ядра (его ждёт кейс матрицы `stack-guard`).
pub const STACK_OVERFLOW: &str = "стек ядра переполнен: указатель стека в защитной странице";

/// Переполнение стека ЦП-ядра (вход исключения, ADR 039) — уже на запасном стеке. Первый
/// кадр бэктрейса — сбойная инструкция, дальше — цепочка кадров прерванного кода.
pub fn stack_overflow(sp: u64, elr: u64, far: u64, fp: u64) -> ! {
    if let Entered::DumpAborted = enter() {
        dump_aborted(format_args!("{STACK_OVERFLOW}"));
    }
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
    finish(End::Panic)
}

/// Необработанное исключение: расшифровка ESR, бэктрейс сквозь исключение.
pub fn exception(frame: &TrapFrame, vector: Vector) -> ! {
    if let Entered::DumpAborted = enter() {
        dump_aborted(format_args!("исключение {} ({})", vector.class(), vector.source()));
    }
    let ec = (frame.esr >> 26) & 0x3f;
    if vector.index & 3 == 3 {
        // При отложенной ошибке ELR отмечает место доставки, а FAR
        // не содержит достоверного адреса операции. Адрес EL0 нельзя
        // символизировать как инструкцию ядра.
        kprintln!(
            "Аппаратная ошибка SError при исполнении в {}. Источник не установлен. ESR {:#x}, ELR {:#x}, SPSR {:#x}",
            vector.source(), frame.esr, frame.elr, frame.spsr
        );
        kprintln!(
            "@aid:exception el={} vector={} class=SError ec={ec:#x} esr={:#x} interrupted_pc={:#x} origin=unknown",
            vector.el, vector.index, frame.esr, frame.elr
        );
        backtrace(arch::frame_pointer());
        finish(End::Panic);
    }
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
    finish(End::Panic)
}

/// Пауза перед концом работы (`aid.pause`): на плате без UART последний экран журнала успевают
/// прочесть и сфотографировать. Прерывания маскируются — ожидание по счётчику.
fn end_pause(what: &str) {
    let s = bootargs::end_pause_s();
    if s == 0 {
        return;
    }
    kprintln!("aid.pause: {what} через {s} с");
    wait_s(u64::from(s));
}

fn wait_s(s: u64) {
    arch::irq_disable();
    let ticks = arch::counter_freq().saturating_mul(s);
    let until = arch::counter().saturating_add(ticks);
    while arch::counter() < until {
        core::hint::spin_loop();
    }
}

/// Сколько держать на экране отказ `SYSTEM_RESET2` перед холодным сбросом (при `aid.pause`).
const RESET2_FAIL_HOLD_S: u64 = 10;

/// Тёплая перезагрузка с отчётом — что вызвано и что вернулось (ADR 048): объявленный
/// `SYSTEM_RESET2` ещё не значит, что сброс тёплый, а вернувшийся вызов — что сброса не было.
/// Возвращается только при отказе обоих вызовов.
fn reset_reported_warm() {
    if psci::has_reset2() {
        kprintln!("@aid:reset call=SYSTEM_RESET2");
        let ret = psci::system_reset2_warm();
        kprintln!("@aid:reset call=SYSTEM_RESET2 ret={ret} name={}", psci::error_name(ret));
        // Дальше — холодный сброс: строку отказа успеть снять.
        if bootargs::end_pause_s() != 0 {
            wait_s(RESET2_FAIL_HOLD_S);
        }
    }
    reset_reported_cold();
}

/// Холодная перезагрузка (`SYSTEM_RESET`) с отчётом. Возвращается только при отказе.
fn reset_reported_cold() {
    kprintln!("@aid:reset call=SYSTEM_RESET");
    let ret = psci::system_reset();
    kprintln!("@aid:reset call=SYSTEM_RESET ret={ret} name={}", psci::error_name(ret));
}

/// Занять страж конца работы для штатного конца (итог init, `POWER`, сторож журнала; после
/// MMU — RMW разрешены). Занят — другое ЦП-ядро уже завершает работу (паника, сторож, итог):
/// `false`, второго итога не будет.
fn claim_end() -> bool {
    arch::irq_disable();
    let me = (arch::mpidr() & Mpidr::AFF_MASK) + 1;
    PANIC_CORE
        .compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
}

/// Итог init — штатный конец работы через страж (паника другого ЦП-ядра в это время печатает
/// свой итог, а этот останавливается).
pub fn finish_init(code: i64) -> ! {
    if !claim_end() {
        arch::halt();
    }
    // Сводка конца работы (ADR 060) — после `@aid:time`, до `@aid:done`.
    crate::console::freeze();
    crash_summary("exit");
    finish(if code == 0 {
        End::Done
    } else {
        End::Failed(code)
    })
}

/// Сторож журнала (`aid.log=esp`): ядро не дошло до итога за `after_s` секунд — тёплая
/// перезагрузка, журнал сохранит `aid-boot`. Конец работы уже идёт (итог в паузе `aid.pause`,
/// паника) — ничего не делать.
pub fn watchdog_end(after_s: u64) {
    if !claim_end() {
        return;
    }
    crate::console::freeze();
    crate::ipi::stop_others();
    kprintln!("@aid:watchdog reason=memlog after_s={after_s}");
    kprintln!("Сторож журнала: ядро не дошло до итога — тёплая перезагрузка.");
    // Сводка и хвост самописца (ADR 060): что делало ядро, пока не дошло до итога.
    crash_summary("watchdog");
    crate::trace::dump_tail(crate::percore::current_index());
    kprintln!("@aid:done status=watchdog");
    crate::qrlog::show();
    end_pause("перезагрузка");
    crate::console::memlog_finish(aid_bootinfo::memlog::STATE_RUNNING);
    reset_reported_warm();
    arch::halt()
}

/// Сторож пользовательской среды (ADR 060): init не гладил его `after_s` секунд (последний раз —
/// `since_ms` назад). Конец работы уже идёт — ничего. Иначе — `@aid:watchdog reason=user`, сводка,
/// хвост самописца, итог, QR и тёплая перезагрузка: журнал в ОЗУ — с меткой `STATE_REBOOT`
/// (`aid-boot` сохранит его и загрузит систему снова), без журнала — холодный сброс.
pub fn user_watchdog_end(after_s: u64, since_ms: u64) {
    if !claim_end() {
        return;
    }
    crate::console::freeze();
    crate::ipi::stop_others();
    kprintln!("@aid:watchdog reason=user after_s={after_s} since_pet_ms={since_ms}");
    kprintln!("Сторож среды: init не отвечал {since_ms} мс (срок {after_s} с) — тёплая перезагрузка.");
    crash_summary("watchdog");
    crate::trace::dump_tail(crate::percore::current_index());
    kprintln!("@aid:done status=watchdog");
    crate::qrlog::show();
    end_pause("перезагрузка");
    if crate::console::memlog_active() {
        crate::console::memlog_finish(aid_bootinfo::memlog::STATE_REBOOT);
        reset_reported_warm();
    } else {
        reset_reported_cold();
    }
    arch::halt()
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
    if !claim_end() {
        arch::halt();
    }
    crate::console::freeze();
    let op = if reboot { "reboot" } else { "off" };
    crate::sched::metrics::report();
    crate::irq::report_spi();
    crate::timer::print_capacity();
    crate::trace::print_stats();
    kprintln!("@aid:power op={op} pid={pid}");
    if !reboot {
        finish(End::Done);
    }
    kprintln!("@aid:done status=ok");
    crate::qrlog::show();
    end_pause("перезагрузка");
    if crate::console::memlog_active() {
        kprintln!("Журнал — в ОЗУ: тёплая перезагрузка, aid-boot сохранит его и загрузит систему.");
        crate::console::memlog_finish(aid_bootinfo::memlog::STATE_REBOOT);
        reset_reported_warm();
    } else {
        reset_reported_cold();
    }
    arch::halt()
}

#[derive(Clone, Copy)]
enum End {
    Done,
    Failed(i64),
    Panic,
}

/// Итог загрузки и выключение машины (если не задан `aid.halt=1`). С буфером журнала
/// (`aid.log=esp`) — тёплая перезагрузка вместо выключения: журнал переживёт её в ОЗУ, а
/// `aid-boot` при следующем запуске сохранит его в файл и выключит машину сам. Вызывающий уже
/// занял страж конца работы (`enter`, `claim_end`); консоль отдаётся этому ЦП-ядру — вывод
/// других не затрёт последний экран и конец журнала.
fn finish(end: End) -> ! {
    arch::irq_disable();
    crate::console::freeze();
    // Сводка (ADR 060) и хвост самописца (18.2): что делали ЦП-ядра перед паникой — и в журнал
    // на плате (QR).
    use aid_bootinfo::memlog::{STATE_DONE, STATE_FAILED, STATE_PANIC};
    let state = match end {
        End::Done => {
            kprintln!("@aid:done status=ok");
            STATE_DONE
        }
        End::Failed(code) => {
            kprintln!("Проверки init завершились с ошибкой, код {code}");
            kprintln!("@aid:done status=init-failed code={code}");
            STATE_FAILED
        }
        End::Panic => {
            crash_summary("panic");
            crate::trace::dump_tail(crate::percore::current_index());
            kprintln!("@aid:done status=panic");
            STATE_PANIC
        }
    };
    let log = crate::console::memlog_active();
    if bootargs::halt_after_boot() {
        kprintln!("aid.halt=1: ЦП-ядро остановлено, машина не выключается.");
        arch::halt();
    }
    crate::qrlog::show();
    end_pause(if log { "перезагрузка" } else { "выключение" });
    if log {
        kprintln!("Журнал — в ОЗУ: тёплая перезагрузка, aid-boot сохранит его в \\AID\\LOG.TXT.");
        crate::console::memlog_finish(state);
        reset_reported_warm();
    }
    let ret = psci::system_off();
    kprintln!("PSCI SYSTEM_OFF не сработал: {}", psci::error_name(ret));
    arch::halt()
}
