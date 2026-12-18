// SPDX-License-Identifier: Apache-2.0
//! Проверки среза и пополнения бюджета SchedCtx из EL0 (разделы 9.4 и 9.8).

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::{ANY_CORE, sys};
use aid_sys::{call1, exit, ipc, new_handle, ok};

use super::{
    Checks, STOP, WORKERS_MAX, close, configure, now, sleep_ns, spawn_bound, spawn_on,
    spawn_spinner, spinner, thread_code, wait_blocked, wait_dead,
};

const MS: u64 = 1_000_000;
const PERIOD: u64 = 8_000 * MS;
static STARTED: AtomicU32 = AtomicU32::new(0);

pub(super) fn check(t: &mut Checks, clock: u64, proc_h: u64, ctl: u64, home: u64, online: u64) {
    resume(t, clock, proc_h, ctl, home);
    loan(t, clock, proc_h, ctl, home);
    if online > 1 {
        first_peer(t, clock, proc_h, ctl, (home + 1) % online);
    }
}

/// Ждём фактического запуска или исчерпания бюджета. Срок только ограничивает ожидание.
fn wait_until(clock: u64, ready: impl Fn() -> bool) -> bool {
    let start = now(clock);
    while !ready() {
        if now(clock).saturating_sub(start) >= 3_000 * MS {
            return false;
        }
        sleep_ns(clock, MS);
    }
    true
}

fn throttles(sc: u64) -> Option<u64> {
    let info = call1(sys::SCHEDCTX_INFO, sc);
    ok(info).then_some(info[2])
}

fn finished_before_refill(clock: u64, start: u64, threads: [u64; 2]) -> bool {
    wait_dead(clock, &threads)
        && now(clock).saturating_sub(start) < PERIOD
        && threads.iter().all(|&th| thread_code(th) == 0)
}

/// Исчерпавшие бюджет потоки должны возобновиться при перенастройке и при отвязке.
/// Первый на ЦП-ядре init, второй размещён по нагрузке (на SMP проверяется и Update).
fn resume(t: &mut Checks, clock: u64, proc_h: u64, ctl: u64, home: u64) {
    let a = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let b = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let configured = ok(configure(ctl, a, 1024, 3 * MS, 2 * MS, PERIOD, home))
        && ok(configure(ctl, b, 1024, 3 * MS, 2 * MS, PERIOD, ANY_CORE));
    STOP.store(0, Ordering::Release);
    // Периоды начинаются с привязки. Раньше этого снимка ни один из них не начался.
    let start = now(clock);
    let ta = spawn_spinner(proc_h, WORKERS_MAX - 2, a);
    let tb = spawn_spinner(proc_h, WORKERS_MAX - 1, b);
    let exhausted = wait_until(clock, || {
        [a, b].iter().all(|&sc| throttles(sc).is_some_and(|n| n > 0))
    });
    STOP.store(1, Ordering::Release);
    let unlimited = ok(configure(ctl, a, 1024, 3 * MS, 0, 0, home));
    let detached = ok(close(b));
    let done = finished_before_refill(clock, start, [ta, tb]);
    t.check(
        "SchedCtx: снятие лимита и закрытие контекста возвращают потоки до старого пополнения",
        configured && exhausted && unlimited && detached && done,
    );
    for h in [ta, tb, a] {
        close(h);
    }
}

extern "C" fn server(ep: u64) -> ! {
    if ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]).status != 0 {
        exit(1)
    }
    STARTED.store(1, Ordering::Release);
    while STOP.load(Ordering::Acquire) == 0 {
        core::hint::spin_loop();
    }
    exit(u64::from(ipc(sys::IPC_REPLY, 0, 0, 0, [0; 7]).status != 0))
}

extern "C" fn client(ep: u64) -> ! {
    exit(u64::from(ipc(sys::IPC_CALL, ep, 0, 0, [0; 7]).status != 0))
}

/// Бюджет клиента исчерпал сервер. Перенастройка должна дойти до того, кто сейчас
/// исполняет контекст, пока сам клиент ждёт ответа.
fn loan(t: &mut Checks, clock: u64, proc_h: u64, ctl: u64, core: u64) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    STOP.store(0, Ordering::Release);
    STARTED.store(0, Ordering::Release);
    let (srv, own) = spawn_on(proc_h, ctl, 5, server, ep, core);
    let ready = wait_blocked(clock, srv);
    // Сначала сервер должен принять вызов. Под TCG пауза хоста может
    // израсходовать 50 мс ещё у клиента, до первого шага сервера.
    // Начинаем период после передачи контекста: сам клиент уже ждёт
    // ответа, так что исчерпать установленный бюджет может только сервер.
    let (caller, sc) = spawn_on(proc_h, ctl, 6, client, ep, core);
    let borrowed = wait_until(clock, || STARTED.load(Ordering::Acquire) == 1)
        && wait_blocked(clock, caller);
    let start = now(clock);
    let set = ok(configure(ctl, sc, 1024, 3 * MS, 50 * MS, PERIOD, core));
    let exhausted = wait_until(clock, || throttles(sc).is_some_and(|n| n > 0));
    STOP.store(1, Ordering::Release);
    let unlimited = ok(configure(ctl, sc, 1024, 3 * MS, 0, 0, core));
    let done = finished_before_refill(clock, start, [caller, srv]);
    t.check(
        "SchedCtx: сервер принял вызов и исчерпал бюджет ждущего клиента",
        ready && borrowed && set && exhausted,
    );
    t.check(
        "SchedCtx: снятие лимита клиента возобновляет сервер до старого пополнения",
        unlimited && done,
    );
    for h in [caller, srv, sc, own, ep] {
        close(h);
    }
}

extern "C" fn counted_spinner(arg: u64) -> ! {
    STARTED.fetch_add(1, Ordering::Release);
    spinner(arg)
}

/// Изначально таймер стоит только на конец бюджета. Второй поток с более поздним
/// дедлайном должен получить ЦП-ядро по концу среза первого, ещё до исчерпания.
fn first_peer(t: &mut Checks, clock: u64, proc_h: u64, ctl: u64, core: u64) {
    let a = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let b = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let configured = ok(configure(ctl, a, 1024, 50 * MS, 2_000 * MS, 5_000 * MS, core))
        && ok(configure(ctl, b, 1024, 100 * MS, 0, 0, core));
    STOP.store(0, Ordering::Release);
    STARTED.store(0, Ordering::Release);
    let ta = spawn_bound(proc_h, 0, a, counted_spinner, 0);
    let alone = wait_until(clock, || STARTED.load(Ordering::Acquire) == 1);
    let tb = spawn_bound(proc_h, 1, b, counted_spinner, 0);
    let together = wait_until(clock, || STARTED.load(Ordering::Acquire) == 2);
    let before_budget = throttles(a) == Some(0);
    STOP.store(1, Ordering::Release);
    close(a);
    close(b);
    let done = wait_dead(clock, &[ta, tb]);
    t.check(
        "SchedCtx: с появлением соседа срез заканчивается раньше длинного бюджета",
        configured && alone && together && before_budget && done,
    );
    close(ta);
    close(tb);
}
