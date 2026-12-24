// SPDX-License-Identifier: Apache-2.0
//! Обычные вызовы EL0 и реальное прерывание таймера между шагами.
//! Два потока на одном ЦП, поэтому без переключения второй поток не
//! может увидеть занятый регион.
#![forbid(unsafe_code)]
use super::*;
use vm::{STEPS_BASE as BASE, STEPS_LEN as LEN};

const FILL: u64 = vm::PROT_READ | vm::PROT_WRITE | vm::POPULATE;
static STAGE: AtomicU32 = AtomicU32::new(0);
static SEEN: AtomicU32 = AtomicU32::new(0);
static READY: AtomicBool = AtomicBool::new(false);

/// Пустые права никогда не устанавливаются. Занятость проверяется
/// до разбора прав. У полностью готового региона возвращается INVALID_ARGS.
fn busy(target: u64) -> bool {
    failed_with(aspace_protect(target, BASE, LEN, 0), Error::Busy)
}

extern "C" fn observer(target: u64) -> ! {
    READY.store(true, Ordering::Release);
    let clock = CLOCK.load(Ordering::Relaxed);
    let start = now(clock);
    loop {
        let phase = STAGE.load(Ordering::Acquire);
        if phase == u32::MAX {
            exit(0);
        }
        if phase != 0 && busy(target) && phase == STAGE.load(Ordering::Acquire) {
            SEEN.fetch_or(phase, Ordering::Release);
        }
        if now(clock).saturating_sub(start) > 15_000_000_000 {
            exit(1);
        }
        call1(sys::THREAD_YIELD, 0);
    }
}

fn give(target: u64, h: u64, rights: u32) -> u64 {
    let own = new_handle(dup(h, rights | rights::TRANSFER));
    if own == 0 {
        return 0;
    }
    let g = syscall(sys::HANDLE_GIVE, [target, own, aid_abi::seal::GIVE, 0]);
    if !ok(g) {
        close(own);
        return 0;
    }
    g[1]
}

fn cancel(clock: u64, ctl: u64, pkg: u64, main: u64, log: u64) -> (bool, bool) {
    let before = pool_used(pool());
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let child_log = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let sc = new_handle(call1(sys::SCHEDCTX_CREATE, 0));
    let pinned = ok(configure(ctl, sc, 1024, 3_000_000, 0, 0, main));
    let (r, child) = spawn_pooled(
        pkg,
        "echo",
        &[srv as u32, child_log as u32],
        sc,
        0,
        CHILD_LIMIT,
        &CHILD_QUOTA,
        0,
        0,
        true,
    );
    if !ok(r) {
        for h in [srv, child_log, sc, port, ep] {
            close(h);
        }
        return (false, false);
    }
    let (p, th) = (r[1], r[2]);
    let mem = new_handle(syscall(sys::MEMOBJ_CREATE, [child, LEN, 0, 0]));
    let bound = ok(syscall(sys::PORT_BIND, [port, p, 43, 0]));
    // У процесса будет один полностью заполненный регион и один
    // частичный. Последние ссылки на объект уйдут при их снятии.
    let full = ok(aspace_map(p, mem, BASE + LEN, 0, LEN, FILL));
    let self_h = give(p, p, rights::MANAGE);
    let buffer = give(p, mem, rights::READ | rights::WRITE | rights::MAP);
    close(mem);
    let sent = pinned
        && bound
        && full
        && self_h != 0
        && buffer != 0
        && ipc(
            sys::IPC_SEND,
            ep,
            vm::STEPS_LABEL,
            2,
            [self_h, buffer, 0, 0, 0, 0, 0],
        )
        .status
            == 0;
    let start = now(clock);
    let mut during = false;
    while sent && now(clock).saturating_sub(start) < 3_000_000_000 {
        if busy(p) {
            during = true;
            break;
        }
        if call1(sys::PROCESS_INFO, p)[1] == process_state::DEAD {
            break;
        }
        call1(sys::THREAD_YIELD, 0);
    }
    let stopped = ok(syscall(sys::PROCESS_TERMINATE, [p, 43, 0, 0]));
    let dead = wait_dead(clock, &[th]);
    let [st, state, code, threads] = call1(sys::PROCESS_INFO, p);
    let intervened =
        dead && st == 0 && state == process_state::EXITING && code == 43 && threads == 0;
    // На этом ЦП-ядре остался только родитель. Пока он считает в EL0
    // без вызовов, новые шаги разбора инициирует однократный таймер.
    for _ in 0..65536 {
        core::hint::spin_loop();
    }
    let (st, key, signals, count, value) = port_wait(port, 3_000_000_000);
    let event =
        st == 0 && key == 43 && signals & port::TERMINATED != 0 && count == 1 && value == 43;
    // Проверяем PROCESS_INFO сразу после события, до POOL_INFO,
    // который сам ожидает возврата денег за объекты.
    let info = ipc_raw(sys::PROCESS_INFO, p, [0; 7]);
    let empty = info.status == 0 && info.w[..4] == [process_state::DEAD, 43, 0, 0];
    let paid = ipc_raw(sys::POOL_INFO, child, [0; 7]);
    let mut a = [0; 20];
    let mut b = [0; 20];
    let mut c = [0; 20];
    let mut d = [0; 20];
    let mut e = [0; 20];
    write_parts(
        log,
        &[
            "@vm-reclaim state=",
            decimal(state, &mut a),
            " threads=",
            decimal(threads, &mut b),
            " observed=",
            if intervened { "1" } else { "0" },
            " event=",
            if event { "1" } else { "0" },
            " frames=",
            decimal(info.w[3], &mut e),
            " used=",
            decimal(paid.w[1], &mut c),
            " peak=",
            decimal(paid.w[3], &mut d),
        ],
    );
    let status = process_code(clock, p, th);
    for h in [th, p, sc, child, port, ep] {
        close(h);
    }
    (
        during && stopped && status == Some(43) && pool_used(pool()) == before,
        intervened && event && empty && paid.status == 0 && paid.w[1] == 0 && paid.w[3] >= LEN,
    )
}

pub(super) fn check(
    t: &mut Checks,
    log: u64,
    clock: u64,
    proc_h: u64,
    ctl: u64,
    pkg: u64,
    main: u64,
) {
    let before = pool_used(pool());
    let mem = new_handle(memobj(LEN));
    let (th, sc) = spawn_on(proc_h, ctl, 6, observer, proc_h, main);
    let at = now(clock);
    while !READY.load(Ordering::Acquire) && now(clock).saturating_sub(at) < 3_000_000_000 {
        call1(sys::THREAD_YIELD, 0);
    }
    let home = ipc_raw(sys::THREAD_INFO, th, [0; 7]).w[3];
    let baseline = aspace_frames(proc_h);
    let mut passed = mem != 0 && READY.load(Ordering::Acquire) && home == main;
    STAGE.store(1, Ordering::Release);
    let mapped = ok(aspace_map(proc_h, mem, BASE, 0, LEN, FILL));
    STAGE.store(0, Ordering::Release);
    passed &= mapped;
    if mapped {
        poke(BASE, 0, 0x4149);
        poke(BASE + LEN - 8, 0, 0x4400);
        STAGE.store(2, Ordering::Release);
        passed &= ok(aspace_protect(proc_h, BASE, LEN, vm::PROT_READ));
        STAGE.store(0, Ordering::Release);
        passed &= peek(BASE, 0) == 0x4149 && peek(BASE + LEN - 8, 0) == 0x4400;
        STAGE.store(4, Ordering::Release);
        passed &= ok(aspace_unmap(proc_h, BASE, LEN));
        STAGE.store(0, Ordering::Release);
    }
    passed &= aspace_frames(proc_h) == baseline;
    // Последняя единица без фиксации. После отказа должны исчезнуть
    // все более ранние PTE и ставшие пустыми таблицы.
    let dec = ok(syscall(
        sys::MEMOBJ_DECOMMIT,
        [mem, LEN - vm::ALIGN, vm::ALIGN, 0],
    ));
    STAGE.store(8, Ordering::Release);
    let rollback = dec
        && failed_with(aspace_map(proc_h, mem, BASE, 0, LEN, FILL), Error::BadState)
        && failed_with(aspace_unmap(proc_h, BASE, LEN), Error::NotFound)
        && aspace_frames(proc_h) == baseline;
    STAGE.store(u32::MAX, Ordering::Release);
    let ended = wait_dead(clock, &[th]) && thread_code(th) == 0;
    let seen = SEEN.load(Ordering::Acquire);
    for h in [sc, th, mem] {
        close(h);
    }
    let restored = pool_used(pool()) == before;
    let (cancelled, reclaimed) = cancel(clock, ctl, pkg, main, log);
    t.check(
        "продолжения VM — второй поток на том же ядре видит занятый регион",
        passed && ended && seen == 15,
    );
    t.check(
        "продолжения VM — откат последней страницы и возврат кадров",
        rollback && restored,
    );
    t.check(
        "продолжения VM — завершение процесса во время заполнения",
        cancelled,
    );
    t.check(
        "разбор VM — выход в EL0 между шагами, деньги пула возвращены до TERMINATED",
        reclaimed,
    );
    let mut n = [0; 20];
    write_parts(
        log,
        &[
            "@vm-steps busy=",
            decimal(u64::from(seen), &mut n),
            " rollback=",
            if rollback && restored { "1" } else { "0" },
            " cancel=",
            if cancelled { "1" } else { "0" },
            " reclaim=",
            if reclaimed { "1" } else { "0" },
        ],
    );
}
