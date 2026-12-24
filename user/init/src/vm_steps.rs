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

fn cancel(clock: u64, ctl: u64, pkg: u64, main: u64, log: u64) -> bool {
    let before = pool_used(pool());
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let mem = new_handle(memobj(LEN));
    let (p, th, sc) = spawn_echo_process(pkg, ctl, ep, log, main);
    let self_h = give(p, p, rights::MANAGE);
    let buffer = give(p, mem, rights::READ | rights::WRITE | rights::MAP);
    let sent = p != 0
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
    let status = process_code(clock, p, th);
    for h in [th, p, sc, mem, ep] {
        close(h);
    }
    during && stopped && status == Some(43) && pool_used(pool()) == before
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
    let cancelled = cancel(clock, ctl, pkg, main, log);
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
        ],
    );
}
