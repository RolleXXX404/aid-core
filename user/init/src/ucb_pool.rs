// SPDX-License-Identifier: Apache-2.0
//! Отказ выдачи кадра UCB и каждого уровня таблицы проверяется
//! исчерпанием реального дочернего пула в отдельном процессе.
use super::*;

const LABEL_UCB: u32 = 0xffff_000f;

pub(super) fn check(t: &mut Checks, log: u64, clock: u64, pkg: u64, g: u64) {
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let srv = new_handle(dup(ep, rights::READ | rights::TRANSFER));
    let journal = new_handle(dup(log, rights::WRITE | rights::TRANSFER));
    let mut quota = CHILD_QUOTA;
    quota[aid_abi::pool::POOL] = 1;
    let (r, p) = spawn_pooled(
        pkg,
        "echo",
        &[srv as u32, journal as u32],
        0,
        0,
        DAEMON_LIMIT,
        &quota,
        0,
        0,
        true,
    );
    if !ok(r) {
        for h in [ep, srv, journal] {
            close(h);
        }
        t.check("UCB — процесс с ограниченным пулом", false);
        return;
    }
    let (proc_h, th) = (r[1], r[2]);
    let call = || ipc(sys::IPC_CALL, ep, LABEL_UCB, 0, [0; 7]);
    let [_, limit, base, _] = pool_info(p, 0);
    let initial = aspace_frames(proc_h);
    // Ветвь от корня TTBR0 для UCB отдельная и до первого вызова пуста.
    let frames = if g == 4096 { 4 } else { 3 };
    let mut rollback = base > 0 && initial > 0;
    for n in 0..frames {
        let reserve = limit.saturating_sub(base + n * g);
        let held = new_handle(pool_create(p, reserve, 0, &[0]));
        if held == 0 {
            rollback = false;
            break;
        }
        let answer = call();
        rollback &= answer.status == 0
            && answer.label() == LABEL_UCB + 1
            && answer.words() == 5
            && answer.w[0] as i64 == Error::NoMemory.status()
            && answer.w[1..3] == [0, 0]
            && aspace_frames(proc_h) == initial
            && pool_used(p) == base + reserve;
        close(held);
        rollback &= pool_used(p) == base;
    }
    t.check(
        "UCB — отказ каждого выделения возвращает все кадры",
        rollback,
    );
    let ready = call();
    let again = call();
    let va = ready.w[2];
    let stable = ready.status == 0
        && ready.label() == LABEL_UCB + 1
        && ready.words() == 5
        && ready.w[..5] == [0, 0, va, va, g]
        && va >= aid_abi::ucb::BASE
        && again.status == 0
        && again.w[..5] == [0, va, va, va, g]
        && pool_used(p) == base + frames * g
        && aspace_frames(proc_h) == initial + frames;
    t.check(
        "UCB — повтор одного потока после отказа без двойного списания",
        stable,
    );
    if stable {
        extended::cross(t, ep, clock, log);
    }
    let end = ipc(sys::IPC_CALL, ep, LABEL_STOP, 0, [0; 7]);
    let clean = end.status == 0 && process_code(clock, proc_h, th) == Some(0) && pool_used(p) == 0;
    t.check("UCB — чистый выход с возвратом всех средств пула", clean);
    for h in [ep, proc_h, th, p] {
        close(h);
    }
    if rollback && stable && clean {
        let mut a = [0; 20];
        let mut b = [0; 20];
        write_parts(
            log,
            &[
                "@ucb-pool granule=",
                decimal(g, &mut a),
                " failures=",
                decimal(frames, &mut b),
                " retry=ok used=0",
            ],
        );
    }
}
