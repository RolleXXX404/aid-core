// SPDX-License-Identifier: Apache-2.0
//! Отмена на границе публикации в очереди объекта (ADR 128).
#![forbid(unsafe_code)]

use super::{
    Checks, Error, RING_FUTEX, Ring, addr_of, call1, close, decimal, new_handle, next_is, ok, ring,
    sqe, sys, syscall, write_parts,
};
use aid_abi::ring_fault::{BEFORE_QUEUE, BEFORE_REARM};
use core::sync::atomic::Ordering;

const REGULAR: u64 = 0x427;

/// После отмены должна быть доступна вся очередь объекта. Проверяем
/// число принятых заявок и все их завершения без ожидания события.
fn fill(r: &mut Ring, op: u64, flags: u16, object: u64, slots: u32) -> bool {
    let mut valid = true;
    for _ in 0..slots {
        valid &= r.push(&sqe(op, flags, REGULAR, [object, 0, 0, 0, 0, 0]));
    }
    let count = u64::from(slots);
    valid &= r.enter(slots, 0, 0) == [0, count, 0, 0];
    valid &= r.cancel(REGULAR) == [0, count, 0, 0];
    for _ in 0..slots {
        valid &= next_is(r, REGULAR, Error::Cancelled.status());
    }
    valid && r.pop().is_none() && r.overflow() == 0
}

pub(super) fn test(t: &mut Checks, r: &mut Ring) {
    let n = new_handle(call1(sys::NOTIFY_CREATE, 0));
    let p = new_handle(call1(sys::PORT_CREATE, 0));
    let ep = new_handle(call1(sys::ENDPOINT_CREATE, 0));
    let [_, ca, cb, _] = call1(sys::CHANNEL_CREATE, 0);
    RING_FUTEX.store(0, Ordering::Release);
    let at = addr_of(&RING_FUTEX);
    let mut passed = 0u64;
    for (op, flags, object, slots) in [
        (sys::NOTIFY_WAIT, 0, n, 8),
        (sys::PORT_WAIT, 0, p, 8),
        (sys::WAIT_ADDR, 0, at, 4),
        (sys::IPC_RECV, 0, ep, 4),
        (sys::CHANNEL_READ, ring::MULTISHOT, cb, 4),
    ] {
        let cancelled = r.push(&sqe(op, flags, BEFORE_QUEUE, [object, 0, 0, 0, 0, 0]))
            && r.enter(1, 0, 0)[1] == 1
            && next_is(r, BEFORE_QUEUE, Error::Cancelled.status())
            && r.pop().is_none();
        let free = fill(r, op, flags, object, slots);
        passed += u64::from(cancelled && free);
    }
    // Условие WAIT_ADDR не выполнено, но отмена уже опубликовала
    // CANCELLED. Второго завершения с WOULD_BLOCK быть не должно.
    let once = r.push(&sqe(sys::WAIT_ADDR, 0, BEFORE_QUEUE, [at, 1, 0, 0, 0, 0]))
        && r.enter(1, 0, 0)[1] == 1
        && next_is(r, BEFORE_QUEUE, Error::Cancelled.status())
        && r.pop().is_none();
    let rearm = r.push(&sqe(
        sys::NOTIFY_WAIT,
        ring::MULTISHOT,
        BEFORE_REARM,
        [n, 0, 0, 0, 0, 0],
    )) && r.enter(1, 0, 0)[1] == 1
        && ok(syscall(sys::NOTIFY_SIGNAL, [n, 1, 0, 0]))
        && r.pop().is_some_and(|c| {
            c.user_data == BEFORE_REARM && c.status == 0 && c.more() && c.values[0] == 1
        })
        && next_is(r, BEFORE_REARM, Error::Cancelled.status())
        && r.pop().is_none()
        && fill(r, sys::NOTIFY_WAIT, 0, n, 8);
    for h in [n, p, ep, ca, cb] {
        close(h);
    }
    let (mut a, mut b, mut c) = ([0; 20], [0; 20], [0; 20]);
    write_parts(
        t.log,
        &[
            "@ring-cancel queues=",
            decimal(passed, &mut a),
            " once=",
            decimal(u64::from(once), &mut b),
            " rearm=",
            decimal(u64::from(rearm), &mut c),
        ],
    );
    t.check("отмена заявки до постановки на объект", passed == 5);
    t.check("при отказе после отмены ровно одно завершение", once);
    t.check("отмена между MORE и повторной постановкой", rearm);
}
