// SPDX-License-Identifier: Apache-2.0
//! Сон по часам (`CLOCK_SLEEP`, раздел 13.2): поток ждёт срок, не опрашивая часы. Срок —
//! таймаут ожидания на домашнем ЦП-ядре (`wait::arm_timeout`): запись снимется сама, когда
//! поток вернётся в очередь, — по сроку или при снятии потока (`kill`), которое забирает
//! ожидание, как у любого ждущего.
#![forbid(unsafe_code)]

use aid_abi::Error;
use aid_time::TimerId;

use crate::ipc::Flow;
use crate::{sched, wait};

/// `CLOCK_SLEEP` текущим потоком `me`: ждать `ns` наносекунд (`ns` > 0).
pub fn sleep(me: u32, ns: u64) -> Result<Flow, Error> {
    let seq = wait::prepare(me, wait::SLEEP, 0);
    if !wait::arm_timeout(me, seq, ns, on_expire) {
        // Срок не взвести (квота таймеров ЦП-ядра) — не ждать вовсе: иначе вечный сон.
        wait::cancel(me);
        return Err(Error::NoResources);
    }
    sched::block_current(me);
    Ok(Flow::Blocked)
}

fn on_expire(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    if let Some(mut c) = wait::claim_link(wait::Link::new(tid, seq), wait::SLEEP) {
        c.set_result(0, &[]);
        wait::finish(c);
    }
}
