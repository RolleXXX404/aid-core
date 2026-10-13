//! Ожидание на адресе (раздел 11.3, веха M2.4) — основа блокировок в EL0, как futex.
//! `wait` сверяет значение u32 по адресу под блокировкой корзины и засыпает, только если
//! оно ожидаемое; `wake` будит ждущих на том же адресе того же процесса. Пробуждение не
//! теряется: писатель меняет значение до `wake`, а сверка и постановка в очередь — под
//! одной блокировкой.

use core::sync::atomic::Ordering;

use aid_abi::Error;
use aid_time::TimerId;

use crate::ipc::Flow;
use crate::lock::SpinLock;
use crate::wait::{self, WaitList};
use crate::{sched, thread};

const BUCKETS: usize = 64;

static TABLE: [SpinLock<WaitList>; BUCKETS] = [const { SpinLock::new(WaitList::new()) }; BUCKETS];

fn bucket(pid: u32, addr: u64) -> usize {
    let h = (addr >> 2) ^ (u64::from(pid) << 32);
    (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize % BUCKETS
}

fn key_matches(tid: u32, pid: u32, addr: u64) -> bool {
    thread::get(tid).is_some_and(|t| {
        t.process.load(Ordering::Relaxed) == pid && t.wait_key.load(Ordering::Relaxed) == addr
    })
}

/// Ждать на `addr`, пока там `expected`; `timeout_ns` — 0 без таймаута.
pub fn wait_on(
    me: u32,
    pid: u32,
    addr: u64,
    expected: u32,
    timeout_ns: u64,
) -> Result<Flow, Error> {
    if !addr.is_multiple_of(4) {
        return Err(Error::InvalidArgs);
    }
    let b = bucket(pid, addr);
    let mut q = TABLE[b].lock();
    let mut word = [0u8; 4];
    crate::user::read_user(pid, addr, &mut word)?;
    if u32::from_le_bytes(word) != expected {
        return Err(Error::WouldBlock);
    }
    if let Some(t) = thread::get(me) {
        t.wait_key.store(addr, Ordering::Relaxed);
    }
    let seq = wait::prepare(me, wait::ADDR, b as u32);
    if timeout_ns > 0 && !wait::arm_timeout(me, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе: поток ещё ни в какой очереди.
        wait::ready(me);
        return Err(Error::NoResources);
    }
    q.push_back(me);
    drop(q);
    sched::block_current(me);
    Ok(Flow::Blocked)
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    if !wait::claim_link(wait::Link::new(tid, seq), wait::ADDR) {
        return;
    }
    let b = t.blocked_on.load(Ordering::Relaxed) as usize;
    if let Some(q) = TABLE.get(b) {
        q.lock().remove(tid);
    }
    wait::set_result(tid, Error::TimedOut.status(), &[]);
    wait::finish(tid);
}

/// Разбудить до `count` ждущих на `addr` процесса `pid`; сколько разбужено.
pub fn wake(pid: u32, addr: u64, count: u64) -> u64 {
    let b = bucket(pid, addr);
    let mut woken = 0u64;
    while woken < count {
        let t = TABLE[b]
            .lock()
            .take_first(|t| key_matches(t, pid, addr) && wait::claim(t, wait::ADDR));
        let Some(t) = t else {
            break;
        };
        wait::set_result(t, 0, &[]);
        wait::finish(t);
        woken += 1;
    }
    woken
}

/// Снятие потока: убрать из корзины.
pub fn remove(b: u32, tid: u32) {
    if let Some(q) = TABLE.get(b as usize) {
        q.lock().remove(tid);
    }
}
