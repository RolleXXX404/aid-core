// SPDX-License-Identifier: Apache-2.0
//! Ожидание на адресе (раздел 11.3, веха M2.4) — основа блокировок в EL0, как futex.
//! `wait` сверяет значение u32 по адресу под блокировкой корзины и засыпает, только если
//! оно ожидаемое; `wake` будит ждущих на том же адресе того же процесса. Пробуждение не
//! теряется: писатель меняет значение до `wake`, а сверка и постановка в очередь — под
//! одной блокировкой.
//!
//! Ждут потоки (`WAIT_ADDR`) и заявки колец (11.4): заявка ждёт без потока, её завершение
//! кладёт в кольцо тот, кто будит. Очередь корзины общая, по времени постановки: номер
//! потока — в `Tcb::wait_ticket`, номер заявки — в её записи.
#![forbid(unsafe_code)]

use core::sync::atomic::Ordering;

use aid_abi::Error;
use aid_time::TimerId;

use crate::ipc::Flow;
use crate::lock::SpinLock;
use crate::process::Ident;
use crate::ring::{self, Origin, Outcome};
use crate::wait::{self, WaitList};
use crate::{sched, thread};

pub const BUCKETS: usize = 64;
/// Заявок колец, ждущих в одной корзине.
const RING_WAITERS: usize = 4;

#[derive(Clone, Copy)]
struct RingWait {
    used: bool,
    ticket: u32,
    /// Процесс, на чьём адресе ждёт заявка, — с поколением слота: заявку, пережившую свой
    /// процесс (кольцо держит другой), не разбудит новый процесс в том же слоте.
    owner: Ident,
    addr: u64,
    origin: Origin,
}

impl RingWait {
    const EMPTY: RingWait = RingWait {
        used: false,
        ticket: 0,
        owner: Ident::NONE,
        addr: 0,
        origin: Origin::NONE,
    };
}

struct Bucket {
    threads: WaitList,
    rings: [RingWait; RING_WAITERS],
    /// Номер следующего ждущего.
    ticket: u32,
}

impl Bucket {
    const fn new() -> Bucket {
        Bucket {
            threads: WaitList::new(),
            rings: [RingWait::EMPTY; RING_WAITERS],
            ticket: 0,
        }
    }

    fn next_ticket(&mut self) -> u32 {
        let t = self.ticket;
        self.ticket = t.wrapping_add(1);
        t
    }

    /// Самая ранняя заявка кольца, ждущая на `addr` процесса `owner`.
    fn first_ring(&self, owner: Ident, addr: u64) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, r) in self.rings.iter().enumerate() {
            if r.used
                && r.owner == owner
                && r.addr == addr
                && best.is_none_or(|b| before(r.ticket, self.rings[b].ticket))
            {
                best = Some(i);
            }
        }
        best
    }
}

static TABLE: [SpinLock<Bucket>; BUCKETS] = [const { SpinLock::new(Bucket::new()) }; BUCKETS];

/// `a` встал в очередь раньше `b` (номера идут по кругу).
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn bucket(pid: u32, addr: u64) -> usize {
    let h = (addr >> 2) ^ (u64::from(pid) << 32);
    (h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize % BUCKETS
}

fn key_matches(tid: u32, pid: u32, addr: u64) -> bool {
    thread::get(tid).is_some_and(|t| {
        t.process.load(Ordering::Relaxed) == pid && t.wait_key.load(Ordering::Relaxed) == addr
    })
}

fn ticket_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_ticket.load(Ordering::Relaxed))
}

/// Значение u32 по `addr` — ожидаемое (`Ok`), другое — `WOULD_BLOCK`. Звать под
/// блокировкой корзины: сверка и постановка в очередь — под одной.
fn still(pid: u32, addr: u64, expected: u32) -> Result<(), Error> {
    if !addr.is_multiple_of(4) {
        return Err(Error::InvalidArgs);
    }
    let mut word = [0u8; 4];
    crate::user::read_user(pid, addr, &mut word)?;
    if u32::from_le_bytes(word) != expected {
        return Err(Error::WouldBlock);
    }
    Ok(())
}

/// Ждать на `addr`, пока там `expected`; `timeout_ns` — 0 без таймаута.
pub fn wait_on(
    me: u32,
    pid: u32,
    addr: u64,
    expected: u32,
    timeout_ns: u64,
) -> Result<Flow, Error> {
    let b = bucket(pid, addr);
    let mut q = TABLE[b].lock();
    still(pid, addr, expected)?;
    let ticket = q.next_ticket();
    if let Some(t) = thread::get(me) {
        t.wait_key.store(addr, Ordering::Relaxed);
        t.wait_ticket.store(ticket, Ordering::Relaxed);
    }
    let seq = wait::prepare(me, wait::ADDR, b as u32);
    if timeout_ns > 0 && !wait::arm_timeout(me, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе: поток ещё ни в какой очереди.
        wait::cancel(me);
        return Err(Error::NoResources);
    }
    q.threads.push_back(me);
    drop(q);
    sched::block_current(me);
    Ok(Flow::Blocked)
}

/// Корзина адреса — место ожидания заявки кольца (`ring::Wait::Addr`).
pub fn bucket_of(pid: u32, addr: u64) -> u32 {
    bucket(pid, addr) as u32
}

/// Заявка кольца `o` ждёт на `addr` процесса `pid`, пока там `expected` (сверка — как у
/// потока). `Err` — встать не вышло: значение другое (`WOULD_BLOCK`), мест нет.
pub fn arm_ring(pid: u32, addr: u64, expected: u32, o: Origin) -> Result<(), Error> {
    let mut q = TABLE[bucket(pid, addr)].lock();
    still(pid, addr, expected)?;
    let i = q
        .rings
        .iter()
        .position(|r| !r.used)
        .ok_or(Error::NoResources)?;
    let ticket = q.next_ticket();
    q.rings[i] = RingWait {
        used: true,
        ticket,
        owner: Ident::of(pid),
        addr,
        origin: o,
    };
    drop(q);
    ring::check_queued(o, || cancel_req(bucket_of(pid, addr), o));
    Ok(())
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    let Some(mut c) = wait::claim_link(wait::Link::new(tid, seq), wait::ADDR) else {
        return;
    };
    let b = t.blocked_on.load(Ordering::Relaxed) as usize;
    if let Some(q) = TABLE.get(b) {
        q.lock().threads.remove(tid);
    }
    c.set_result(Error::TimedOut.status(), &[]);
    wait::finish(c);
}

/// Кого будить первым.
enum Woken {
    Thread(wait::Claimed),
    Ring(Origin),
}

/// Разбудить до `count` ждущих на `addr` процесса `pid` — в порядке постановки; сколько
/// разбужено. Заявка, которой уже нет (отменили, кольцо разобрано), не в счёт.
pub fn wake(pid: u32, addr: u64, count: u64) -> u64 {
    let b = bucket(pid, addr);
    let me = Ident::of(pid);
    let mut woken = 0u64;
    while woken < count {
        let next = {
            let mut q = TABLE[b].lock();
            let ring = q.first_ring(me, addr);
            let thread = q.threads.find(|t| key_matches(t, pid, addr));
            let ring_first = match (ring, thread) {
                (Some(i), Some(t)) => before(q.rings[i].ticket, ticket_of(t)),
                (Some(_), None) => true,
                (None, _) => false,
            };
            match ring {
                Some(i) if ring_first => {
                    let r = core::mem::replace(&mut q.rings[i], RingWait::EMPTY);
                    Some(Woken::Ring(r.origin))
                }
                _ => q
                    .threads
                    .take_claim(|t| {
                        if key_matches(t, pid, addr) {
                            wait::claim(t, wait::ADDR)
                        } else {
                            None
                        }
                    })
                    .map(Woken::Thread),
            }
        };
        match next {
            None => break,
            Some(Woken::Thread(mut c)) => {
                c.set_result(0, &[]);
                wait::finish(c);
                woken += 1;
            }
            Some(Woken::Ring(o)) => {
                if ring::deliver(o, 0, 0, [0, 0]) != Outcome::Gone {
                    woken += 1;
                }
            }
        }
    }
    woken
}

/// Отменённая заявка `o`: снять её с корзины `b`.
pub fn cancel_req(b: u32, o: Origin) {
    if let Some(q) = TABLE.get(b as usize) {
        for r in q.lock().rings.iter_mut() {
            if r.used && r.origin == o {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Кольцо `ring` поколения `version` разобрано: снять его заявки с корзины `b`.
pub fn cancel_ring(b: u32, ring: u32, version: u32) {
    if let Some(q) = TABLE.get(b as usize) {
        for r in q.lock().rings.iter_mut() {
            if r.used && r.origin.ring == ring && r.origin.version == version {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Снятие потока: убрать из корзины.
pub fn remove(b: u32, tid: u32) {
    if let Some(q) = TABLE.get(b as usize) {
        q.lock().threads.remove(tid);
    }
}
