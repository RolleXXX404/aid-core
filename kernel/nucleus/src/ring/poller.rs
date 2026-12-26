// SPDX-License-Identifier: Apache-2.0
//! Владелец режима опроса и публикация множества колец ЦП.
#![forbid(unsafe_code)]

use super::{
    AtomicU64, Error, Ident, MAX_CORES, Ordering, Poll, Ring, Work, abi, arch, get, ipi, process,
    release, submit, timer,
};

/// Кольца, которые опрашивает каждое ЦП-ядро (бит — номер кольца; меняется под блокировкой
/// кольца вместе с `Inner::poll`).
static POLL_SET: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

pub(super) fn unpoll(id: u32, core: usize) {
    if let Some(set) = POLL_SET.get(core) {
        set.fetch_and(!(1u64 << id), Ordering::Release);
    }
}

/// ЦП-ядро опрашивает кольца: новых потоков на него не размещают.
pub fn polling(core: usize) -> bool {
    POLL_SET
        .get(core)
        .is_some_and(|s| s.load(Ordering::Relaxed) != 0)
}

/// Колец в режиме опроса — для сверки при выключении.
pub fn polled() -> u32 {
    POLL_SET
        .iter()
        .map(|s| s.load(Ordering::Relaxed).count_ones())
        .sum()
}

/// `RING_POLL`: кольцо `id` опрашивает ЦП-ядро `core` от имени процесса `pid` (`idle_ns` без
/// заявок до сна) или выходит из режима (`None`). ЦП-ядро проверил вызывающий.
pub fn set_poll(id: u32, pid: u32, target: Option<(usize, u64)>) -> Result<(), Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let (wake, busy) = {
        let mut g = r.inner.lock();
        if g.entries == 0 {
            return Err(Error::BadState);
        }
        if let Some(old) = g.poll.take() {
            unpoll(id, usize::from(old.core));
        }
        let busy = g.submitting && g.poll_submit;
        g.word(abi::SQ_FLAGS)
            .fetch_and(!abi::NEED_WAKEUP, Ordering::Release);
        let wake = target.map(|(core, idle_ns)| {
            g.poll = Some(Poll {
                core: core as u16,
                owner: Ident::of(pid),
                idle: timer::clock().ticks(idle_ns),
                last: arch::counter(),
                asleep: false,
            });
            if let Some(set) = POLL_SET.get(core) {
                set.fetch_or(1u64 << id, Ordering::Release);
            }
            core
        });
        (wake, busy)
    };
    // Прежний опрос дорабатывает подачу: после выхода из режима подаёт только вход. Она
    // кончится на границе заявки (опрос видит, что кольцо отвязано), а операции кольца не
    // ждут. Сам опрос сюда не попадает: `RING_POLL` в кольце — `NOT_SUPPORTED`.
    if busy {
        while {
            let g = r.inner.lock();
            g.submitting && g.poll_submit
        } {
            core::hint::spin_loop();
        }
    }
    if let Some(core) = wake {
        ipi::post(core, Work::Poll, id);
    }
    Ok(())
}

/// Опрос колец ЦП-ядром `core` — из цикла простоя, при замаскированных IRQ. `true` — опрос
/// занят (подал заявки или ещё не выждал срок до сна): WFI не нужен.
pub fn poll(core: usize) -> bool {
    let mut set = POLL_SET.get(core).map_or(0, |s| s.load(Ordering::Acquire));
    if set == 0 {
        return false;
    }
    crate::sched::metrics::poll(core, || {
        let mut busy = false;
        while set != 0 {
            let id = set.trailing_zeros();
            set &= set - 1;
            busy |= poll_ring(id, core);
        }
        busy
    })
}

/// Ссылка на ещё живое кольцо: последнюю (разбор уже идёт) не воскрешает. Цикл CAS, а не
/// `fetch_update` (устарел в rustc 1.99) или `try_update` (стабилен с 1.95, моложе
/// rust-version 1.88).
fn try_retain(r: &Ring) -> bool {
    let mut n = r.refs.load(Ordering::Relaxed);
    while n > 0 {
        match r
            .refs
            .compare_exchange_weak(n, n + 1, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => return true,
            Err(cur) => n = cur,
        }
    }
    false
}

/// Шаг опроса кольца `id`: подать всё, что подача может взять. Подать нечего (SQ пуст,
/// барьер `DRAIN`, нет места в CQ) дольше срока — уснуть: выставить `NEED_WAKEUP` и
/// проверить ещё раз (программа могла подать заявку, не увидев флага: пара — барьер в
/// `aid_sys::Ring::need_wakeup`). Всё это — под блокировкой кольца, под которой и
/// завершение ждущей заявки снимает барьер: оно либо видно здесь, либо будит уснувшего
/// (`wake_poll`). Проход ограничен местами SQ (`submit`), даже если SQ всё время пополняют:
/// адресное пространство владельца закреплено только на проход (разбор его ждёт), а между
/// проходами цикл простоя открывает окно для прерываний. `true` — опрос занят.
fn poll_ring(id: u32, core: usize) -> bool {
    let Some(r) = get(id) else {
        return false;
    };
    let (version, owner) = {
        let mut g = r.inner.lock();
        let Some(p) = g.poll.filter(|p| usize::from(p.core) == core && !p.asleep) else {
            return false;
        };
        if !g.can_take() {
            if arch::counter().saturating_sub(p.last) < p.idle {
                return true;
            }
            g.word(abi::SQ_FLAGS)
                .fetch_or(abi::NEED_WAKEUP, Ordering::SeqCst);
            core::sync::atomic::fence(Ordering::SeqCst);
            if !g.can_take() {
                if let Some(p) = g.poll.as_mut() {
                    p.asleep = true;
                }
                return false;
            }
            g.word(abi::SQ_FLAGS)
                .fetch_and(!abi::NEED_WAKEUP, Ordering::Release);
        }
        (r.version.load(Ordering::Relaxed), p.owner)
    };
    // Подача — как у `RING_ENTER`: со ссылкой на кольцо (то же поколение) и с закреплённым
    // адресным пространством процесса, от чьего имени идут операции.
    if !try_retain(r) {
        return false;
    }
    if r.version.load(Ordering::Acquire) == version {
        if owner.pin_aspace() {
            let took = submit(r, id, owner.pid, u64::MAX, Some(core)).unwrap_or(0);
            process::unpin_aspace(owner.pid);
            if took != 0
                && let Some(p) = r.inner.lock().poll.as_mut()
            {
                p.last = arch::counter();
            }
        } else {
            // Процесс разбирается (или его номер уже у другого) — опрос от его имени кончен.
            let _ = set_poll(id, owner.pid, None);
        }
    }
    release(id);
    true
}
