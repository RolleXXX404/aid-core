// SPDX-License-Identifier: Apache-2.0
//! Спин-блокировка с билетами (раздел 17): справедливая, в порядке очереди. На время
//! владения IRQ замаскированы — блокировку можно брать и в обработчике прерывания,
//! не рискуя взаимоблокировкой ЦП-ядра с самим собой. У блокировок записанного порядка
//! (`CLAUDE.md`) есть ранг: отладочное ядро проверяет порядок взятия (`aid_sync::ranks`).

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
#[cfg(debug_assertions)]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch;

/// Ранги блокировок записанного порядка: младший берётся раньше старшего, одинаковые
/// вкладываются. Блокировки вне порядка — `SpinLock::new` (ранг 0, не проверяются).
pub mod rank {
    pub const NEST: u8 = 1;
    /// Две CSpace — в порядке номеров процессов: единственный вкладываемый ранг.
    pub const CSPACE: u8 = 2;
    pub const OBJECTS: u8 = 3;
    /// Канал, кольцо, точка входа: друг в друга не вкладываются.
    pub const CHANNEL: u8 = 4;
    /// Взятие устройства (`dev::CLAIMS`).
    pub const CLAIM: u8 = 5;
    /// Домен DMA.
    pub const DOMAIN: u8 = 6;
    /// Управление хостом PCIe, затем реестр групп изоляции.
    pub const PCI_HOST: u8 = 6;
    pub const PCI_GROUPS: u8 = 7;
    pub const MEMOBJ: u8 = 7;
    /// SMMU: под ней выделяются кадры таблиц (второй уровень таблицы потоков в `write_ste`).
    pub const SMMU: u8 = 8;
    /// ITS и SMMU не вкладываются друг в друга. Оба выделяют таблицы.
    pub const ITS: u8 = 8;
    /// Построение отображений ядра вызывает аллокатор кадров.
    pub const KERNEL_MAP: u8 = 8;
    /// Редкая смена связей TCB ↔ SchedCtx, затем счёт одного контекста.
    /// Эти блокировки не вкладываются в аппаратные. Перед Update сняты.
    pub const SC_BINDINGS: u8 = 8;
    pub const SC_ACCOUNT: u8 = 9;
    /// Кадры — лист записанного порядка.
    pub const FRAMES: u8 = 9;
    /// `Process::life` — лист: под ней только атомики.
    pub const LIFE: u8 = 10;
    /// Запас отправителей-заявок `ipc::SENDS` — лист под точкой входа.
    pub const SENDS: u8 = 11;
    /// Кольцо журнала ядра (`klog`, ADR 060) — лист: его берёт печать под любой блокировкой.
    pub const KLOG: u8 = 12;
}

/// Взятые ранги каждого ЦП-ядра (`aid_sync::ranks::Held`). Слот меняет только его ЦП-ядро
/// при замаскированных IRQ — без RMW.
#[cfg(debug_assertions)]
static HELD: [AtomicU64; crate::smp::MAX_CORES] =
    [const { AtomicU64::new(0) }; crate::smp::MAX_CORES];

/// Учесть взятие блокировки ранга `rank`; нарушение порядка — паника (отладочное ядро).
#[inline(always)]
fn enter(rank: u8) {
    #[cfg(debug_assertions)]
    if rank != 0
        && let Some(i) = crate::percore::current_index()
    {
        let nests = rank == rank::CSPACE;
        match aid_sync::ranks::Held(HELD[i].load(Ordering::Relaxed)).acquire(rank, nests) {
            Ok(h) => HELD[i].store(h.0, Ordering::Relaxed),
            Err(v) => panic!(
                "порядок блокировок: ранг {} взят при уже взятом ранге {} (lock::rank)",
                v.rank, v.held
            ),
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = rank;
}

#[inline(always)]
fn leave(rank: u8) {
    #[cfg(debug_assertions)]
    if rank != 0
        && let Some(i) = crate::percore::current_index()
    {
        let h = aid_sync::ranks::Held(HELD[i].load(Ordering::Relaxed)).release(rank);
        HELD[i].store(h.0, Ordering::Relaxed);
    }
    #[cfg(not(debug_assertions))]
    let _ = rank;
}

/// Дольше ждать блокировку нельзя: это взаимоблокировка или забытый `Guard`.
const DEADLOCK_SECS: u64 = 2;

pub struct SpinLock<T> {
    next: AtomicU32,
    serving: AtomicU32,
    /// Только в отладочном ядре: раскладка release-сборки не меняется.
    #[cfg(debug_assertions)]
    rank: u8,
    value: UnsafeCell<T>,
}

// SAFETY: к value обращаются только через Guard, то есть под блокировкой.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        SpinLock::ranked(0, value)
    }

    /// Блокировка записанного порядка с рангом из `rank`.
    pub const fn ranked(rank: u8, value: T) -> Self {
        assert!(rank <= aid_sync::ranks::MAX_RANK);
        #[cfg(not(debug_assertions))]
        let _ = rank;
        SpinLock {
            next: AtomicU32::new(0),
            serving: AtomicU32::new(0),
            #[cfg(debug_assertions)]
            rank,
            value: UnsafeCell::new(value),
        }
    }

    fn rank(&self) -> u8 {
        #[cfg(debug_assertions)]
        return self.rank;
        #[cfg(not(debug_assertions))]
        0
    }

    #[inline]
    pub fn lock(&self) -> Guard<'_, T> {
        let daif = arch::irq_save();
        enter(self.rank());
        self.acquire();
        Guard {
            lock: self,
            daif,
            _not_send: PhantomData,
        }
    }

    /// Как `lock`, когда IRQ уже замаскированы и останутся такими, пока блокировка взята
    /// (обработчик исключения из EL0: маску поставил сам вход в исключение). Маска не
    /// сохраняется и не восстанавливается — горячему пути это три записи DAIF.
    #[inline]
    pub fn lock_masked(&self) -> MaskedGuard<'_, T> {
        debug_assert!(arch::irqs_masked(), "lock_masked при разрешённых IRQ");
        enter(self.rank());
        self.acquire();
        MaskedGuard {
            lock: self,
            _not_send: PhantomData,
        }
    }

    /// Взять, только если блокировка свободна и очереди нет (аварийная сводка, ADR 060): без
    /// ожидания и без сверки рангов — сводка паники не виснет на брошенной блокировке и не
    /// паникует второй раз в `lock::enter`. Занята — `None`. Только после MMU (CAS).
    pub fn try_lock(&self) -> Option<TryGuard<'_, T>> {
        let daif = arch::irq_save();
        let s = self.serving.load(Ordering::Acquire);
        if self
            .next
            .compare_exchange(s, s.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Some(TryGuard {
                lock: self,
                daif,
                _not_send: PhantomData,
            });
        }
        arch::irq_restore(daif);
        None
    }

    /// Прочитать под блокировкой: обычный путь — `lock`, аварийный (`crash`) — `try_lock`, и
    /// тогда занятая — `Err(Busy)` (снимок, ADR 060).
    pub fn peek<R>(&self, crash: bool, f: impl FnOnce(&T) -> R) -> Result<R, Busy> {
        if crash {
            let g = self.try_lock().ok_or(Busy)?;
            Ok(f(&g))
        } else {
            Ok(f(&self.lock()))
        }
    }

    #[inline(always)]
    fn acquire(&self) {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        if self.serving.load(Ordering::Acquire) != ticket {
            self.wait_turn(ticket);
        }
    }

    /// Счётчик «обслуживается» меняет только владелец — RMW не нужен.
    #[inline(always)]
    fn release(&self) {
        let next = self.serving.load(Ordering::Relaxed).wrapping_add(1);
        self.serving.store(next, Ordering::Release);
    }

    /// Блокировка занята: ждать своей очереди (вне быстрого пути — без встраивания).
    /// Взаимоблокировка — очередь не продвигается `DEADLOCK_SECS`: срок отсчитывается от
    /// последней смены «обслуживается». Длинная очередь, которая движется (десятки ЦП-ядер на
    /// одной блокировке, держатель без времени хоста под TCG), — конкуренция, а не взаимоблокировка.
    #[cold]
    #[inline(never)]
    fn wait_turn(&self, ticket: u32) {
        let start = crate::profile::waiting();
        let mut spins = 0u32;
        let mut since = 0u64;
        let mut seen = self.serving.load(Ordering::Relaxed);
        loop {
            let serving = self.serving.load(Ordering::Acquire);
            if serving == ticket {
                if let Some(at) = start {
                    crate::profile::acquired(self.rank(), at);
                }
                return;
            }
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if serving != seen {
                (seen, since) = (serving, 0);
            }
            if spins.is_multiple_of(4096) {
                let now = arch::counter();
                if since == 0 {
                    since = now;
                } else if now - since > DEADLOCK_SECS * arch::counter_freq() {
                    panic!(
                        "спин-блокировка: очередь не продвигается {DEADLOCK_SECS} с (впереди {}) — взаимоблокировка?",
                        ticket.wrapping_sub(serving)
                    );
                }
            }
        }
    }
}

/// Владение блокировкой; IRQ этого ЦП-ядра замаскированы до освобождения.
pub struct Guard<'a, T> {
    lock: &'a SpinLock<T>,
    daif: u64,
    /// Состояние IRQ принадлежит ЦП-ядру: отдавать Guard другому нельзя.
    _not_send: PhantomData<*const ()>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: блокировка у нас — других ссылок на value нет.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: блокировка у нас — других ссылок на value нет.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.release();
        leave(self.lock.rank());
        arch::irq_restore(self.daif);
    }
}

/// Блокировка занята (аварийный путь, `SpinLock::peek`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// Владение блокировкой, взятой `try_lock`; ранг не учтён — и не снимается.
pub struct TryGuard<'a, T> {
    lock: &'a SpinLock<T>,
    daif: u64,
    _not_send: PhantomData<*const ()>,
}

impl<T> Deref for TryGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: блокировка у нас — изменяемых ссылок на value нет.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for TryGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: блокировка у нас — других ссылок на value нет.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for TryGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.release();
        arch::irq_restore(self.daif);
    }
}

/// Владение блокировкой, взятой при уже замаскированных IRQ (`lock_masked`).
pub struct MaskedGuard<'a, T> {
    lock: &'a SpinLock<T>,
    /// Взята на этом ЦП-ядре при его маске IRQ: отдавать другому нельзя.
    _not_send: PhantomData<*const ()>,
}

impl<T> Deref for MaskedGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: блокировка у нас — других ссылок на value нет.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for MaskedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: блокировка у нас — других ссылок на value нет.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for MaskedGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.release();
        leave(self.lock.rank());
    }
}
