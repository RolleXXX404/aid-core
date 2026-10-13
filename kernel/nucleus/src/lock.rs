//! Спин-блокировка с билетами (раздел 17): справедливая, в порядке очереди. На время
//! владения IRQ замаскированы — блокировку можно брать и в обработчике прерывания,
//! не рискуя взаимоблокировкой ЦП-ядра с самим собой.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::arch;

/// Дольше ждать блокировку нельзя: это взаимоблокировка или забытый `Guard`.
const DEADLOCK_SECS: u64 = 2;

pub struct SpinLock<T> {
    next: AtomicU32,
    serving: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: к value обращаются только через Guard, то есть под блокировкой.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(value: T) -> Self {
        SpinLock {
            next: AtomicU32::new(0),
            serving: AtomicU32::new(0),
            value: UnsafeCell::new(value),
        }
    }

    #[inline]
    pub fn lock(&self) -> Guard<'_, T> {
        let daif = arch::irq_save();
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
        self.acquire();
        MaskedGuard {
            lock: self,
            _not_send: PhantomData,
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
    #[cold]
    #[inline(never)]
    fn wait_turn(&self, ticket: u32) {
        let mut spins = 0u32;
        let mut since = 0u64;
        while self.serving.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins.is_multiple_of(4096) {
                let now = arch::counter();
                if since == 0 {
                    since = now;
                } else if now - since > DEADLOCK_SECS * arch::counter_freq() {
                    panic!(
                        "спин-блокировка: ожидание дольше {DEADLOCK_SECS} с — взаимоблокировка?"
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
    }
}
