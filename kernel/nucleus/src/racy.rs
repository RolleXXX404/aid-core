// SPDX-License-Identifier: Apache-2.0
//! Ячейки для статических данных ядра.
//!
//! `InitCell` — заполняется один раз и дальше только читается: пользователям unsafe не
//! нужен. `RacyCell` — для данных, порядок доступа к которым обеспечивает сам код ядра
//! (фаза загрузки на одном ЦП-ядре до включения MMU, где RMW-атомики запрещены, слоты
//! зондирования для ЦП-ядер с выключенным MMU); у каждой такой ячейки — один метод доступа
//! с обоснованием.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

/// Статические данные, доступ к которым упорядочивает сам код ядра.
/// В M0 их пишет только загрузочное ЦП-ядро; вторичные ЦП-ядра трогают
/// лишь слоты зондирования — через volatile-доступ по сырым указателям.
pub struct RacyCell<T>(UnsafeCell<T>);

// SAFETY: доступ синхронизирует вызывающий (см. описание типа).
unsafe impl<T: Send> Sync for RacyCell<T> {}

impl<T> RacyCell<T> {
    pub const fn new(value: T) -> Self {
        RacyCell(UnsafeCell::new(value))
    }

    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

const EMPTY: u8 = 0;
const BUSY: u8 = 1;
const READY: u8 = 2;

/// Заполняется один раз, дальше только читается. Заполнять — с включённым MMU: `set` —
/// RMW-атомик (до MMU память Device, атомики не гарантированы).
pub struct InitCell<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: значение пишется один раз до публикации (`READY` с Release), дальше только
// читается через `&T` с разных ЦП-ядер: нужны `T: Sync` (общее чтение) и `T: Send`
// (запись на одном ЦП-ядре, чтение на другом).
unsafe impl<T: Send + Sync> Sync for InitCell<T> {}

impl<T> InitCell<T> {
    pub const fn new() -> Self {
        InitCell {
            state: AtomicU8::new(EMPTY),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Заполнить; уже заполнена (или заполняется) — значение возвращается.
    pub fn set(&self, value: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(EMPTY, BUSY, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: переход EMPTY → BUSY выиграл этот вызов: других писателей нет, читатели
        // ждут READY.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(READY, Ordering::Release);
        Ok(())
    }

    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) != READY {
            return None;
        }
        // SAFETY: READY — значение записано (публикация с Release, чтение с Acquire) и больше
        // не меняется: `set` второй раз не пишет.
        Some(unsafe { (*self.value.get()).assume_init_ref() })
    }
}
