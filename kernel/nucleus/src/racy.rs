//! Ячейка для статических данных ядра с ручной синхронизацией.

use core::cell::UnsafeCell;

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
