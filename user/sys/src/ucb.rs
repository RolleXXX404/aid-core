// SPDX-License-Identifier: Apache-2.0
//! Доступ к странице текущего потока без выдачи ссылок на общую память.
use aid_abi::{sys, ucb};
use core::sync::atomic::{AtomicU64, Ordering};

pub fn enable() -> bool {
    let [status, va, page, version] = super::call1(sys::THREAD_UCB, 0);
    status == 0 && va != 0 && va == super::ucb_address() && page >= 4096 && version == ucb::VERSION
}

fn word(index: usize) -> Option<*mut u64> {
    let va = super::ucb_address();
    if va == 0 || index >= ucb::IPC_OFFSET / 8 + ucb::IPC_WORDS {
        return None;
    }
    Some((va as *mut u64).wrapping_add(index))
}

/// Снимок подсказок потока при создании. В том же процессе
/// страницу может менять другой поток.
pub fn header() -> Option<[u64; 2]> {
    let (a, b) = (word(0)?, word(1)?);
    // SAFETY: ядро закрепляет страницу текущего потока до выхода.
    // Оба выровненных слова в первой грануле, читаем атомарно.
    Some(unsafe {
        [
            AtomicU64::from_ptr(a).load(Ordering::Relaxed),
            AtomicU64::from_ptr(b).load(Ordering::Relaxed),
        ]
    })
}

pub fn store(index: usize, value: u64) -> bool {
    let Some(p) = word(index.saturating_add(ucb::IPC_OFFSET / 8)) else {
        return false;
    };
    // SAFETY: адрес из регистра ядра, поток исполняется, границы проверил word.
    unsafe { AtomicU64::from_ptr(p).store(value, Ordering::Relaxed) };
    true
}

pub fn load(index: usize) -> Option<u64> {
    let p = word(index.checked_add(ucb::IPC_OFFSET / 8)?)?;
    // SAFETY: тот же контракт владения и выравнивания, что у store.
    Some(unsafe { AtomicU64::from_ptr(p).load(Ordering::Relaxed) })
}
