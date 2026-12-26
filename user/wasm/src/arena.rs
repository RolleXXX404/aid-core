// SPDX-License-Identifier: Apache-2.0
//! Одна арена на запуск. Ссылок за границей процесса нет. После выхода
//! ядро возвращает все кадры пулу, в том числе при ловушке и отмене.

use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

const SIZE: usize = 1536 * 1024;

#[repr(C, align(65536))]
struct Arena {
    bytes: UnsafeCell<[u8; SIZE]>,
    next: AtomicUsize,
}

// SAFETY: непересекающиеся участки выдаёт единственный атомарный
// курсор. Арена не сбрасывается до уничтожения адресного пространства.
unsafe impl Sync for Arena {}

// SAFETY: каждый успешный вызов резервирует байты до выдачи указателя.
// Повторное использование внутри процесса исключено.
unsafe impl GlobalAlloc for Arena {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > 65536 {
            return ptr::null_mut();
        }
        let mut next = self.next.load(Ordering::Relaxed);
        let at = loop {
            let Some(at) = next.checked_next_multiple_of(layout.align()) else {
                return ptr::null_mut();
            };
            let Some(end) = at.checked_add(layout.size()).filter(|&end| end <= SIZE) else {
                return ptr::null_mut();
            };
            match self
                .next
                .compare_exchange_weak(next, end, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break at,
                Err(current) => next = current,
            }
        };
        // SAFETY: repr(C), первое поле выровнено на 64 КиБ. Ветвь CAS
        // зарезервировала проверенный диапазон с тем же выравниванием.
        unsafe { self.bytes.get().cast::<u8>().add(at) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static HEAP: Arena = Arena {
    bytes: UnsafeCell::new([0; SIZE]),
    next: AtomicUsize::new(0),
};
