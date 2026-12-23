// SPDX-License-Identifier: Apache-2.0
//! Пул программы оплачивает сегмент вместе с образом. Dlmalloc
//! использует свободные интервалы повторно.
use crate::alloc::Layout;
use crate::sync::{Mutex, MutexGuard};
use core::{
    cell::SyncUnsafeCell,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

const GRANULE: usize = 65536;
const HEAP_LEN: usize = 16 * GRANULE;
#[repr(align(65536))]
struct Pages([u8; HEAP_LEN]);
static PAGES: SyncUnsafeCell<Pages> = SyncUnsafeCell::new(Pages([0; HEAP_LEN]));
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Source;
// SAFETY: выдаём непересекающиеся блоки статического массива с
// выравниванием GRANULE. Блок не возвращается источнику, всё его
// время жизни и переиспользование внутри него ведёт dlmalloc.
unsafe impl dlmalloc::Allocator for Source {
    fn alloc(&self, len: usize) -> (*mut u8, usize, u32) {
        let Some(len) = len.checked_next_multiple_of(GRANULE).filter(|n| *n > 0) else {
            return (ptr::null_mut(), 0, 0);
        };
        let Ok(start) = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
            start.checked_add(len).filter(|&end| end <= HEAP_LEN)
        }) else {
            return (ptr::null_mut(), 0, 0);
        };
        // SAFETY: резервирование ограничено HEAP_LEN, ссылок на массив нет.
        let p = unsafe { (&raw mut (*PAGES.get()).0).cast::<u8>().add(start) };
        (p, len, 0)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, _: *mut u8, _: usize) -> bool {
        false
    }
    fn can_release_part(&self, _: u32) -> bool {
        false
    }
    fn allocates_zeros(&self) -> bool {
        true
    }
    fn page_size(&self) -> usize {
        GRANULE
    }
}
// Однопоточный Mutex этой цели не выделяет память, в том числе при
// первом захвате. Владение состоянием ограничено одним вызовом.
fn state() -> MutexGuard<'static, dlmalloc::Dlmalloc<Source>> {
    static STATE: Mutex<dlmalloc::Dlmalloc<Source>> =
        Mutex::new(dlmalloc::Dlmalloc::new_with_allocator(Source));
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    // SAFETY: размер и выравнивание гарантированы контрактом System.
    unsafe { state().malloc(layout.size(), layout.align()) }
}
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    // SAFETY: те же условия, что у alloc.
    unsafe { state().calloc(layout.size(), layout.align()) }
}
pub unsafe fn dealloc(p: *mut u8, layout: Layout) {
    // SAFETY: по контракту System пара указатель/разметка выдана этим аллокатором.
    unsafe { state().free(p, layout.size(), layout.align()) }
}
pub unsafe fn realloc(p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
    // SAFETY: вызывающий гарантирует соответствие исходной Layout.
    unsafe { state().realloc(p, layout.size(), layout.align(), size) }
}
