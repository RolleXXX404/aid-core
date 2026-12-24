// SPDX-License-Identifier: Apache-2.0
//! Мелкие выделения обслуживает dlmalloc. Крупные получают собственный
//! MemObj и возвращают память пулу непосредственно при освобождении.
use crate::alloc::Layout;
use crate::sync::{Mutex, MutexGuard};
use core::{
    cell::SyncUnsafeCell,
    ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::sys::{aid, aid_memory as memory};
const GRANULE: usize = memory::PAGE;
const HEAP_LEN: usize = 16 * GRANULE;
#[repr(align(65536))]
struct Pages([u8; HEAP_LEN]);
static PAGES: SyncUnsafeCell<Pages> = SyncUnsafeCell::new(Pages([0; HEAP_LEN]));
static NEXT: AtomicUsize = AtomicUsize::new(0);
struct Source;
// SAFETY: новые MemObj и блоки исходного сегмента не пересекаются.
// Оба источника возвращают нулевые страницы с выравниванием GRANULE.
unsafe impl dlmalloc::Allocator for Source {
    fn alloc(&self, len: usize) -> (*mut u8, usize, u32) {
        let Some(len) = len.checked_next_multiple_of(GRANULE).filter(|n| *n > 0) else {
            return (ptr::null_mut(), 0, 0);
        };
        let Ok(start) = NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
            start.checked_add(len).filter(|&end| end <= HEAP_LEN)
        }) else {
            let p = memory::map(len, GRANULE);
            return (p, if p.is_null() { 0 } else { len }, 0);
        };
        // SAFETY: резервирование ограничено HEAP_LEN, ссылок на массив нет.
        let p = unsafe { (&raw mut (*PAGES.get()).0).cast::<u8>().add(start) };
        // EXTERN_BIT исключает возврат статического сегмента.
        (p, len, 1)
    }
    fn remap(&self, _: *mut u8, _: usize, _: usize, _: bool) -> *mut u8 {
        ptr::null_mut()
    }
    fn free_part(&self, _: *mut u8, _: usize, _: usize) -> bool {
        false
    }
    fn free(&self, p: *mut u8, len: usize) -> bool {
        // SAFETY: полное освобождение сегмента по решению dlmalloc.
        unsafe { memory::unmap(p, len) }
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
// Futex-мьютекс не выделяет память при захвате.
fn state() -> MutexGuard<'static, dlmalloc::Dlmalloc<Source>> {
    static STATE: Mutex<dlmalloc::Dlmalloc<Source>> =
        Mutex::new(dlmalloc::Dlmalloc::new_with_allocator(Source));
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    if direct(layout) {
        return memory::map(layout.size(), layout.align());
    }
    // SAFETY: размер и выравнивание гарантированы контрактом System.
    unsafe { state().malloc(layout.size(), layout.align()) }
}
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    if direct(layout) {
        return memory::map(layout.size(), layout.align());
    }
    // SAFETY: те же условия, что у alloc.
    unsafe { state().calloc(layout.size(), layout.align()) }
}
pub unsafe fn dealloc(p: *mut u8, layout: Layout) {
    if direct(layout) {
        // SAFETY: System получил блок с той же Layout.
        if !unsafe { memory::unmap(p, layout.size()) } {
            aid::terminate(113);
        }
        return;
    }
    // SAFETY: по контракту System пара указатель/разметка выдана этим аллокатором.
    unsafe { state().free(p, layout.size(), layout.align()) }
}
pub unsafe fn realloc(p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
    let Ok(new) = Layout::from_size_align(size, layout.align()) else {
        return ptr::null_mut();
    };
    if direct(layout) || direct(new) {
        // SAFETY: новая и старая области не пересекаются. При нехватке
        // памяти прежний объект остаётся у вызывающего.
        unsafe {
            let q = alloc(new);
            if !q.is_null() {
                ptr::copy_nonoverlapping(p, q, size.min(layout.size()));
                dealloc(p, layout);
            }
            return q;
        }
    }
    // SAFETY: вызывающий гарантирует соответствие исходной Layout.
    unsafe { state().realloc(p, layout.size(), layout.align(), size) }
}

fn direct(layout: Layout) -> bool {
    layout.size() >= GRANULE && aid::owner() != 0
}
