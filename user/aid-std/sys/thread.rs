// SPDX-License-Identifier: Apache-2.0
//! Потоки EL0 на собственных стеках. Завершившийся поток не
//! снимает отображение, в котором всё ещё находится его SP.
use crate::sys::{aid, aid_memory as memory, thread_local::key};
use crate::{
    ffi::CStr,
    io,
    num::NonZero,
    sync::{Arc, Mutex},
    thread::ThreadInit,
    time::Duration,
};
use aid_abi::{sys, thread_state};
use aid_sys::{call1, ok, syscall};
use core::sync::atomic::{AtomicU32, Ordering};

pub const DEFAULT_MIN_STACK_SIZE: usize = 256 * 1024;
struct Resources {
    handle: u64,
    base: usize,
    bytes: usize,
    done: Arc<AtomicU32>,
}

struct Task {
    init: Box<ThreadInit>,
    done: Arc<AtomicU32>,
}

impl Resources {
    fn dead(&self) -> bool {
        let [status, state, code, _] = call1(sys::THREAD_INFO, self.handle);
        if status != 0 || state == thread_state::DEAD && code != 0 {
            aid::terminate(114);
        }
        state == thread_state::DEAD
    }
    fn release(self) {
        call1(sys::HANDLE_CLOSE, self.handle);
        // SAFETY: release вызывается только после Dead или отказа старта.
        if !unsafe { memory::unmap(self.base as *mut u8, self.bytes) } {
            aid::terminate(115);
        }
    }
}

// На каждый стек требуется один из 32 слотов отображений процесса.
// Пока стек не снят, повторно занять его слот нельзя.
static DETACHED: Mutex<[Option<Resources>; 32]> = Mutex::new([const { None }; 32]);

fn reap() {
    let mut list = DETACHED.lock().unwrap_or_else(|e| e.into_inner());
    for slot in &mut *list {
        if slot.as_ref().is_some_and(Resources::dead)
            && let Some(r) = slot.take()
        {
            r.release();
        }
    }
}

pub struct Thread(Option<Resources>);
impl Thread {
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Self> {
        reap();
        let process = aid::owner();
        if process == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let bytes = stack
            .max(2 * memory::PAGE)
            .checked_next_multiple_of(memory::PAGE)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let done = Arc::new(AtomicU32::new(0));
        let task = Box::new(Task {
            init,
            done: done.clone(),
        });
        let base = memory::map(bytes, memory::PAGE);
        if base.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let raw = Box::into_raw(task);
        let [st, h, _, _] = syscall(
            sys::THREAD_CREATE,
            [
                process,
                entry as *const () as u64,
                (base.addr() + bytes) as u64,
                raw as u64,
            ],
        );
        if st != 0 || !ok(call1(sys::THREAD_START, h)) {
            if st == 0 {
                call1(sys::HANDLE_CLOSE, h);
            }
            // SAFETY: поток не стал исполняемым. Владение сообщением и
            // отображением осталось у создателя.
            unsafe {
                drop(Box::from_raw(raw));
                if !memory::unmap(base, bytes) {
                    aid::terminate(116);
                }
            }
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        Ok(Self(Some(Resources {
            handle: h,
            base: base.addr(),
            bytes,
            done,
        })))
    }
    pub fn join(mut self) {
        let Some(r) = self.0.take() else {
            return;
        };
        while !r.dead() {
            if r.done.load(Ordering::Acquire) == 0 {
                syscall(sys::WAIT_ADDR, [r.done.as_ptr() as u64, 0, 10_000_000, 0]);
            } else {
                call1(sys::THREAD_YIELD, 0);
            }
        }
        if r.done.load(Ordering::Acquire) == 0 {
            aid::terminate(117);
        }
        r.release();
        reap();
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        if let Some(r) = self.0.take() {
            if r.dead() {
                r.release();
                return;
            }
            let mut list = DETACHED.lock().unwrap_or_else(|e| e.into_inner());
            let Some(slot) = list.iter_mut().find(|s| s.is_none()) else {
                aid::terminate(118);
            };
            *slot = Some(r);
        }
    }
}

#[inline(never)]
fn invoke(task: Box<Task>) {
    let Task { init, done } = *task;
    init.init()();
    done.store(1, Ordering::Release);
    syscall(sys::WAKE_ADDR, [done.as_ptr() as u64, 1, 0, 0]);
}
extern "C" fn entry(p: *mut Task) -> ! {
    key::with_tls(|| {
        // SAFETY: успешно запущенный поток — единственный владелец пакета.
        invoke(unsafe { Box::from_raw(p) });
    });
    aid_sys::exit(0)
}

pub fn yield_now() {
    call1(sys::THREAD_YIELD, 0);
    reap();
}
pub fn sleep(d: Duration) {
    aid::sleep(d);
    reap();
}
pub fn available_parallelism() -> io::Result<NonZero<usize>> {
    let count = aid::parallelism();
    NonZero::new(count).ok_or(io::Error::UNKNOWN_THREAD_COUNT)
}
pub fn current_os_id() -> Option<u64> {
    None
}
pub fn set_name(_: &CStr) {}
