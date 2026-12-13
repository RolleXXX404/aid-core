// SPDX-License-Identifier: Apache-2.0
//! probe — программа для проверки исключений как сообщений (веха M2.5). Сообщает init о
//! запуске, выполняет точку останова `brk` и, если обработчик продолжил её, сообщает и
//! об этом. Что будет с процессом после точки останова, решает обработчик (раздел 8.4).
//! Если init ответил на «запущен» capability на сам процесс, probe сначала заводит второй
//! поток, который ждёт вечно: завершение процесса обязано снять и его.
#![no_std]
#![no_main]

use core::arch::asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::{obj, sys};
use aid_sys::{call1, exit, ipc, new_handle, start_info, syscall, write};

/// Метки сообщений init: «запущен» и «продолжил после точки останова».
const HELLO: u32 = 1;
const DONE: u32 = 2;

const STACK_BYTES: usize = 8 * 1024;

#[repr(align(16))]
struct Stack(UnsafeCell<[u8; STACK_BYTES]>);

// SAFETY: стек отдаётся единственному потоку-помощнику, основной поток его не трогает.
unsafe impl Sync for Stack {}

static STACK: Stack = Stack(UnsafeCell::new([0; STACK_BYTES]));
static WAITING: AtomicU32 = AtomicU32::new(0);

/// Помощник: ждёт уведомление, которое никто не подаст, — снять его может только
/// завершение процесса.
extern "C" fn waiter(notif: u64) -> ! {
    WAITING.store(1, Ordering::Release);
    call1(sys::NOTIFY_WAIT, notif);
    exit(93)
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(log), Some(ep)) = (info.find(obj::LOG), info.find(obj::ENDPOINT)) else {
        exit(91)
    };
    let (log, ep) = (u64::from(log), u64::from(ep));
    let hello = ipc(sys::IPC_CALL, ep, HELLO, 0, [0; 7]);
    let me = hello.w[0];
    if hello.status == 0 && me != 0 {
        let notif = new_handle(call1(sys::NOTIFY_CREATE, 0));
        let top = STACK.0.get() as u64 + STACK_BYTES as u64;
        let th = new_handle(syscall(
            sys::THREAD_CREATE,
            [me, waiter as *const () as u64, top, notif],
        ));
        call1(sys::THREAD_START, th);
        while WAITING.load(Ordering::Acquire) == 0 {
            call1(sys::THREAD_YIELD, 0);
        }
        // Дать помощнику дойти до ожидания в ядре.
        for _ in 0..64 {
            call1(sys::THREAD_YIELD, 0);
        }
        write(log, "probe: второй поток ждёт");
    }
    write(log, "probe: точка останова");
    // SAFETY: точка останова лишь передаёт управление обработчику исключений; память и
    // регистры она не меняет.
    unsafe { asm!("brk #0x77", options(nomem, nostack)) };
    write(log, "probe: продолжил после точки останова");
    ipc(sys::IPC_CALL, ep, DONE, 0, [0; 7]);
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
