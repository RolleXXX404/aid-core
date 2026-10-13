//! shm — проверка общей памяти (веха M2.6). Родитель отображает объект памяти в адресное
//! пространство этой программы и сообщает адрес; программа суммирует слова, записанные
//! родителем в первые 4 КиБ, кладёт сумму в слово по смещению 8 КиБ и отвечает суммой.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::{obj, sys};
use aid_sys::{exit, ipc, start_info, write};

/// Метки сообщений родителю: «где память» и «сумма готова».
const WHERE: u32 = 1;
const DONE: u32 = 2;
const WORDS: usize = 512;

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
    let base = ipc(sys::IPC_CALL, ep, WHERE, 0, [0; 7]).w[0];
    if base == 0 {
        exit(92);
    }
    let words = base as *mut u64;
    let mut sum = 0u64;
    for i in 0..WORDS {
        // SAFETY: родитель отобразил сюда объект памяти (RW) размером не меньше 64 КиБ.
        sum = sum.wrapping_add(unsafe { words.add(i).read_volatile() });
    }
    // SAFETY: смещение 8 КиБ — внутри того же отображения.
    unsafe { words.add(1024).write_volatile(sum) };
    write(log, "shm: сумма общей памяти посчитана");
    ipc(sys::IPC_CALL, ep, DONE, 1, [sum, 0, 0, 0, 0, 0, 0]);
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
