// SPDX-License-Identifier: Apache-2.0
//! chan — проверка каналов (веха M3.1). Ждёт сообщение в канале: данные и capability
//! точки входа. Вызывает по ней отправителя (длина данных — в слове), затем отвечает в
//! канал строкой «pong».
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::{channel, obj, sys};
use aid_sys::{exit, ipc, start_info, syscall8, write};

/// Метка вызова отправителю: «сообщение получено».
const GOT: u32 = 7;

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
    let (Some(log), Some(ch)) = (info.find(obj::LOG), info.find(obj::CHANNEL)) else {
        exit(91)
    };
    let (log, ch) = (u64::from(log), u64::from(ch));
    let mut buf = [0u8; 64];
    let mut handles = [0u32; channel::CAPS_MAX];
    let [st, len, ncaps, _] = syscall8(
        sys::CHANNEL_READ,
        [
            ch,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            handles.as_mut_ptr() as u64,
            handles.len() as u64,
            channel::WAIT,
            0,
            0,
        ],
    );
    if st != 0 || ncaps != 1 {
        exit(92);
    }
    write(log, "chan: сообщение с capability получено");
    // Полученная capability — точка входа отправителя.
    ipc(
        sys::IPC_CALL,
        u64::from(handles[0]),
        GOT,
        1,
        [len, 0, 0, 0, 0, 0, 0],
    );
    let pong = b"pong";
    let [st, _, _, _] = syscall8(
        sys::CHANNEL_WRITE,
        [ch, pong.as_ptr() as u64, pong.len() as u64, 0, 0, 0, 0, 0],
    );
    exit(if st == 0 { 0 } else { 93 })
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
