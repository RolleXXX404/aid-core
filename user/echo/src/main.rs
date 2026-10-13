//! echo — эхо-сервер IPC в отдельном процессе (веха M2.4). Запускает его init из
//! загрузочного пакета и передаёт capabilities: журнал и точку входа. Ничего другого
//! процесс не получает — окружающей власти нет (раздел 10).
//!
//! Отвечает меткой + 1, словами + 1 и бэджем клиента в последнем слове. Метка
//! `0xffff_0001` — ответить и завершиться; `0xffff_0002` — завершиться без ответа.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::{Error, obj, sys};
use aid_sys::{exit, ipc, start_info, write};

const LABEL_STOP: u32 = 0xffff_0001;
const LABEL_DIE: u32 = 0xffff_0002;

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
    write(log, "echo: процесс запущен, жду вызовов");
    let mut r = ipc(sys::IPC_RECV, ep, 0, 0, [0; 7]);
    loop {
        if r.status != 0 {
            exit(if r.status == Error::PeerClosed.status() {
                0
            } else {
                1
            });
        }
        match r.label() {
            LABEL_STOP => {
                ipc(sys::IPC_REPLY, 0, LABEL_STOP, 0, [0; 7]);
                exit(0)
            }
            LABEL_DIE => exit(7),
            label => {
                let mut w = r.w;
                for x in &mut w[..6] {
                    *x = x.wrapping_add(1);
                }
                w[6] = r.badge;
                r = ipc(sys::IPC_REPLY_RECV, ep, label.wrapping_add(1), 7, w);
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
