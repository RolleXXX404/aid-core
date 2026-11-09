//! echo — эхо-сервер IPC в отдельном процессе (веха M2.4). Запускает его init из
//! загрузочного пакета и передаёт capabilities: журнал и точку входа. Ничего другого
//! процесс не получает — окружающей власти нет (раздел 10).
//!
//! Отвечает меткой + 1, словами + 1 и бэджем клиента в последнем слове. Метка
//! `0xffff_0001` — ответить и завершиться; `0xffff_0002` — завершиться без ответа. Метки
//! capabilities (ADR 036) — для проверки их переноса init'ом.
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::AtomicU32;

use aid_abi::{Error, obj, rights, sys};
use aid_sys::{IpcRet, exit, ipc, ipc_caps, ok, start_info, syscall, write};

const LABEL_STOP: u32 = 0xffff_0001;
const LABEL_DIE: u32 = 0xffff_0002;
/// Вернуть пришедшие capabilities ответом: x1 — сколько пришло, x2 — их типы (биты
/// `1 << obj`), за ними — они сами.
const LABEL_CAPS: u32 = 0xffff_0003;
/// Оставить пришедшие capabilities себе; ответ — как у `LABEL_CAPS`, но без них.
const LABEL_KEEP: u32 = 0xffff_0004;
/// Занять свою CSpace копиями журнала до отказа; x1 ответа — сколько копий вышло.
const LABEL_FILL: u32 = 0xffff_0005;
/// Вернуть пришедшие capabilities ответом сразу, ничего с ними не делая: круг замера обычного
/// пути IPC с переносом (AID Labs).
const LABEL_BOUNCE: u32 = 0xffff_0006;
/// Ждать на своём слове `WAIT_ADDR` со сроком x1 нс (значение совпадает — ждёт до срока); x1
/// ответа — статус ожидания: срок таймера на ЦП-ядре сервера взводится или нет (AUD-06).
const LABEL_WAIT: u32 = 0xffff_0007;

/// Слово для `LABEL_WAIT`: всегда 0, будить его некому.
static IDLE_WORD: AtomicU32 = AtomicU32::new(0);

/// Пришедшие capabilities: сколько и каких типов (биты `1 << obj`). Уведомлению с номером
/// `i` среди них — сигнал `1 << i`: так видно, что объект в руках сервера тот самый.
fn touch(r: &IpcRet) -> (usize, u64) {
    let at = usize::from(r.words()).min(r.w.len());
    let n = usize::from(r.caps()).min(r.w.len() - at);
    let mut kinds = 0;
    for (i, &h) in r.w[at..at + n].iter().enumerate() {
        let k = syscall(sys::HANDLE_INSPECT, [h, 0, 0, 0]);
        if !ok(k) {
            continue;
        }
        kinds |= 1 << k[1];
        if k[1] == u64::from(obj::NOTIFICATION) {
            syscall(sys::NOTIFY_SIGNAL, [h, 1 << i, 0, 0]);
        }
    }
    (n, kinds)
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
            label @ (LABEL_CAPS | LABEL_KEEP) => {
                let (n, kinds) = touch(&r);
                let back = if label == LABEL_CAPS {
                    n.min(usize::from(aid_abi::ipc::CAPS_MAX))
                } else {
                    0
                };
                let at = usize::from(r.words());
                let mut w = [n as u64, kinds, 0, 0, 0, 0, 0];
                w[2..2 + back].copy_from_slice(&r.w[at..at + back]);
                r = ipc_caps(sys::IPC_REPLY_RECV, ep, label + 1, 2, back as u8, w);
            }
            LABEL_BOUNCE => {
                let at = usize::from(r.words()).min(r.w.len());
                let n = usize::from(r.caps())
                    .min(r.w.len() - at)
                    .min(usize::from(aid_abi::ipc::CAPS_MAX));
                let mut w = [0u64; 7];
                w[..n].copy_from_slice(&r.w[at..at + n]);
                r = ipc_caps(sys::IPC_REPLY_RECV, ep, LABEL_BOUNCE + 1, 0, n as u8, w);
            }
            LABEL_WAIT => {
                let st = syscall(
                    sys::WAIT_ADDR,
                    [IDLE_WORD.as_ptr() as u64, 0, r.w[0], 0],
                )[0];
                r = ipc(sys::IPC_REPLY_RECV, ep, LABEL_WAIT + 1, 1, [st, 0, 0, 0, 0, 0, 0]);
            }
            LABEL_FILL => {
                let mut n = 0;
                while ok(syscall(
                    sys::HANDLE_DUP,
                    [log, u64::from(rights::SAME), 0, 0],
                )) {
                    n += 1;
                }
                r = ipc(
                    sys::IPC_REPLY_RECV,
                    ep,
                    LABEL_FILL + 1,
                    1,
                    [n, 0, 0, 0, 0, 0, 0],
                );
            }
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
