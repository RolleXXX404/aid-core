// SPDX-License-Identifier: Apache-2.0
//! Менеджер устройств. Запрос и ответ проходят по закрытому каналу с супервизором.
#![no_std]
#![no_main]

use aid_abi::manager::Request;
use aid_abi::{obj, rights, sys};
use aid_sys::message;
use aid_sys::{call1, exit, start_info, write};
use core::panic::PanicInfo;

fn mask(h: u64) -> u32 {
    let [st, _, bits, _] = call1(sys::HANDLE_INSPECT, h);
    if st == 0 { bits as u32 } else { 0 }
}

/// # Safety
/// Ядро передало в x0 указатель на полное стартовое сообщение EL0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт входа совпадает с контрактом start_info.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let find = |kind| info.find(kind).map(u64::from).unwrap_or(0);
    let (log, devices, control) = (find(obj::LOG), find(obj::DEVICES), find(obj::CHANNEL));
    if log == 0 || devices == 0 || control == 0 || mask(control) & rights::TRANSFER != 0 {
        exit(91);
    }
    let expected = rights::MANAGE | rights::INSPECT;
    if mask(devices) != expected
        || [
            obj::BOOT_PACKAGE,
            obj::POWER,
            obj::DMA,
            obj::DIAG,
            obj::TRACE,
        ]
        .into_iter()
        .any(|k| find(k) != 0)
    {
        exit(92);
    }
    write(log, "@devmgr ready=1 claim=1 dma=0 power=0");
    let mut packet = message::Message::new();
    let mut previous = 0;
    loop {
        match packet.read(control, true) {
            Ok(()) => {}
            Err(aid_abi::Error::PeerClosed) => exit(0),
            Err(_) => exit(93),
        }
        let Some(q) = Request::parse(packet.data(), packet.caps().len()) else {
            exit(94)
        };
        if q.serial <= previous {
            exit(94);
        }
        previous = q.serial;
        let sent = match aid_devmgr::acquire(devices, q) {
            Ok(grant) => {
                #[cfg(debug_assertions)]
                if info.args() == b"fail-claim\0" {
                    write(log, "@devmgr fault=after-claim");
                    // Аварийный выход до отправки. Право на устройство
                    // возвращает разбор CSpace процесса, не Drop.
                    exit(95);
                }
                grant.send(control, q)
            }
            Err(e) => message::send(control, &q.reply(Err(e)), &[]),
        };
        if sent.is_err() {
            exit(96);
        }
    }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    exit(101)
}
