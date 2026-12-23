// SPDX-License-Identifier: Apache-2.0
//! Супервизор драйверов, сервера терминалов и деревьев сеансов.
#![no_std]
#![no_main]

use aid_abi::Error;
use aid_abi::{obj, rights, sys};
use aid_sys::{call1, exit, start_info, write};
use aid_sys::{failed_with, syscall};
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
    let (clock, topo) = (find(obj::CLOCK), find(obj::TOPOLOGY));
    if clock == 0
        || topo == 0
        || find(obj::BOOT_PACKAGE) == 0
        || find(obj::POWER) == 0
        || find(obj::POOL) == 0
        || mask(devices) & rights::MANAGE != 0
        || !failed_with(
            syscall(sys::DEVICE_CLAIM, [devices, 0, 0, 0]),
            Error::AccessDenied,
        )
        || !failed_with(call1(sys::FB_CLAIM, devices), Error::AccessDenied)
    {
        exit(92);
    }
    write(log, "@supervisor ready=1 claim=0");
    aid_supervisor::serve(&info, log, clock, topo)
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    exit(101)
}
