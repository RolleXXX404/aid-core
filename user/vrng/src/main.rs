// SPDX-License-Identifier: Apache-2.0
//! Источник байтов в EL0. Устройство не оценивает качество энтропии для ядра.
//! https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html §5.4

#![no_std]
#![no_main]

use aid_abi::{channel, entropy};
use aid_virtio::Device;

fn serve(d: &mut Device) -> ! {
    let mut request = [0; channel::DATA_MAX];
    let mut bytes = [0; entropy::MAX_BYTES];
    let mut short_seen = false;
    d.ready();
    loop {
        let n = d.receive(&mut request);
        let Some(size) = entropy::requested(&request[..n]) else {
            d.reply(&[]);
            continue;
        };
        let mut at = 0;
        while at < size {
            // §5.4.6.1. Только доступный устройству для записи дескриптор.
            // Число полученных байтов определяется записью в used, а не ёмкостью.
            d.submit(0, &[], size - at);
            let n = d.complete(0, &mut bytes[at..size]);
            if n == 0 {
                d.fail("vrng получил пустое завершение");
            }
            at += n;
            if at < size && !short_seen {
                short_seen = true;
                d.log("vrng получил короткий ответ устройства");
            }
        }
        d.reply(&bytes[..size]);
    }
}

/// # Safety
/// x0 указывает на стартовое сообщение ядра. init отображает память очередей
/// по vm::MAP_BASE и не снимает отображение до завершения драйвера.
/// Кольцо событий получает отдельное отображение на тот же срок.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: гарантии точки входа совпадают с контрактом транспорта.
    unsafe { aid_virtio::run(start, entropy::DEVICE_ID, 0, 1, serve) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    aid_virtio::abort()
}
