// SPDX-License-Identifier: Apache-2.0
//! Одна пара очередей virtio-net в EL0. Протокол кадров — aid_abi::ethernet.
//! https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html §5.1

#![no_std]
#![no_main]

use aid_abi::{
    channel,
    ethernet::{self as eth, Request},
};
use aid_virtio::Device;
use aid_virtq::net;

const F_MAC: u64 = 1 << 5;
// Разрешаем устройству сообщать число использованных буферов. Для одного
// обычного кадра место предоставляется целиком, num_buffers должен быть 1.
const F_MRG_RXBUF: u64 = 1 << 15;
const RX: usize = 0;
const TX: usize = 1;
const CAP: usize = net::HEADER + eth::MAX_FRAME;

fn serve(d: &mut Device) -> ! {
    if d.features() & F_MAC == 0 {
        d.fail("vnet — устройство не сообщило MAC");
    }
    let mut mac = [0; 6];
    d.config(&mut mac);
    if mac == [0; 6] || mac[0] & 1 != 0 {
        d.fail("vnet — неверный адрес интерфейса");
    }
    let mut request = [0; channel::DATA_MAX];
    let mut packet = [0; CAP];
    d.submit(RX, &[], CAP);
    d.ready();
    loop {
        let n = d.receive(&mut request);
        match eth::parse(&request[..n]) {
            Some(Request::Info) => d.reply(&mac),
            Some(Request::Transmit(data)) if data[6..12] == mac => {
                let len = net::HEADER + data.len();
                packet[..net::HEADER].fill(0);
                packet[net::HEADER..len].copy_from_slice(data);
                d.submit(TX, &packet[..len], 0);
                d.complete(TX, &mut []);
                d.reply(&[1]);
            }
            Some(Request::Receive) => {
                if let Some(n) = d.try_complete(RX, &mut packet) {
                    let Some(frame) = net::receive(&packet[..n]) else {
                        d.fail(if n < net::HEADER + eth::HEADER {
                            "vnet — неполный кадр"
                        } else if packet[0] != 0 || packet[1] != 0 {
                            "vnet — не согласованные с драйвером флаги"
                        } else if packet[10..12] == [0, 0] {
                            "vnet — устройство вернуло num_buffers=0"
                        } else {
                            "vnet — кадр занял больше одного буфера"
                        });
                    };
                    // Буфер клиента здесь — копия. Следующий кадр уже можно принять.
                    d.submit(RX, &[], CAP);
                    d.reply(frame);
                } else {
                    d.reply(&[]);
                }
            }
            _ => d.reply(&[0]),
        }
    }
}

/// # Safety
/// x0 и объект очередей по vm::MAP_BASE предоставляет супервизор до старта обмена.
/// Кольцо событий отображено отдельно до выхода драйвера.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт точки входа совпадает с контрактом транспорта.
    unsafe { aid_virtio::run(start, eth::DEVICE_ID, F_MAC | F_MRG_RXBUF, 2, serve) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    aid_virtio::abort()
}
