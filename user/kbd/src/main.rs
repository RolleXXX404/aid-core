// SPDX-License-Identifier: Apache-2.0
//! Клавиатура Э5. От устройства к экранному драйверу идут только
//! проверенные события клавиш. Сокращения оболочки обрабатывает tty.

#![no_std]
#![no_main]

use aid_abi::term::device::FromDriver;
use aid_term::keyboard::{self, Keyboard, Press};
use aid_virtio::Device;

fn serve(dev: &mut Device) -> ! {
    let mut config = [0; keyboard::CONFIG_BYTES];
    dev.input_config(keyboard::SELECT, keyboard::SUBSEL, &mut config);
    if !keyboard::is_keyboard(&config) {
        dev.fail("kbd — устройство не сообщает клавиши клавиатуры");
    }
    dev.input_config(keyboard::SELECT, keyboard::EV_LED, &mut config);
    let supported = keyboard::led_mask(&config);
    let mut keyboard = Keyboard::default();
    dev.input_loop(supported, |packet, out| {
        let msg = keyboard.event(packet).and_then(|press| match press {
            Press::Key(k) => FromDriver::Keys(k).encode(out),
            Press::Break => FromDriver::Break.encode(out),
        });
        (msg, keyboard.indicators())
    })
}

/// # Safety
/// x0 — стартовое сообщение ядра. init отображает память очередей
/// по vm::MAP_BASE и удерживает её до подтверждённого сброса.
/// Отдельное отображение кольца событий сохраняется до выхода драйвера.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: контракт точки входа совпадает с контрактом транспорта.
    unsafe { aid_virtio::run(start, aid_virtq::input::ID, 0, 2, serve) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    aid_virtio::abort()
}
