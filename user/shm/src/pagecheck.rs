// SPDX-License-Identifier: Apache-2.0
//! Режим проверки пейджера. Родитель заранее отображает четыре области
//! vm::ALIGN, затем по каналу просит выполнить одно обращение к памяти.
//! Сигнал до обращения позволяет проверить одновременное ожидание.

use aid_abi::{Error, sys, vm};
use aid_sys::{
    call1, exit,
    message::{Message, send},
    new_handle, syscall,
};

pub fn run(end: u64, pool: u64) -> ! {
    let mut m = Message::new();
    loop {
        match m.read(end, true) {
            Err(Error::PeerClosed) => exit(0),
            Err(_) => exit(92),
            Ok(()) => {}
        }
        if !m.caps().is_empty() {
            exit(93);
        }
        if m.data() == b"offer" {
            // Отдаём оба дескриптора. Уход создателя при открытом
            // порте всё равно должен разбудить ждущих клиентов.
            let port = new_handle(call1(sys::PORT_CREATE, 0));
            let mo = new_handle(syscall(sys::MEMOBJ_PAGED, [pool, 4 * vm::ALIGN, port, 1]));
            if mo == 0 || send(end, b"offer", &[mo as u32, port as u32]).is_err() {
                exit(94);
            }
            continue;
        }
        let ([a, b], []) = m.data().as_chunks::<8>() else {
            exit(95)
        };
        let off = u64::from_le_bytes(*a);
        let value = u64::from_le_bytes(*b);
        if off >= 4 * vm::ALIGN || !off.is_multiple_of(8) || send(end, b"entered", &[]).is_err() {
            exit(96);
        }
        let ptr = (vm::MAP_BASE + off) as *mut u64;
        // SAFETY: родитель до команды отобразил запрошенный адрес, для
        // чтения файла всегда value == 0. Выравнивание проверено выше.
        // В проверках отказа ожидается исключение при обращении в EL0.
        let result = unsafe {
            if value != 0 {
                ptr.write_volatile(value);
            }
            ptr.read_volatile()
        };
        if send(end, &result.to_le_bytes(), &[]).is_err() {
            exit(97);
        }
    }
}
