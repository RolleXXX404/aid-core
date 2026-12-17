// SPDX-License-Identifier: Apache-2.0
//! shm — проверка общей памяти (веха M2.6, ADR 057). Родитель отображает объект памяти в
//! адресное пространство этой программы и сообщает адрес; программа суммирует слова, записанные
//! родителем в первые 4 КиБ, кладёт сумму в слово по смещению 8 КиБ и отвечает суммой.
//!
//! Затем — общая память и `MANAGE` (ADR 057): родитель передаёт capability на тот же объект без
//! `MANAGE`; программа проверяет, что `MEMOBJ_DECOMMIT`, `MEMOBJ_COMMIT`, `MEMOBJ_RESIZE` и
//! закрепление кольцом (`RING_CREATE`, AUD-07) с ней
//! отказывают (`ACCESS_DENIED`), а отображение работает. Родитель возвращает память объекта;
//! копия ядра из отображения программы — `WOULD_FAULT`, прямое обращение — исключение (ядро
//! завершает процесс с кодом −11): освобождённых кадров программа не видит.
#![no_std]
#![no_main]

mod pagecheck;

use core::panic::PanicInfo;

use aid_abi::{Error, obj, sys, vm};
use aid_sys::{exit, ipc, start_info, syscall, write};

/// Метки сообщений родителю: «где память», «сумма готова», «итог прав», «итог после возврата».
const WHERE: u32 = 1;
const DONE: u32 = 2;
const RIGHTS: u32 = 3;
const AFTER: u32 = 4;
const WORDS: usize = 512;

fn denied(r: [u64; 4]) -> bool {
    r[0] as i64 == Error::AccessDenied.status()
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
    if let (Some(channel), Some(pool)) = (info.find(obj::CHANNEL), info.find(obj::POOL)) {
        pagecheck::run(channel.into(), pool.into());
    }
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
    // Ответ на «сумма готова» несёт capability на тот же объект — без MANAGE.
    let r = ipc(sys::IPC_CALL, ep, DONE, 1, [sum, 0, 0, 0, 0, 0, 0]);
    let weak = r.w[0];
    if r.status != 0 || weak == 0 {
        exit(93);
    }
    let a = vm::ALIGN;
    let no_manage = denied(syscall(sys::MEMOBJ_DECOMMIT, [weak, 0, a, 0]))
        && denied(syscall(sys::MEMOBJ_COMMIT, [weak, 0, a, 0]))
        && denied(syscall(sys::MEMOBJ_RESIZE, [weak, 2 * a, 0, 0]))
        && call_info(weak)[1] == a;
    // Закрепить чужой объект кольцом (страницы кольца отдаются ядру — объект больше не вернул
    // бы память) без MANAGE нельзя (AUD-07); вышло — кольцо закрыто, но объект уже закреплён.
    let ring = syscall(sys::RING_CREATE, [weak, 16, 0, 0]);
    if ring[0] == 0 {
        syscall(sys::HANDLE_CLOSE, [ring[1], 0, 0, 0]);
    }
    let no_manage = no_manage && denied(ring);
    // SAFETY: отображение ещё на месте (родитель вернёт память только после этого сообщения).
    let still = unsafe { words.add(1024).read_volatile() } == sum;
    // Родитель вернёт память объекта, пока ждёт этот вызов, и ответит.
    ipc(
        sys::IPC_CALL,
        ep,
        RIGHTS,
        1,
        [u64::from(no_manage && still), 0, 0, 0, 0, 0, 0],
    );
    // Копия ядра из отображения — WOULD_FAULT: страницы больше нет.
    let copy = syscall(sys::DEBUG_WRITE, [log, base, 8, 0])[0] as i64;
    ipc(sys::IPC_CALL, ep, AFTER, 1, [copy as u64, 0, 0, 0, 0, 0, 0]);
    // Прямое обращение — исключение: ядро завершает процесс (−11). Дойти до выхода нельзя.
    // SAFETY: обращение и должно отказать; без обработчика исключений процесс завершается.
    let leaked = unsafe { words.read_volatile() };
    write(log, "shm: ПРОВАЛ — прочитана возвращённая память");
    exit(94 + (leaked & 1))
}

fn call_info(h: u64) -> [u64; 4] {
    syscall(sys::MEMOBJ_INFO, [h, 0, 0, 0])
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
