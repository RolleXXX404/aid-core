// SPDX-License-Identifier: Apache-2.0
//! Канал запуска Wasm в EL0. В загрузочный пакет заглядывает родитель.
//! Ребёнок получает только закрытый на запись канал с одним модулем.
#![forbid(unsafe_code)]

use crate::{call1, message, new_handle, syscall, syscall8};
use aid_abi::{Error, channel, rights, sys};

pub const MODULE: &str = "wasi.wasm";
pub const MAX_CODE: usize = 12 * 1024;
pub const ENTROPY: usize = 32;
const HEADER: usize = 8;
const MAGIC: &[u8] = b"AW01";
const _: () = assert!(MAX_CODE + HEADER + ENTROPY <= 16 * 1024);
const _: () = assert!(MAX_CODE.div_ceil(channel::DATA_MAX) < channel::QUEUE);

/// Модуль укладывается до старта: если не хватает места, запуск
/// отменяется до публикации ребёнка. Нет права на пакет или устройство.
pub fn source(pkg: u64, entropy: Option<&[u8; ENTROPY]>) -> Option<u64> {
    let [0, tx, rx, _] = call1(sys::CHANNEL_CREATE, 0) else {
        return None;
    };
    let complete = fill(pkg, tx, entropy);
    call1(sys::HANDLE_CLOSE, tx);
    let handle = if complete {
        new_handle(syscall(
            sys::HANDLE_DUP,
            [rx, u64::from(rights::READ | rights::TRANSFER), 0, 0],
        ))
    } else {
        0
    };
    call1(sys::HANDLE_CLOSE, rx);
    (handle != 0).then_some(handle)
}

fn fill(pkg: u64, tx: u64, entropy: Option<&[u8; ENTROPY]>) -> bool {
    let mut buffer = [0; channel::DATA_MAX];
    let mut at = 0;
    let mut total = 0;
    loop {
        let [0, n, size, _] = syscall8(
            sys::BOOTPKG_READ,
            [
                pkg,
                MODULE.as_ptr() as u64,
                MODULE.len() as u64,
                at,
                buffer.as_mut_ptr() as u64,
                buffer.len() as u64,
                0,
                0,
            ],
        ) else {
            return false;
        };
        if n == 0 || size > MAX_CODE as u64 || n > buffer.len() as u64 || at + n > size {
            return false;
        }
        if at == 0 {
            total = size;
            let mut first = [0; HEADER + ENTROPY];
            first[..4].copy_from_slice(MAGIC);
            first[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            let len = if let Some(bytes) = entropy {
                first[HEADER..].copy_from_slice(bytes);
                first.len()
            } else {
                HEADER
            };
            if message::send(tx, &first[..len], &[]).is_err() {
                return false;
            }
        }
        if total != size || message::send(tx, &buffer[..n as usize], &[]).is_err() {
            return false;
        }
        at += n;
        if at == total {
            return true;
        }
    }
}

/// Не ждём данных от отправителя: весь канал готов до PROCESS_SPAWN.
pub fn receive(end: u64, code: &mut [u8], entropy: &mut [u8; ENTROPY]) -> Option<(usize, usize)> {
    let mut msg = message::Message::new();
    msg.read(end, false).ok()?;
    let header = msg.data();
    if !msg.caps().is_empty() || header.get(..4)? != MAGIC {
        return None;
    }
    let len = u32::from_le_bytes(header.get(4..8)?.try_into().ok()?) as usize;
    let random = match header.get(HEADER..)? {
        [] => 0,
        bytes if bytes.len() == ENTROPY => {
            entropy.copy_from_slice(bytes);
            ENTROPY
        }
        _ => return None,
    };
    if !(1..=MAX_CODE).contains(&len) {
        return None;
    }
    for part in code.get_mut(..len)?.chunks_mut(channel::DATA_MAX) {
        msg.read(end, false).ok()?;
        if !msg.caps().is_empty() || msg.data().len() != part.len() {
            return None;
        }
        part.copy_from_slice(msg.data());
    }
    (msg.read(end, false) == Err(Error::PeerClosed)).then_some((len, random))
}
