// SPDX-License-Identifier: Apache-2.0
//! aid-qr — журнал ядра на экране QR-кодами (ADR 049): на плате без UART и без ОЗУ,
//! переживающей сброс, вывод ядра снимают камерой с экрана. Журнал сжимается (`deflate`),
//! режется на страницы с заголовком (`page_header`) и рисуется QR-символами (`qr`); на хосте
//! страницы собираются по номерам, сверяется CRC32 и распаковывается inflate.
//!
//! Без `unsafe` и без кучи: вся рабочая память — у вызывающего (в ядре — статические буферы).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod deflate;
pub mod qr;

/// Верхний предел несжатой копии журнала для экрана.
pub const COPY_MAX: usize = 256 << 10;

/// При нехватке места оставляем целые строки в начале и конце журнала.
/// Разрез посреди многобайтного знака сделал бы весь результат нечитаемым.
/// Хвост пользовательской строки не должен стать самостоятельной строкой события.
pub fn copy_log(out: &mut [u8], len: usize, mut read: impl FnMut(usize) -> u8) -> usize {
    if len <= out.len() {
        for (i, b) in out[..len].iter_mut().enumerate() {
            *b = read(i);
        }
        return len;
    }
    const GAP: &[u8] = b"[aid.qr: middle of the log skipped]\n";
    let Some(room) = out.len().checked_sub(GAP.len()) else {
        return 0;
    };
    let head = (out.len() / 4).min(room);
    let mut at = 0;
    for (i, b) in out[..head].iter_mut().enumerate() {
        *b = read(i);
        if *b == b'\n' {
            at = i + 1;
        }
    }
    out[at..at + GAP.len()].copy_from_slice(GAP);
    at += GAP.len();
    let mut start = len - (out.len() - at);
    while start < len && read(start - 1) != b'\n' {
        start += 1;
    }
    for i in start..len {
        out[at] = read(i);
        at += 1;
    }
    at
}

/// CRC32 (IEEE 802.3, как у zlib): отражённый многочлен 0xEDB88320.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Подпись страницы журнала.
pub const PAGE_MAGIC: [u8; 2] = *b"AQ";
/// Версия разметки страницы.
pub const PAGE_VERSION: u8 = 1;
/// Длина заголовка страницы.
pub const PAGE_HEADER: usize = 19;

/// Заголовок страницы: подпись, версия, сеанс (одинаков у всех страниц одного показа), номер
/// страницы и их число, длина всего сжатого журнала и его CRC32 (little-endian). По нему хост
/// собирает страницы из кадров видео в любом порядке и проверяет целость.
pub fn page_header(session: u32, page: u16, pages: u16, total: u32, crc: u32) -> [u8; PAGE_HEADER] {
    let mut h = [0u8; PAGE_HEADER];
    h[..2].copy_from_slice(&PAGE_MAGIC);
    h[2] = PAGE_VERSION;
    h[3..7].copy_from_slice(&session.to_le_bytes());
    h[7..9].copy_from_slice(&page.to_le_bytes());
    h[9..11].copy_from_slice(&pages.to_le_bytes());
    h[11..15].copy_from_slice(&total.to_le_bytes());
    h[15..19].copy_from_slice(&crc.to_le_bytes());
    h
}

#[cfg(test)]
mod tests;
