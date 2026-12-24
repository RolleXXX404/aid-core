// SPDX-License-Identifier: Apache-2.0
//! Журнал на экране QR-кодами (`aid.qr=1`, ADR 049). На Orange Pi 6 Plus ОЗУ обнуляется при
//! любом сбросе (ADR 048), адаптера UART нет: в конце работы ядро сжимает свой журнал (буфер
//! `aid.log=esp`), режет на страницы с заголовком (`aid_qr::page_header`) и показывает их на
//! экране по кругу; камера снимает видео, хост (`cargo aidctl qr`) собирает страницы, сверяет
//! CRC32 и распаковывает журнал. Прошивку и накопители не трогает.
#![forbid(unsafe_code)]

use aid_qr::{deflate, qr};

use crate::lock::SpinLock;
use crate::{arch, bootargs, console, kprintln};

/// Уровень коррекции и выбор версии символа: наибольшая до v30, у которой модуль на экране —
/// не меньше 6 пикселей (1920×1080 — v30 по 7 пикселей, ~1,3 КиБ на страницу; 1024×768 — v25).
/// Имитация съёмки камерой (наклон 15%, размытие, кадр 1280, JPEG q50) читается от 5 пикселей.
const ECC: qr::Ecc = qr::Ecc::M;
const MODULE_MIN: usize = 6;
const VERSION_MIN: u8 = 10;
const VERSION_MAX: u8 = 30;
/// Сколько держать страницу и сколько раз пройти все страницы.
const HOLD_MS: u64 = 2000;
const PASSES: u32 = 3;
/// Копия журнала и сжатый журнал (длиннее — начало и конец, `console::memlog_copy`).
const COPY_MAX: usize = aid_qr::COPY_MAX;
const OUT_MAX: usize = 128 << 10;
/// Наибольшая страница: заголовок и кусок (ёмкость v30-M с запасом).
const PAGE_MAX: usize = 2048;

struct State {
    copy: [u8; COPY_MAX],
    out: [u8; OUT_MAX],
    page: [u8; PAGE_MAX],
    deflate: deflate::Work,
    qr: qr::Work,
    matrix: qr::Matrix,
}

/// Буферы — в .bss (нули); берёт только завершающее ЦП-ядро (страж конца работы).
static STATE: SpinLock<State> = SpinLock::new(State {
    copy: [0; COPY_MAX],
    out: [0; OUT_MAX],
    page: [0; PAGE_MAX],
    deflate: deflate::Work::new(),
    qr: qr::Work::new(),
    matrix: qr::Matrix::new(),
});

fn wait_ms(ms: u64) {
    let ticks = arch::counter_freq().saturating_mul(ms) / 1000;
    let until = arch::counter().saturating_add(ticks);
    while arch::counter() < until {
        core::hint::spin_loop();
    }
}

/// Показать журнал QR-кодами (если `aid.qr=1`). Нужны буфер журнала (`aid.log=esp`) и экран.
pub fn show() {
    if !bootargs::qr_log() {
        return;
    }
    let Some((w, h)) = console::fb_pixels() else {
        kprintln!("aid.qr: экрана нет — журнал QR-кодами не показать");
        return;
    };
    let Some(version) = qr::pick_version(w.min(h) as usize, MODULE_MIN, VERSION_MIN, VERSION_MAX)
    else {
        kprintln!("aid.qr: экран {w}×{h} мал для QR-страниц");
        return;
    };
    let mut st = STATE.lock();
    let State {
        copy,
        out,
        page,
        deflate: dwork,
        qr: qwork,
        matrix,
    } = &mut *st;
    let len = console::memlog_copy(copy);
    if len == 0 {
        kprintln!("aid.qr: буфера журнала нет — нужен aid.log=esp");
        return;
    }
    let Some(total) = deflate::compress(&copy[..len], out, dwork) else {
        kprintln!("aid.qr: сжатый журнал не поместился");
        return;
    };
    let crc = aid_qr::crc32(&out[..total]);
    let chunk = qr::capacity(version, ECC).min(PAGE_MAX) - aid_qr::PAGE_HEADER;
    let pages = total.div_ceil(chunk).max(1);
    let session = (arch::counter() as u32) ^ crc.rotate_left(16);
    kprintln!(
        "@aid:qr pages={pages} log_bytes={len} compressed={total} crc={crc:#010x} session={session:#010x} version={version} ecc=M screen={w}x{h}"
    );
    let (mut pbuf, mut sbuf, mut cbuf) = ([0u8; 24], [0u8; 24], [0u8; 24]);
    for pass in 0..PASSES {
        for p in 0..pages {
            let data = &out[p * chunk..total.min((p + 1) * chunk)];
            let header = aid_qr::page_header(session, p as u16, pages as u16, total as u32, crc);
            page[..aid_qr::PAGE_HEADER].copy_from_slice(&header);
            page[aid_qr::PAGE_HEADER..aid_qr::PAGE_HEADER + data.len()].copy_from_slice(data);
            let n = aid_qr::PAGE_HEADER + data.len();
            if qr::encode(&page[..n], version, ECC, None, qwork, matrix).is_err() {
                kprintln!("aid.qr: страница {p} не закодировалась");
                return;
            }
            let caption = [
                "AID: журнал ядра",
                "снимайте экран на видео",
                fmt_num(&mut pbuf, "страница ", p as u64 + 1, pages as u64),
                fmt_num(&mut cbuf, "проход ", u64::from(pass) + 1, u64::from(PASSES)),
                fmt_hex(&mut sbuf, "сеанс ", u64::from(session)),
            ];
            console::fb_show_qr(matrix, &caption);
            wait_ms(HOLD_MS);
        }
    }
}

/// «префикс a/b» в буфере `buf` (ASCII и префикс короче буфера).
fn fmt_num<'a>(buf: &'a mut [u8; 24], prefix: &str, a: u64, b: u64) -> &'a str {
    let mut w = Writer { buf, len: 0 };
    w.str(prefix);
    w.dec(a);
    w.str("/");
    w.dec(b);
    w.done()
}

/// «префикс 0x…» в буфере `buf`.
fn fmt_hex<'a>(buf: &'a mut [u8; 24], prefix: &str, v: u64) -> &'a str {
    let mut w = Writer { buf, len: 0 };
    w.str(prefix);
    w.str("0x");
    for shift in (0..8).rev() {
        let d = (v >> (shift * 4)) & 0xf;
        w.byte(b"0123456789abcdef"[d as usize]);
    }
    w.done()
}

struct Writer<'a> {
    buf: &'a mut [u8; 24],
    len: usize,
}

impl<'a> Writer<'a> {
    fn byte(&mut self, b: u8) {
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len += 1;
        }
    }

    /// Строка целиком или ничего (знаки UTF-8 не режутся).
    fn str(&mut self, s: &str) {
        if self.len + s.len() <= self.buf.len() {
            self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
            self.len += s.len();
        }
    }

    fn dec(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        for &b in &tmp[i..] {
            self.byte(b);
        }
    }

    fn done(self) -> &'a str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}
