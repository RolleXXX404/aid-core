// SPDX-License-Identifier: Apache-2.0
//! Журнал ядра (`klog`, `LOG_READ`, концепт 7.4): запись, кольцо записей, разбор буфера.
//!
//! Запись — `aid_abi::log::RECORD_HEADER` байт заголовка, текст строки (без перевода строки) и
//! нули до кратного 8; в кольце она лежит так же, как её получает программа, — `LOG_READ`
//! копирует байты как есть. Кольцо ([`Ring`]) — метаданные над двумя чужими массивами (байты
//! записей и смещения по `seq`): ядро держит массивы в запасе ядра под своей блокировкой,
//! тесты — в `Vec`. Номер записи (`seq`) растёт с 0; запись `seq` находится за O(1)
//! (`offs[seq % slots]`), вытесняются самые старые.

use aid_abi::log::{RECORD_HEADER as HEADER, TEXT_MAX};

/// Метаданные записи (кроме номера и длины текста).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Время строки, нс с включения счётчика.
    pub time_ns: u64,
    /// Источник: процесс (`DEBUG_WRITE`) или `aid_abi::log::KERNEL`.
    pub pid: u32,
    pub generation: u32,
    /// ЦП-ядро (`u16::MAX` — неизвестно).
    pub core: u16,
    /// `aid_abi::log::LEVEL_*`.
    pub level: u8,
    /// `aid_abi::log::CONT`.
    pub flags: u8,
}

/// Байт записи с текстом длины `len`.
pub const fn record_len(len: usize) -> usize {
    HEADER + len.next_multiple_of(8)
}

/// Заголовок записи.
pub fn header(seq: u64, m: &Meta, len: u16) -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[0..8].copy_from_slice(&seq.to_le_bytes());
    h[8..16].copy_from_slice(&m.time_ns.to_le_bytes());
    h[16..20].copy_from_slice(&m.pid.to_le_bytes());
    h[20..24].copy_from_slice(&m.generation.to_le_bytes());
    h[24..26].copy_from_slice(&len.to_le_bytes());
    h[26..28].copy_from_slice(&m.core.to_le_bytes());
    h[28] = m.level;
    h[29] = m.flags;
    h
}

fn word(b: &[u8], off: usize, size: usize) -> u64 {
    b[off..off + size]
        .iter()
        .rev()
        .fold(0u64, |acc, &x| (acc << 8) | u64::from(x))
}

/// Номер, метаданные и длина текста из заголовка.
fn decode(h: &[u8]) -> (u64, Meta, usize) {
    let meta = Meta {
        time_ns: word(h, 8, 8),
        pid: word(h, 16, 4) as u32,
        generation: word(h, 20, 4) as u32,
        core: word(h, 26, 2) as u16,
        level: h[28],
        flags: h[29],
    };
    (word(h, 0, 8), meta, word(h, 24, 2) as usize)
}

/// Запись буфера `LOG_READ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub seq: u64,
    pub meta: Meta,
    pub text: &'a [u8],
}

/// Почему буфер не разобран дальше.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Запись обрывается концом буфера.
    Short,
    /// Текст длиннее `TEXT_MAX`.
    TooLong,
    /// Резерв или дополнение до 8 не нулевые.
    Garbage,
    /// Номера записей не растут.
    Order,
}

/// Записи буфера по порядку; на ошибке разбор кончается.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    buf: &'a [u8],
    last: Option<u64>,
    failed: bool,
}

/// Разобрать буфер `LOG_READ` (первые x2 байт ответа).
pub fn records(buf: &[u8]) -> Records<'_> {
    Records {
        buf,
        last: None,
        failed: false,
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.buf.is_empty() {
            return None;
        }
        let r = self.take();
        self.failed = r.is_err();
        Some(r)
    }
}

impl<'a> Records<'a> {
    fn take(&mut self) -> Result<Record<'a>, Error> {
        let b = self.buf;
        if b.len() < HEADER {
            return Err(Error::Short);
        }
        let (seq, meta, len) = decode(&b[..HEADER]);
        if len > TEXT_MAX {
            return Err(Error::TooLong);
        }
        let total = record_len(len);
        if b.len() < total {
            return Err(Error::Short);
        }
        if b[30..32] != [0, 0] || b[HEADER + len..total].iter().any(|&x| x != 0) {
            return Err(Error::Garbage);
        }
        if self.last.is_some_and(|l| seq <= l) {
            return Err(Error::Order);
        }
        self.last = Some(seq);
        self.buf = &b[total..];
        Ok(Record {
            seq,
            meta,
            text: &b[HEADER..HEADER + len],
        })
    }
}

/// Кольцо записей: метаданные над массивами `data` (байты, степень двойки) и `offs`
/// (смещение записи `seq` в `data` — по `seq % offs.len()`, степень двойки).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ring {
    bytes: u64,
    slots: u64,
    head_seq: u64,
    tail_seq: u64,
    head_pos: u64,
    tail_pos: u64,
}

/// Нули дополнения до 8.
const ZERO: [u8; 8] = [0; 8];

/// Положить `src` в кольцевой `data` с позиции `pos` (`src` не длиннее `data`).
fn put(data: &mut [u8], pos: u64, src: &[u8]) {
    let n = data.len();
    let at = (pos as usize) & (n - 1);
    let first = src.len().min(n - at);
    data[at..at + first].copy_from_slice(&src[..first]);
    data[..src.len() - first].copy_from_slice(&src[first..]);
}

/// Прочитать `out.len()` байт кольцевого `data` с позиции `pos`.
fn get(data: &[u8], pos: u64, out: &mut [u8]) {
    let n = data.len();
    let at = (pos as usize) & (n - 1);
    let first = out.len().min(n - at);
    out[..first].copy_from_slice(&data[at..at + first]);
    let rest = out.len() - first;
    out[first..].copy_from_slice(&data[..rest]);
}

impl Ring {
    pub const fn new() -> Ring {
        Ring {
            bytes: 0,
            slots: 0,
            head_seq: 0,
            tail_seq: 0,
            head_pos: 0,
            tail_pos: 0,
        }
    }

    /// Слотов смещений для `bytes` байт данных: записей меньше заголовка не бывает, так что
    /// записей в кольце не больше слотов.
    pub const fn slots_for(bytes: usize) -> usize {
        bytes / HEADER
    }

    /// Наименьшее кольцо: две наибольшие записи.
    pub const MIN_BYTES: usize = (2 * aid_abi::log::RECORD_MAX).next_power_of_two();

    /// Начать кольцо над `data` и `offs` (размеры — степени двойки, `data` не меньше
    /// `MIN_BYTES`, `offs` — `slots_for`). Неподходящие — `false`, кольцо не начато.
    pub fn start(&mut self, data: &[u8], offs: &[u32]) -> bool {
        let ok = data.len().is_power_of_two()
            && data.len() >= Self::MIN_BYTES
            && u32::try_from(data.len()).is_ok()
            && offs.len() == Self::slots_for(data.len());
        if ok {
            *self = Ring {
                bytes: data.len() as u64,
                slots: offs.len() as u64,
                ..Ring::new()
            };
        }
        ok
    }

    pub fn started(&self) -> bool {
        self.bytes != 0
    }

    fn matches(&self, data: &[u8], offs: &[u32]) -> bool {
        self.started() && data.len() as u64 == self.bytes && offs.len() as u64 == self.slots
    }

    /// Номер самой старой записи в кольце.
    pub fn oldest(&self) -> u64 {
        self.tail_seq
    }

    /// Номер следующей записи (сколько записано за всё время).
    pub fn next(&self) -> u64 {
        self.head_seq
    }

    /// Вытеснить самую старую запись.
    fn evict(&mut self, data: &[u8]) {
        if self.tail_seq == self.head_seq {
            self.tail_pos = self.head_pos;
            return;
        }
        let mut h = [0u8; HEADER];
        get(data, self.tail_pos, &mut h);
        let (_, _, len) = decode(&h);
        self.tail_pos = (self.tail_pos + record_len(len.min(TEXT_MAX)) as u64).min(self.head_pos);
        self.tail_seq += 1;
    }

    /// Дописать запись (текст длиннее `TEXT_MAX` обрезается); ответ — её номер. Кольцо не
    /// начато или массивы не те — `None`.
    pub fn push(&mut self, data: &mut [u8], offs: &mut [u32], meta: &Meta, text: &[u8]) -> Option<u64> {
        if !self.matches(data, offs) {
            return None;
        }
        let len = text.len().min(TEXT_MAX);
        let total = record_len(len) as u64;
        // Предел байт — и предел слотов: запись не короче заголовка, слотов — байт / заголовок.
        while self.head_pos + total - self.tail_pos > self.bytes {
            self.evict(data);
        }
        let seq = self.head_seq;
        let at = self.head_pos;
        put(data, at, &header(seq, meta, len as u16));
        put(data, at + HEADER as u64, &text[..len]);
        let pad = total as usize - HEADER - len;
        put(data, at + (HEADER + len) as u64, &ZERO[..pad]);
        offs[(seq & (self.slots - 1)) as usize] = (at & (self.bytes - 1)) as u32;
        self.head_pos += total;
        self.head_seq += 1;
        Some(seq)
    }

    /// Где запись `seq` и сколько в ней байт; вытеснена или ещё не записана — `None`.
    fn locate(&self, data: &[u8], offs: &[u32], seq: u64) -> Option<(u64, usize)> {
        if !self.matches(data, offs) || seq < self.tail_seq || seq >= self.head_seq {
            return None;
        }
        let pos = u64::from(offs[(seq & (self.slots - 1)) as usize]);
        let mut h = [0u8; HEADER];
        get(data, pos, &mut h);
        let (got, _, len) = decode(&h);
        (got == seq && len <= TEXT_MAX).then_some((pos, record_len(len)))
    }

    /// Байт в записи `seq` (`None` — её нет в кольце).
    pub fn len_of(&self, data: &[u8], offs: &[u32], seq: u64) -> Option<usize> {
        self.locate(data, offs, seq).map(|(_, n)| n)
    }

    /// Скопировать байты записи `seq` с `from` в `out` (сколько влезет и осталось); ответ —
    /// сколько скопировано. Записи нет — `None`.
    pub fn copy(&self, data: &[u8], offs: &[u32], seq: u64, from: usize, out: &mut [u8]) -> Option<usize> {
        let (pos, total) = self.locate(data, offs, seq)?;
        let n = out.len().min(total.saturating_sub(from));
        get(data, pos + from as u64, &mut out[..n]);
        Some(n)
    }
}
