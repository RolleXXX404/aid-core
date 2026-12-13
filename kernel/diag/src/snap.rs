// SPDX-License-Identifier: Apache-2.0
//! Раскладка снимка (`SYSTEM_SNAPSHOT`, концепт 7.2): заголовок, таблица разделов, записи.
//!
//! Писатель (ядро) не собирает снимок целиком: [`Builder`] говорит, по какому смещению класть
//! очередную запись, — ядро пишет её прямо в буфер программы; запись таблицы — когда раздел
//! кончился, заголовок — последним. Читатель разбирает чужие байты ([`Snapshot::parse`]) без
//! паник: всякое смещение и длина сверяются с размером.

use aid_abi::diag::{self, ENTRY, HEADER, VERSION};

use crate::field::View;
use crate::section::{self, Section};

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Заголовок снимка.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Записано байт (заголовок, таблица, записи).
    pub size: u32,
    pub version: u16,
    /// Записей в таблице разделов.
    pub sections: u16,
    pub flags: u32,
    pub uptime_ns: u64,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER] {
        let mut b = [0u8; HEADER];
        b[0..4].copy_from_slice(&self.size.to_le_bytes());
        b[4..6].copy_from_slice(&self.version.to_le_bytes());
        b[6..8].copy_from_slice(&self.sections.to_le_bytes());
        b[8..12].copy_from_slice(&self.flags.to_le_bytes());
        // 12..16 — резерв, нули.
        b[16..24].copy_from_slice(&self.uptime_ns.to_le_bytes());
        b
    }

    /// Заголовок из начала `b`; короче заголовка или резерв не нулевой — `None`.
    pub fn decode(b: &[u8]) -> Option<Header> {
        if b.len() < HEADER || u32_at(b, 12) != 0 {
            return None;
        }
        Some(Header {
            size: u32_at(b, 0),
            version: u16_at(b, 4),
            sections: u16_at(b, 6),
            flags: u32_at(b, 8),
            uptime_ns: u64_at(b, 16),
        })
    }
}

/// Запись таблицы разделов.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub kind: u16,
    pub version: u16,
    /// Записей в снимке.
    pub count: u32,
    /// Шаг записи, байт.
    pub stride: u32,
    /// Смещение первой записи от начала снимка.
    pub offset: u32,
    /// Записей было (больше `count` — не поместились).
    pub total: u32,
    /// `diag::BUSY`, `diag::TRUNCATED`.
    pub flags: u32,
}

impl Entry {
    pub fn encode(&self) -> [u8; ENTRY] {
        let mut b = [0u8; ENTRY];
        b[0..2].copy_from_slice(&self.kind.to_le_bytes());
        b[2..4].copy_from_slice(&self.version.to_le_bytes());
        b[4..8].copy_from_slice(&self.count.to_le_bytes());
        b[8..12].copy_from_slice(&self.stride.to_le_bytes());
        b[12..16].copy_from_slice(&self.offset.to_le_bytes());
        b[16..20].copy_from_slice(&self.total.to_le_bytes());
        b[20..24].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Entry> {
        if b.len() < ENTRY {
            return None;
        }
        Some(Entry {
            kind: u16_at(b, 0),
            version: u16_at(b, 2),
            count: u32_at(b, 4),
            stride: u32_at(b, 8),
            offset: u32_at(b, 12),
            total: u32_at(b, 16),
            flags: u32_at(b, 20),
        })
    }
}

/// Разделов в маске (неизвестные биты не в счёт).
pub fn sections_in(mask: u64) -> u16 {
    (mask & diag::ALL).count_ones() as u16
}

/// Заголовок и таблица разделов снимка с маской `mask`, байт: меньше буфера быть не может.
pub fn head_bytes(mask: u64) -> usize {
    HEADER + ENTRY * usize::from(sections_in(mask))
}

/// Верхняя граница снимка: `capacity(kind)` — записей раздела не больше (ёмкость таблиц ядра).
pub fn bound(mask: u64, capacity: impl Fn(u16) -> u32) -> usize {
    section::ALL
        .iter()
        .filter(|s| mask & diag::bit(s.kind) != 0)
        .fold(head_bytes(mask), |acc, s| {
            acc.saturating_add((capacity(s.kind) as usize).saturating_mul(s.stride as usize))
        })
}

/// Раздел, который пишется сейчас.
#[derive(Clone, Copy, Debug)]
struct Open {
    kind: u16,
    version: u16,
    stride: u32,
    offset: usize,
    count: u32,
    full: bool,
}

/// План записи снимка в буфер длины `cap`: разделы — по возрастанию кода, каждый из маски —
/// ровно один раз (`begin` … `end`).
#[derive(Clone, Debug)]
pub struct Builder {
    cap: usize,
    mask: u64,
    /// Номер следующей записи таблицы.
    index: u16,
    /// Конец записанного.
    pos: usize,
    open: Option<Open>,
    /// Последний начатый раздел (порядок кодов).
    last: Option<u16>,
    flags: u32,
}

impl Builder {
    /// План для буфера `cap` байт; на заголовок и таблицу места нет — `None`.
    pub fn new(cap: usize, mask: u64) -> Option<Builder> {
        let mask = mask & diag::ALL;
        let head = head_bytes(mask);
        (cap >= head).then_some(Builder {
            cap,
            mask,
            index: 0,
            pos: head,
            open: None,
            last: None,
            flags: 0,
        })
    }

    /// Начать раздел `s` (раздел вне маски, повторный или не по порядку — `false`, ничего не
    /// начато).
    pub fn begin(&mut self, s: &Section) -> bool {
        let ordered = self.last.is_none_or(|k| s.kind > k);
        if self.open.is_some() || !ordered || self.mask & diag::bit(s.kind) == 0 {
            return false;
        }
        self.last = Some(s.kind);
        self.open = Some(Open {
            kind: s.kind,
            version: s.version,
            stride: s.stride,
            offset: self.pos,
            count: 0,
            full: false,
        });
        true
    }

    /// Смещение очередной записи открытого раздела; не помещается (или раздела нет) — `None`,
    /// и дальше раздел только считает записи.
    pub fn record(&mut self) -> Option<usize> {
        let o = self.open.as_mut()?;
        let end = self.pos.checked_add(o.stride as usize)?;
        if o.full || end > self.cap {
            o.full = true;
            return None;
        }
        let at = self.pos;
        self.pos = end;
        o.count += 1;
        Some(at)
    }

    /// Закрыть раздел: `total` — записей было, `flags` — `diag::BUSY` и т. п. Ответ — где и
    /// какую запись таблицы положить.
    pub fn end(&mut self, total: u32, flags: u32) -> Option<(usize, [u8; ENTRY])> {
        let o = self.open.take()?;
        let mut flags = flags;
        if o.count < total || o.full {
            flags |= diag::TRUNCATED;
        }
        if flags & (diag::TRUNCATED | diag::BUSY) != 0 {
            self.flags |= diag::PARTIAL;
        }
        let e = Entry {
            kind: o.kind,
            version: o.version,
            count: o.count,
            stride: o.stride,
            offset: o.offset as u32,
            total: total.max(o.count),
            flags,
        };
        let at = HEADER + ENTRY * usize::from(self.index);
        self.index += 1;
        Some((at, e.encode()))
    }

    /// Заголовок (класть по смещению 0 последним).
    pub fn finish(&self, uptime_ns: u64) -> [u8; HEADER] {
        Header {
            size: self.pos as u32,
            version: VERSION,
            sections: self.index,
            flags: self.flags,
            uptime_ns,
        }
        .encode()
    }

    /// Записано байт.
    pub fn size(&self) -> usize {
        self.pos
    }

    /// Маска разделов (без неизвестных битов).
    pub fn mask(&self) -> u64 {
        self.mask
    }

    /// Разделов начато и закрыто столько, сколько в маске.
    pub fn complete(&self) -> bool {
        self.open.is_none() && self.index == sections_in(self.mask)
    }
}

/// Почему снимок не разобран.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Короче заголовка или резерв не нулевой.
    Header,
    /// Другая версия раскладки.
    Version(u16),
    /// `size` больше данных или меньше заголовка с таблицей.
    Size,
    /// Запись таблицы `n` вне снимка или противоречива.
    Entry(u16),
}

/// Разобранный снимок.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub header: Header,
    bytes: &'a [u8],
}

impl<'a> Snapshot<'a> {
    /// Разобрать `b` (данные за `size` не смотрятся).
    pub fn parse(b: &'a [u8]) -> Result<Snapshot<'a>, Error> {
        let header = Header::decode(b).ok_or(Error::Header)?;
        if header.version != VERSION {
            return Err(Error::Version(header.version));
        }
        let size = header.size as usize;
        let head = HEADER + ENTRY * usize::from(header.sections);
        if size > b.len() || size < head {
            return Err(Error::Size);
        }
        let snap = Snapshot {
            header,
            bytes: &b[..size],
        };
        for i in 0..header.sections {
            let e = snap.entry(i).ok_or(Error::Entry(i))?;
            let len = u64::from(e.count) * u64::from(e.stride);
            let end = u64::from(e.offset) + len;
            let bad = (e.count != 0 && e.stride == 0)
                || (e.offset as usize) < head
                || end > size as u64
                || e.count > e.total;
            if bad {
                return Err(Error::Entry(i));
            }
        }
        Ok(snap)
    }

    fn entry(&self, i: u16) -> Option<Entry> {
        let at = HEADER + ENTRY * usize::from(i);
        Entry::decode(self.bytes.get(at..at + ENTRY)?)
    }

    /// Разделы в порядке таблицы.
    pub fn sections(&self) -> impl Iterator<Item = SectionView<'a>> + Clone + '_ {
        (0..self.header.sections).filter_map(|i| self.view(i))
    }

    fn view(&self, i: u16) -> Option<SectionView<'a>> {
        let entry = self.entry(i)?;
        let start = entry.offset as usize;
        let len = (entry.count as usize).checked_mul(entry.stride as usize)?;
        let data = self.bytes.get(start..start.checked_add(len)?)?;
        Some(SectionView { entry, data })
    }

    /// Первый раздел с кодом `kind`.
    pub fn section(&self, kind: u16) -> Option<SectionView<'a>> {
        self.sections().find(|s| s.entry.kind == kind)
    }

    /// Снимок неполный (`diag::PARTIAL`).
    pub fn partial(&self) -> bool {
        self.header.flags & diag::PARTIAL != 0
    }
}

/// Раздел снимка.
#[derive(Clone, Copy, Debug)]
pub struct SectionView<'a> {
    pub entry: Entry,
    data: &'a [u8],
}

impl<'a> SectionView<'a> {
    /// Описание раздела, если код и версия известны этому читателю.
    pub fn desc(&self) -> Option<&'static Section> {
        section::by_kind(self.entry.kind).filter(|s| s.version == self.entry.version)
    }

    /// Записи раздела.
    pub fn records(&self) -> impl Iterator<Item = View<'a>> + Clone + use<'a> {
        let stride = (self.entry.stride as usize).max(1);
        self.data.chunks_exact(stride).map(View::new)
    }

    pub fn busy(&self) -> bool {
        self.entry.flags & diag::BUSY != 0
    }

    pub fn truncated(&self) -> bool {
        self.entry.flags & diag::TRUNCATED != 0
    }
}
