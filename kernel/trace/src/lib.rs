// SPDX-License-Identifier: Apache-2.0
//! Формат буферов трассировки AID (раздел 18.1–18.2, ADR 053): один объект памяти на все
//! ЦП-ядра — заголовок (версия, раскладка, частота счётчика, блоки управления ЦП-ядер, схемы
//! событий) и кольцо записей каждого ЦП-ядра. Запись — 64 байта (строка кэша): метка времени
//! `CNTVCT`, слово «метаданных» (событие, ЦП-ядро, число полей, порядковый номер) и до шести
//! полей. Пишет кольцо только его ЦП-ядро; слово метаданных — последним (Release), перед
//! записью оно обнуляется: читатель берёт запись, только если метаданные до и после чтения
//! полей совпадают и номер в них — ожидаемый (как seqlock), так что запись, переписываемая в
//! этот момент, отбрасывается, а не читается рваной.
//!
//! Крейт чистый (без `unsafe` и обращений к железу): раскладка, схемы и разбор — общие для ядра,
//! программ EL0 (сервис трассировки, проверки init) и aidctl; содержимое буфера для читателя —
//! недоверенные данные (разбор без паник).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

/// «AIDTRACE» — первые 8 байт заголовка.
pub const MAGIC: u64 = u64::from_le_bytes(*b"AIDTRACE");
/// Версия раскладки: читатель сверяет её с заголовком.
pub const VERSION: u32 = 1;
/// Запись, байт.
pub const RECORD: usize = 64;
/// Полей в записи.
pub const FIELDS: usize = 6;
/// Заголовок, байт; кольца начинаются за ним.
pub const HEADER: usize = 8192;
/// Записей в кольце ЦП-ядра не больше.
pub const MAX_RECORDS: u32 = 1024;
/// Записей в кольце не меньше (иначе буфер бесполезен).
pub const MIN_RECORDS: u32 = 16;
/// ЦП-ядер в заголовке не больше.
pub const MAX_CORES: usize = 128;
/// В `sched.switch` слот 0 — настоящий поток. ЦП без текущего
/// потока (WFI, опрос или работа ядра между запусками) отмечен отдельно.
pub const IDLE: u32 = u32::MAX;

/// Категории событий — биты маски ЦП-ядра.
pub mod cat {
    pub const SCHED: u64 = 1 << 0;
    pub const IRQ: u64 = 1 << 1;
    pub const IPC: u64 = 1 << 2;
    pub const FAULT: u64 = 1 << 3;
    pub const PROC: u64 = 1 << 4;
    pub const SYSCALL: u64 = 1 << 5;
    pub const IPI: u64 = 1 << 6;
    /// Самописец по умолчанию (18.2): дешёвые события — переключения, прерывания, IPC, отказы
    /// страниц, жизнь процессов.
    pub const RECORDER: u64 = SCHED | IRQ | IPC | FAULT | PROC;
    pub const ALL: u64 = (1 << 7) - 1;
}

/// Схема события: известна при компиляции (`trace!` в ядре сверяет с ней имена полей).
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    /// Номер в записи; 0 — нет записи.
    pub id: u16,
    pub cat: u64,
    pub name: &'static str,
    pub fields: &'static [&'static str],
}

/// События ядра. Номера не переиспользуются: новое событие — новый номер.
#[allow(non_upper_case_globals)]
pub mod events {
    use super::{Event, cat};

    pub mod sched {
        use super::*;
        /// Прежний и следующий поток (`IDLE` вне потока). Причина:
        /// 0 — handoff, 1 — EEVDF, 2/3 — прямой вызов/ответ, 4 — выход из потока.
        pub const switch: Event = Event {
            id: 1,
            cat: cat::SCHED,
            name: "sched.switch",
            fields: &["prev", "next", "reason"],
        };
    }

    pub mod irq {
        use super::*;
        /// Вход в обработку прерывания.
        pub const enter: Event = Event { id: 2, cat: cat::IRQ, name: "irq.enter", fields: &["intid"] };
    }

    pub mod ipc {
        use super::*;
        /// Вызов `call`: поток клиента, точка входа, быстрый ли путь.
        pub const call: Event = Event {
            id: 3,
            cat: cat::IPC,
            name: "ipc.call",
            fields: &["client", "endpoint", "fast"],
        };
        /// Ответ сервера клиенту.
        pub const reply: Event = Event {
            id: 4,
            cat: cat::IPC,
            name: "ipc.reply",
            fields: &["server", "client", "fast"],
        };
    }

    pub mod vm {
        use super::*;
        /// Отказ страницы в EL0: процесс, адрес, запись ли, разрешён ли (страница появилась).
        pub const fault: Event = Event {
            id: 5,
            cat: cat::FAULT,
            name: "vm.fault",
            fields: &["pid", "far", "write", "handled"],
        };
    }

    pub mod proc {
        use super::*;
        /// Запуск процесса: номер, главный поток.
        pub const spawn: Event = Event { id: 6, cat: cat::PROC, name: "proc.spawn", fields: &["pid", "thread"] };
        /// Завершение процесса: номер, код.
        pub const exit: Event = Event { id: 7, cat: cat::PROC, name: "proc.exit", fields: &["pid", "code"] };
        /// Процесс завершают по capability (`PROCESS_TERMINATE`, ADR 062): номер, кто, код.
        pub const terminate: Event = Event { id: 10, cat: cat::PROC, name: "proc.terminate", fields: &["pid", "by", "code"] };
    }

    pub mod sys {
        use super::*;
        /// Системный вызов из EL0: поток, номер вызова.
        pub const enter: Event = Event { id: 8, cat: cat::SYSCALL, name: "sys.enter", fields: &["tid", "nr"] };
    }

    pub mod ipi {
        use super::*;
        /// Просьба другому ЦП-ядру: кому, вид работы, номер.
        pub const post: Event = Event { id: 9, cat: cat::IPI, name: "ipi.post", fields: &["to", "work", "id"] };
    }
}

/// Все события (схемы — в заголовок буфера).
pub const ALL_EVENTS: &[&Event] = &[
    &events::sched::switch,
    &events::irq::enter,
    &events::ipc::call,
    &events::ipc::reply,
    &events::vm::fault,
    &events::proc::spawn,
    &events::proc::exit,
    &events::proc::terminate,
    &events::sys::enter,
    &events::ipi::post,
];

/// Схема события по номеру.
pub fn event(id: u16) -> Option<&'static Event> {
    ALL_EVENTS.iter().copied().find(|e| e.id == id)
}

/// Имена полей вызова совпадают со схемой (по порядку): для `const`-проверки в `trace!`.
pub const fn fields_match(ev: &Event, names: &[&str]) -> bool {
    if ev.fields.len() != names.len() || names.len() > FIELDS {
        return false;
    }
    let mut i = 0;
    while i < names.len() {
        let (a, b) = (ev.fields[i].as_bytes(), names[i].as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut j = 0;
        while j < a.len() {
            if a[j] != b[j] {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// Смещения слов заголовка, байт.
pub mod hdr {
    /// u64 `MAGIC`.
    pub const MAGIC: usize = 0;
    /// u32 версия | u32 размер записи << 32.
    pub const VERSION: usize = 8;
    /// u32 ЦП-ядер | u32 записей в кольце << 32.
    pub const CORES: usize = 16;
    /// u64 частота счётчика меток времени, Гц.
    pub const FREQ: usize = 24;
    /// u64 смещение кольца ЦП-ядра 0.
    pub const DATA: usize = 32;
    /// u64 шаг колец (байт на ЦП-ядро).
    pub const STRIDE: usize = 40;
    /// u32 смещение таблицы схем | u32 число схем << 32.
    pub const SCHEMA: usize = 48;
    /// Блоки управления ЦП-ядер: `CTL_SIZE` байт на ЦП-ядро.
    pub const CTL: usize = 64;
    pub const CTL_SIZE: usize = 32;
    /// В блоке: u64 записано (номер следующей записи), u64 потеряно (поток: потребитель
    /// отстал), u64 маска категорий, u64 режим (`MODE_*`).
    pub const CTL_HEAD: usize = 0;
    pub const CTL_DROPPED: usize = 8;
    pub const CTL_MASK: usize = 16;
    pub const CTL_MODE: usize = 24;
    /// Таблица схем — за блоками управления: `SCHEMA_ENTRY` байт на событие.
    pub const SCHEMA_AT: usize = CTL + super::MAX_CORES * CTL_SIZE;
    pub const SCHEMA_ENTRY: usize = 128;
    /// В записи схемы: u16 номер, u8 число полей, далее имя (`NAME` байт) и имена полей
    /// (`FIELD_NAME` байт каждое), без завершающего нуля, если длина ровно предельная.
    pub const NAME_AT: usize = 8;
    pub const NAME: usize = 24;
    pub const FIELD_AT: usize = NAME_AT + NAME;
    pub const FIELD_NAME: usize = 16;
}

/// Режим кольца ЦП-ядра.
pub const MODE_RECORDER: u64 = 0;
/// Поток: запись не затирает непрочитанное (потребитель сообщает прочитанное ядру), лишнее —
/// в `dropped`.
pub const MODE_STREAM: u64 = 1;

const _: () = assert!(hdr::SCHEMA_AT + ALL_EVENTS.len() * hdr::SCHEMA_ENTRY <= HEADER);
const _: () = assert!(hdr::FIELD_AT + FIELDS * hdr::FIELD_NAME <= hdr::SCHEMA_ENTRY);

/// Раскладка буфера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub cores: usize,
    /// Записей в кольце (степень двойки).
    pub records: u32,
}

impl Layout {
    /// Раскладка для `cores` ЦП-ядер в объекте не больше `max_bytes`: колец — по степени двойки
    /// записей, от `MAX_RECORDS` вниз, пока влезает; `None` — не влезает и `MIN_RECORDS`.
    pub fn fit(cores: usize, max_bytes: usize) -> Option<Layout> {
        if cores == 0 || cores > MAX_CORES {
            return None;
        }
        let mut records = MAX_RECORDS;
        while records >= MIN_RECORDS {
            let l = Layout { cores, records };
            if l.size() <= max_bytes {
                return Some(l);
            }
            records /= 2;
        }
        None
    }

    pub fn stride(&self) -> usize {
        self.records as usize * RECORD
    }

    /// Размер объекта, байт.
    pub fn size(&self) -> usize {
        HEADER + self.cores * self.stride()
    }

    /// Смещение записи `index` (порядковый номер) кольца ЦП-ядра `core`.
    pub fn record(&self, core: usize, index: u64) -> usize {
        HEADER + core * self.stride() + (index % u64::from(self.records)) as usize * RECORD
    }

    /// Адресация записей кольца ЦП-ядра `core` для писателя (ядро): без деления на число
    /// записей. `None` — ЦП-ядра нет в раскладке или записей не степень двойки (такую
    /// раскладку `fit` не даёт, `from_header` не принимает).
    pub fn ring(&self, core: usize) -> Option<RingAddr> {
        if core >= self.cores || !self.records.is_power_of_two() {
            return None;
        }
        Some(RingAddr {
            base: HEADER + core * self.stride(),
            mask: u64::from(self.records) - 1,
        })
    }

    /// Смещение слова `field` (`hdr::CTL_*`) блока управления ЦП-ядра.
    pub fn ctl(&self, core: usize, field: usize) -> usize {
        hdr::CTL + core * hdr::CTL_SIZE + field
    }

    /// Слова заголовка (смещение, значение) без блоков управления и схем.
    pub fn header_words(&self, freq: u64) -> [(usize, u64); 7] {
        [
            (hdr::MAGIC, MAGIC),
            (hdr::VERSION, u64::from(VERSION) | ((RECORD as u64) << 32)),
            (hdr::CORES, self.cores as u64 | (u64::from(self.records) << 32)),
            (hdr::FREQ, freq),
            (hdr::DATA, HEADER as u64),
            (hdr::STRIDE, self.stride() as u64),
            (hdr::SCHEMA, hdr::SCHEMA_AT as u64 | ((ALL_EVENTS.len() as u64) << 32)),
        ]
    }

    /// Раскладка из заголовка (недоверенного): `None` — не тот формат или размеры не сходятся.
    pub fn from_header(words: &impl Words) -> Option<(Layout, u64)> {
        if words.load(hdr::MAGIC)? != MAGIC {
            return None;
        }
        let version = words.load(hdr::VERSION)?;
        if version as u32 != VERSION || (version >> 32) as usize != RECORD {
            return None;
        }
        let cores = words.load(hdr::CORES)?;
        let l = Layout { cores: cores as u32 as usize, records: (cores >> 32) as u32 };
        let sane = (1..=MAX_CORES).contains(&l.cores)
            && l.records.is_power_of_two()
            && (MIN_RECORDS..=MAX_RECORDS).contains(&l.records)
            && words.load(hdr::DATA)? == HEADER as u64
            && words.load(hdr::STRIDE)? == l.stride() as u64;
        sane.then_some((l, words.load(hdr::FREQ)?))
    }
}

/// Адресация записей кольца одного ЦП-ядра писателем (`Layout::ring`): те же смещения, что
/// `Layout::record`, — маской вместо деления (горячий путь записи, AID Labs H12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingAddr {
    /// Смещение записи 0 кольца.
    pub base: usize,
    /// Записей в кольце − 1 (записей — степень двойки).
    pub mask: u64,
}

impl RingAddr {
    /// Целиком помещается в закреплённые `len` байт. Допускается
    /// кольцо из одной строки (в том числе для доступа к заголовку).
    pub fn fits(self, len: usize) -> bool {
        self.base.is_multiple_of(RECORD)
            && self.mask.checked_add(1)
                .filter(|n| n.is_power_of_two())
                .and_then(|n| usize::try_from(n).ok())
                .and_then(|n| n.checked_mul(RECORD))
                .and_then(|bytes| self.base.checked_add(bytes))
                .is_some_and(|end| end <= len)
    }

    /// Смещение записи `index` (как `Layout::record`).
    #[inline(always)]
    pub fn record(&self, index: u64) -> usize {
        self.base + (index & self.mask) as usize * RECORD
    }
}

/// Слово метаданных записи: событие | ЦП-ядро << 16 | полей << 24 | номер (младшие 32 бита
/// порядкового номера) << 32. Ноль — записи нет (или она переписывается).
pub fn meta(id: u16, core: u8, fields: u8, index: u64) -> u64 {
    u64::from(id) | (u64::from(core) << 16) | (u64::from(fields) << 24) | ((index as u32 as u64) << 32)
}

/// Слова схемы события `ev` в заголовке (смещение, значение) — записи `n` таблицы схем.
pub fn schema_words(n: usize, ev: &Event) -> impl Iterator<Item = (usize, u64)> {
    let mut entry = [0u8; hdr::SCHEMA_ENTRY];
    entry[0..2].copy_from_slice(&ev.id.to_le_bytes());
    entry[2] = ev.fields.len().min(FIELDS) as u8;
    put(&mut entry[hdr::NAME_AT..hdr::NAME_AT + hdr::NAME], ev.name);
    for (k, f) in ev.fields.iter().take(FIELDS).enumerate() {
        let at = hdr::FIELD_AT + k * hdr::FIELD_NAME;
        put(&mut entry[at..at + hdr::FIELD_NAME], f);
    }
    let base = hdr::SCHEMA_AT + n * hdr::SCHEMA_ENTRY;
    (0..hdr::SCHEMA_ENTRY / 8).map(move |w| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&entry[w * 8..w * 8 + 8]);
        (base + w * 8, u64::from_le_bytes(b))
    })
}

fn put(dst: &mut [u8], s: &str) {
    let n = s.len().min(dst.len());
    dst[..n].copy_from_slice(&s.as_bytes()[..n]);
}

/// Слова буфера для читателя: `load` — с Acquire (или из снимка); `None` — вне буфера или
/// не выровнено.
pub trait Words {
    fn load(&self, offset: usize) -> Option<u64>;
}

/// Запись кольца.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub index: u64,
    pub core: u8,
    pub id: u16,
    pub nfields: u8,
    pub ts: u64,
    pub fields: [u64; FIELDS],
}

impl Record {
    pub fn event(&self) -> Option<&'static Event> {
        event(self.id)
    }

    /// Поля записи (не больше `FIELDS`).
    pub fn values(&self) -> &[u64] {
        &self.fields[..usize::from(self.nfields).min(FIELDS)]
    }
}

/// Прочитать запись `index` кольца ЦП-ядра `core`: `None` — записи с этим номером в кольце нет
/// (затёрта, ещё не дописана или переписывается).
pub fn read(words: &impl Words, l: &Layout, core: usize, index: u64) -> Option<Record> {
    if core >= l.cores {
        return None;
    }
    let at = l.record(core, index);
    let m = words.load(at + 8)?;
    if m == 0 || (m >> 32) as u32 != index as u32 || ((m >> 16) & 0xff) as usize != core {
        return None;
    }
    let ts = words.load(at)?;
    let mut fields = [0u64; FIELDS];
    for (k, f) in fields.iter_mut().enumerate() {
        *f = words.load(at + 16 + 8 * k)?;
    }
    if words.load(at + 8)? != m {
        return None;
    }
    Some(Record {
        index,
        core: core as u8,
        id: m as u16,
        nfields: ((m >> 24) & 0xff) as u8,
        ts,
        fields,
    })
}

/// Последние (до `n`) записи кольца ЦП-ядра, от старых к новым: `f` получает каждую целую.
/// `head` — номер следующей записи (блок управления). Возвращает, сколько отдано.
pub fn recent(words: &impl Words, l: &Layout, core: usize, head: u64, n: u64, mut f: impl FnMut(&Record)) -> usize {
    let span = n.min(u64::from(l.records)).min(head);
    let mut given = 0;
    for index in head - span..head {
        if let Some(r) = read(words, l, core, index) {
            f(&r);
            given += 1;
        }
    }
    given
}

/// Строка записи для журнала: `core=… seq=… t_ns=… ev=… поле=значение…` (без префикса).
pub struct Line<'a> {
    pub rec: &'a Record,
    /// Частота счётчика меток времени, Гц.
    pub freq: u64,
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.rec;
        let t_ns = (u128::from(r.ts) * 1_000_000_000 / u128::from(self.freq.max(1))) as u64;
        write!(f, "core={} seq={} t_ns={t_ns}", r.core, r.index)?;
        match r.event() {
            Some(ev) => {
                write!(f, " ev={}", ev.name)?;
                for (name, v) in ev.fields.iter().zip(r.values()) {
                    write!(f, " {name}={v:#x}")?;
                }
            }
            None => {
                write!(f, " ev=unknown id={}", r.id)?;
                for (k, v) in r.values().iter().enumerate() {
                    write!(f, " f{k}={v:#x}")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
