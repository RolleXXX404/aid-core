// SPDX-License-Identifier: Apache-2.0
use std::cell::RefCell;
use std::collections::HashMap;

use super::*;

/// Буфер в памяти хоста: слова по смещениям; `torn` — смещение слова метаданных, которое
/// меняется между двумя чтениями (запись переписывают во время чтения).
#[derive(Default)]
struct Buf {
    words: RefCell<HashMap<usize, u64>>,
    size: usize,
    torn: Option<usize>,
    reads: RefCell<HashMap<usize, u32>>,
}

impl Buf {
    fn new(size: usize) -> Buf {
        Buf { size, ..Buf::default() }
    }

    fn store(&self, off: usize, v: u64) {
        self.words.borrow_mut().insert(off, v);
    }

    /// Писатель ядра: метаданные — ноль, поля, метаданные последними.
    fn write(&self, l: &Layout, core: usize, index: u64, ev: &Event, ts: u64, vals: &[u64]) {
        let at = l.record(core, index);
        self.store(at + 8, 0);
        self.store(at, ts);
        for k in 0..FIELDS {
            self.store(at + 16 + 8 * k, vals.get(k).copied().unwrap_or(0));
        }
        self.store(at + 8, meta(ev.id, core as u8, vals.len() as u8, index));
    }
}

impl Words for Buf {
    fn load(&self, off: usize) -> Option<u64> {
        if !off.is_multiple_of(8) || off + 8 > self.size {
            return None;
        }
        let n = {
            let mut r = self.reads.borrow_mut();
            let n = r.entry(off).or_insert(0);
            *n += 1;
            *n
        };
        let v = self.words.borrow().get(&off).copied().unwrap_or(0);
        Some(if self.torn == Some(off) && n % 2 == 0 { v ^ 1 } else { v })
    }
}

#[test]
fn layout_fits_cores_into_object_size() {
    // Плата: 12 ЦП-ядер в 2 МиБ — по 1024 записи (64 КиБ на ЦП-ядро).
    let l = Layout::fit(12, 2 << 20).unwrap();
    assert_eq!((l.records, l.stride(), l.size()), (1024, 65536, HEADER + 12 * 65536));
    // 128 ЦП-ядер в 2 МиБ — по 128 записей; 128 ЦП-ядер в 64 КиБ — не влезает и минимум.
    assert_eq!(Layout::fit(128, 2 << 20).unwrap().records, 128);
    assert_eq!(Layout::fit(128, 64 << 10), None);
    assert_eq!(Layout::fit(0, 2 << 20), None);
    assert_eq!(Layout::fit(MAX_CORES + 1, usize::MAX), None);
    // Записи ЦП-ядер не пересекаются, номер берётся по модулю кольца.
    let l = Layout { cores: 2, records: 16 };
    assert_eq!(l.record(0, 0), HEADER);
    assert_eq!(l.record(0, 17), HEADER + RECORD);
    assert_eq!(l.record(1, 0), HEADER + 16 * RECORD);
    assert_eq!(l.ctl(1, hdr::CTL_MASK), hdr::CTL + hdr::CTL_SIZE + 16);
}

#[test]
fn record_round_trips_through_buffer() {
    let l = Layout { cores: 2, records: 16 };
    let b = Buf::new(l.size());
    b.write(&l, 1, 5, &events::sched::switch, 1234, &[7, 9, 2]);
    let r = read(&b, &l, 1, 5).unwrap();
    assert_eq!((r.index, r.core, r.id, r.ts), (5, 1, 1, 1234));
    assert_eq!(r.values(), &[7, 9, 2]);
    assert_eq!(r.event(), Some(&events::sched::switch));
    // Не тот номер (кольцо ушло на круг вперёд), не то ЦП-ядро, пусто — записи нет.
    assert_eq!(read(&b, &l, 1, 5 + 16), None);
    assert_eq!(read(&b, &l, 0, 5), None);
    assert_eq!(read(&b, &l, 1, 6), None);
    assert_eq!(read(&b, &l, 2, 5), None, "ЦП-ядра вне раскладки нет");
}

#[test]
fn torn_record_is_dropped_not_misread() {
    let l = Layout { cores: 1, records: 16 };
    let mut b = Buf::new(l.size());
    b.torn = Some(l.record(0, 3) + 8);
    b.write(&l, 0, 3, &events::irq::enter, 1, &[27]);
    assert_eq!(read(&b, &l, 0, 3), None);
}

#[test]
fn recent_gives_last_records_oldest_first() {
    let l = Layout { cores: 1, records: 16 };
    let b = Buf::new(l.size());
    for i in 0..40u64 {
        b.write(&l, 0, i, &events::irq::enter, 100 + i, &[i]);
    }
    let mut got = Vec::new();
    assert_eq!(recent(&b, &l, 0, 40, 4, |r| got.push(r.index)), 4);
    assert_eq!(got, [36, 37, 38, 39]);
    // Больше кольца не бывает: затёртое не читается.
    got.clear();
    assert_eq!(recent(&b, &l, 0, 40, 100, |r| got.push(r.index)), 16);
    assert_eq!(got.first(), Some(&24));
    // Записано меньше, чем просят.
    let b = Buf::new(l.size());
    b.write(&l, 0, 0, &events::irq::enter, 1, &[1]);
    assert_eq!(recent(&b, &l, 0, 1, 8, |_| {}), 1);
    assert_eq!(recent(&b, &l, 0, 0, 8, |_| {}), 0);
}

#[test]
fn header_and_schemas_parse_back() {
    let l = Layout::fit(4, 2 << 20).unwrap();
    let b = Buf::new(l.size());
    for (off, v) in l.header_words(62_500_000) {
        b.store(off, v);
    }
    assert_eq!(Layout::from_header(&b), Some((l, 62_500_000)));
    for (n, ev) in ALL_EVENTS.iter().enumerate() {
        for (off, v) in schema_words(n, ev) {
            b.store(off, v);
        }
    }
    // Запись схемы 0: номер, число полей, имя и имена полей.
    let at = hdr::SCHEMA_AT;
    let w0 = b.load(at).unwrap();
    assert_eq!((w0 as u16, (w0 >> 16) as u8), (1, 3));
    let name = b.load(at + hdr::NAME_AT).unwrap().to_le_bytes();
    assert_eq!(&name, b"sched.sw");
    // Чужой или испорченный заголовок не принимается.
    b.store(hdr::STRIDE, 1);
    assert_eq!(Layout::from_header(&b), None);
    b.store(hdr::STRIDE, l.stride() as u64);
    b.store(hdr::CORES, 4 | (1000 << 32));
    assert_eq!(Layout::from_header(&b), None, "записей не степень двойки");
    b.store(hdr::CORES, 4 | (u64::from(l.records) << 32));
    b.store(hdr::VERSION, u64::from(VERSION + 1) | ((RECORD as u64) << 32));
    assert_eq!(Layout::from_header(&b), None);
    b.store(hdr::VERSION, u64::from(VERSION) | ((RECORD as u64) << 32));
    b.store(hdr::MAGIC, 0);
    assert_eq!(Layout::from_header(&b), None);
}

#[test]
fn schemas_are_unique_and_fit() {
    for (i, a) in ALL_EVENTS.iter().enumerate() {
        assert_ne!(a.id, 0);
        assert!(a.fields.len() <= FIELDS && a.name.len() <= hdr::NAME, "{}", a.name);
        assert!(a.fields.iter().all(|f| f.len() <= hdr::FIELD_NAME), "{}", a.name);
        assert!(a.cat.is_power_of_two() && a.cat & cat::ALL != 0, "{}", a.name);
        assert_eq!(event(a.id), Some(*a));
        for b in &ALL_EVENTS[i + 1..] {
            assert!(a.id != b.id && a.name != b.name, "{} / {}", a.name, b.name);
        }
    }
    assert_eq!(event(0), None);
}

#[test]
fn fields_match_checks_names_in_order() {
    let ev = &events::sched::switch;
    assert!(fields_match(ev, &["prev", "next", "reason"]));
    assert!(!fields_match(ev, &["next", "prev", "reason"]));
    assert!(!fields_match(ev, &["prev", "next"]));
    assert!(!fields_match(ev, &["prev", "next", "reasons"]));
    assert!(!fields_match(ev, &["prev", "nex", "reason"]));
}

#[test]
fn line_formats_known_and_unknown_events() {
    let r = Record {
        index: 9,
        core: 2,
        id: events::irq::enter.id,
        nfields: 1,
        ts: 2_000,
        fields: [27, 0, 0, 0, 0, 0],
    };
    assert_eq!(Line { rec: &r, freq: 1_000_000 }.to_string(), "core=2 seq=9 t_ns=2000000 ev=irq.enter intid=0x1b");
    // Недоверенная запись: неизвестный номер, полей больше предела — без паники.
    let r = Record { id: 999, nfields: 200, ..r };
    let s = Line { rec: &r, freq: 0 }.to_string();
    assert!(s.starts_with("core=2 seq=9 t_ns=2000000000000 ev=unknown id=999 f0=0x1b"), "{s}");
    assert_eq!(r.values().len(), FIELDS);
}

#[test]
fn untrusted_buffer_content_is_rejected() {
    let l = Layout { cores: 2, records: 16 };
    // Отображение больше раскладки (округление до страниц): за кольцами — мусор.
    let b = Buf::new(l.size() + 4096);
    // Пустая запись 0 ЦП-ядра 0: метаданные — ноль, это не событие с номером 0.
    assert_eq!(read(&b, &l, 0, 0), None);
    // В кольце ЦП-ядра 0 — запись, выдающая себя за запись ЦП-ядра 1.
    let at = l.record(0, 4);
    b.store(at + 8, meta(events::irq::enter.id, 1, 1, 4));
    assert_eq!(read(&b, &l, 0, 4), None);
    // «Кольцо» ЦП-ядра 2 за раскладкой (внутри отображения) не читается.
    let beyond = HEADER + 2 * l.stride();
    b.store(beyond + 8, meta(events::irq::enter.id, 2, 1, 0));
    assert_eq!(read(&b, &l, 2, 0), None);
}

#[test]
fn recent_is_bounded_by_ring_even_for_huge_head() {
    // Номер из недоверенного заголовка огромный — обход не дольше кольца.
    let l = Layout { cores: 1, records: 16 };
    let b = Buf::new(l.size());
    assert_eq!(recent(&b, &l, 0, 1 << 20, 1 << 20, |_| {}), 0);
    let loads: u32 = b.reads.borrow().values().sum();
    assert!(loads <= 16, "{loads} чтений");
}

#[test]
fn layout_fit_accepts_exact_size_and_header_rejects_odd_rings() {
    assert_eq!(Layout::fit(12, HEADER + 12 * 65536).unwrap().records, 1024);
    assert_eq!(Layout::fit(12, HEADER + 12 * 65536 - 1).unwrap().records, 512);
    // Шаг согласован с числом записей, но оно не степень двойки или вне пределов — отказ.
    let b = Buf::new(4 << 20);
    let l = Layout { cores: 2, records: 16 };
    for (off, v) in l.header_words(1) {
        b.store(off, v);
    }
    for records in [1000u64, 8, 2048] {
        b.store(hdr::CORES, 2 | (records << 32));
        b.store(hdr::STRIDE, records * RECORD as u64);
        assert_eq!(Layout::from_header(&b), None, "{records}");
    }
}

/// Буфер из байтов (снимок отображения) для читателя.
struct Bytes<'a>(&'a [u8]);

impl Words for Bytes<'_> {
    fn load(&self, off: usize) -> Option<u64> {
        let b = self.0.get(off..off.checked_add(8)?)?;
        off.is_multiple_of(8).then(|| u64::from_le_bytes(b.try_into().unwrap()))
    }
}

/// Мутационный фаззер: читатель разбирает недоверенный снимок буфера без паники.
#[test]
fn mutational_fuzz_reader_never_panics() {
    let l = Layout { cores: 2, records: 16 };
    let b = Buf::new(l.size());
    for (off, v) in l.header_words(1000) {
        b.store(off, v);
    }
    for i in 0..20u64 {
        b.write(&l, (i % 2) as usize, i / 2, &events::sched::switch, i, &[i, i + 1, 1]);
    }
    b.store(l.ctl(0, hdr::CTL_HEAD), 10);
    b.store(l.ctl(1, hdr::CTL_HEAD), 10);
    let mut seed = vec![0u8; l.size()];
    for (&off, &v) in b.words.borrow().iter() {
        seed[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    aid_mutfuzz::run("trace", &[seed], 2000, aid_mutfuzz::as_is, |data| {
        let w = Bytes(data);
        if let Some((l, freq)) = Layout::from_header(&w) {
            for c in 0..l.cores {
                let head = w.load(l.ctl(c, hdr::CTL_HEAD)).unwrap_or(0);
                recent(&w, &l, c, head, u64::MAX, |r| {
                    let _ = Line { rec: r, freq }.to_string();
                });
            }
        }
    });
}

#[test]
fn writer_checks_the_whole_ring_before_its_first_access() {
    for (base, mask, len, expected) in [
        (0, 0, 64, true), (0, 0, 63, false), (1, 0, 128, false),
        (64, 1, 192, true), (64, 1, 191, false), (64, 2, 1024, false),
        (usize::MAX - 63, 0, usize::MAX, false), (0, u64::MAX, usize::MAX, false),
        (0, (1 << 60) - 1, usize::MAX, false),
    ] {
        assert_eq!(RingAddr { base, mask }.fits(len), expected);
    }
    for cores in 1..=MAX_CORES {
        let l = Layout::fit(cores, 2 << 20).unwrap();
        for core in 0..cores {
            let r = l.ring(core).unwrap();
            assert!(r.fits(l.size()));
            let end = l.record(core, u64::MAX) + RECORD;
            assert!(r.fits(end));
            assert!(!r.fits(end - 1));
            for index in [0, 1, r.mask, r.mask + 1, u64::MAX] {
                let offset = r.record(index);
                assert!(offset.is_multiple_of(RECORD) && offset + RECORD <= end);
                assert_eq!(offset, l.record(core, index));
            }
        }
    }
}

#[test]
fn writer_cursor_matches_reader_offsets() {
    // Писатель ядра адресует записи без деления: смещения — те же, что у читателя, на всех
    // раскладках, которые даёт `fit`, и для номеров далеко за кругом кольца.
    for cores in [1usize, 2, 3, 12, 64, 128] {
        for max in [64 << 10, 256 << 10, 2 << 20] {
            let Some(l) = Layout::fit(cores, max) else {
                continue;
            };
            let last = u64::from(l.records) - 1;
            for core in [0, cores / 2, cores - 1] {
                let r = l.ring(core).expect("записей — степень двойки, ЦП-ядро в раскладке");
                for index in [0u64, 1, 15, 16, last, last + 1, 1 << 40, u64::MAX] {
                    assert_eq!(r.record(index), l.record(core, index), "{l:?} {core} {index}");
                }
            }
            // ЦП-ядра вне раскладки — кольца нет.
            assert!(l.ring(cores).is_none());
        }
    }
    // Не степень двойки (раскладку собрали руками) — кольца нет.
    assert!(Layout { cores: 1, records: 1000 }.ring(0).is_none());
    assert!(Layout { cores: 1, records: 0 }.ring(0).is_none());
}
