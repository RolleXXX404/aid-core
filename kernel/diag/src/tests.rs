// SPDX-License-Identifier: Apache-2.0
use aid_abi::diag;
use aid_abi::log::{CONT, KERNEL, LEVEL_MACHINE, LEVEL_TEXT, RECORD_MAX, TEXT_MAX};

use crate::field::{Kind, MAX_STRIDE, Rec, Record, View};
use crate::log::{self, Meta, Ring};
use crate::section::{self, Section, cpu, dev, mem, obj, pool, proc, sys, thread};
use crate::snap::{self, Builder, Entry, Header, Snapshot};
use crate::text::{self, Line};

/// Запись раздела с правдоподобными значениями: поле `i` — от `seed` и номера поля.
pub(crate) fn sample(s: &Section, seed: u64) -> Rec {
    let mut r = Rec::new();
    for (i, f) in s.fields.iter().enumerate() {
        let v = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(i as u32 * 7) ^ i as u64;
        match f.kind {
            Kind::Text(_) => r.set_text(f, b"init-\"q\"\\"),
            Kind::Name(names) => r.set(f, v % names.len() as u64),
            Kind::Flags(names) => r.set(f, v & ((1 << names.len()) - 1)),
            Kind::Opt8 | Kind::Opt16 | Kind::Opt32 if seed.is_multiple_of(3) => {
                r.set(f, f.kind.none().unwrap_or(0))
            }
            Kind::List16(n) | Kind::List32(n) => {
                for k in 0..usize::from(n) {
                    r.set_item(f, k, v.rotate_left(k as u32) & 0x7fff);
                }
            }
            Kind::I64 => r.set_signed(f, -(v as i64 >> 3).abs()),
            _ => r.set(f, v),
        }
    }
    r
}

#[test]
fn sections_are_laid_out_as_documented() {
    let mut names = Vec::new();
    for (i, s) in section::ALL.iter().enumerate() {
        assert_eq!(usize::from(s.kind), i, "{}: код не по порядку", s.name);
        assert_eq!(section::by_name(s.name).map(|x| x.kind), Some(s.kind));
        assert!(s.stride as usize <= MAX_STRIDE && s.stride % 8 == 0, "{}: шаг", s.name);
        assert!(!names.contains(&s.name));
        names.push(s.name);
        let mut end = 0;
        let mut fields = Vec::new();
        for f in s.fields {
            assert!(f.off as usize >= end, "{}.{}: поля пересекаются или не по порядку", s.name, f.name);
            assert!(f.end() <= s.stride as usize, "{}.{}: за шагом записи", s.name, f.name);
            assert!((f.off as usize).is_multiple_of(f.kind.scalar().max(1)), "{}.{}: не выровнено", s.name, f.name);
            assert!(f.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
            assert!(f.name != "section" && f.name != "event" && !fields.contains(&f.name));
            fields.push(f.name);
            end = f.end();
        }
    }
    assert_eq!(section::ALL.len(), usize::from(diag::SECTIONS));
    assert_eq!(diag::ALL, (1 << diag::SECTIONS) - 1);
    assert_eq!(diag::READ_MASK & diag::INSPECT_MASK, 0);
    // Шаги — контракт: менять их можно только вперёд (новые поля в конце).
    let strides: Vec<_> = section::ALL.iter().map(|s| s.stride).collect();
    assert_eq!(strides, [128, 120, 80, 16, 64, 40, 96, 24, 48]);
    assert_eq!(sys::STAGES.len(), sys::STAGES_US.kind.items());
}

#[test]
fn record_fields_round_trip_and_clip_to_size() {
    let mut r = Rec::new();
    r.set(&cpu::N, 0x1_2345);
    assert_eq!(r.get(&cpu::N), 0x2345, "u16 — младшие 16 бит");
    r.set(&cpu::MPIDR, u64::MAX);
    assert_eq!(r.get(&cpu::MPIDR), u64::MAX);
    r.set_signed(&proc::EXIT_CODE, -9);
    assert_eq!(r.signed(&proc::EXIT_CODE), -9);
    r.set_item(&pool::QUOTA, 11, 7);
    r.set_item(&pool::QUOTA, 12, 9);
    assert_eq!(r.item(&pool::QUOTA, 11), 7);
    assert_eq!(r.item(&pool::QUOTA, 12), 0, "за массивом — ничего");
    assert_eq!(r.get(&pool::OBJS), 0, "соседнее поле не задето");
    r.set_text(&proc::NAME, "очень-длинное-имя".as_bytes());
    let t = r.text(&proc::NAME);
    assert!(t.len() <= 16 && core::str::from_utf8(t).is_ok(), "обрезка по знаку: {t:?}");
    r.set_text(&proc::NAME, b"sh");
    assert_eq!(r.text(&proc::NAME), b"sh", "хвост прежнего текста стёрт");
}

#[test]
fn short_view_reads_zeros_past_its_end() {
    let r = sample(&section::CPU, 5);
    let bytes = r.bytes(section::CPU.stride as usize);
    let short = View::new(&bytes[..64]);
    assert_eq!(short.get(&cpu::SWITCHES), r.get(&cpu::SWITCHES));
    assert_eq!(short.get(&cpu::LOAD), 0, "поле за коротким шагом — ноль");
    assert_eq!(View::new(&[]).text(&proc::NAME), b"");
}

/// Снимок с записями `per` каждого раздела маски в буфере `cap`.
fn build(cap: usize, mask: u64, per: impl Fn(u16) -> u32, busy: u64) -> (Vec<u8>, Builder) {
    let mut buf = vec![0xeeu8; cap];
    let mut b = Builder::new(cap, mask).expect("место под заголовок");
    for s in section::ALL {
        if !b.begin(s) {
            continue;
        }
        let total = per(s.kind);
        for i in 0..total {
            if let Some(at) = b.record() {
                let r = sample(s, u64::from(i) + u64::from(s.kind) * 100);
                buf[at..at + s.stride as usize].copy_from_slice(r.bytes(s.stride as usize));
            }
        }
        let flags = if busy & diag::bit(s.kind) != 0 { diag::BUSY } else { 0 };
        let (at, entry) = b.end(total, flags).expect("раздел открыт");
        buf[at..at + diag::ENTRY].copy_from_slice(&entry);
    }
    assert!(b.complete());
    let head = b.finish(42);
    buf[..diag::HEADER].copy_from_slice(&head);
    (buf, b)
}

#[test]
fn snapshot_round_trips_through_builder_and_parser() {
    let per = |k: u16| u32::from(k % 4) + 1;
    let (buf, b) = build(1 << 16, diag::ALL, per, 0);
    let snap = Snapshot::parse(&buf).expect("разбор");
    assert_eq!(snap.header.size as usize, b.size());
    assert_eq!(snap.header.sections, diag::SECTIONS);
    assert_eq!(snap.header.uptime_ns, 42);
    assert!(!snap.partial());
    for (sv, s) in snap.sections().zip(section::ALL) {
        assert_eq!(sv.entry.kind, s.kind);
        assert_eq!(sv.desc(), Some(s));
        let recs: Vec<_> = sv.records().collect();
        assert_eq!(recs.len() as u32, per(s.kind));
        for (i, r) in recs.iter().enumerate() {
            let want = sample(s, i as u64 + u64::from(s.kind) * 100);
            assert_eq!(r.raw(), want.bytes(s.stride as usize));
        }
    }
}

#[test]
fn small_buffer_truncates_sections_and_marks_partial() {
    let mask = diag::bit(diag::CPU) | diag::bit(diag::THREAD);
    let head = snap::head_bytes(mask);
    let cap = head + 3 * 120 + 40;
    let (buf, _) = build(cap, mask, |_| 5, 0);
    let snap = Snapshot::parse(&buf).unwrap();
    assert!(snap.partial());
    let cpu = snap.section(diag::CPU).unwrap();
    assert_eq!((cpu.entry.count, cpu.entry.total), (3, 5));
    assert!(cpu.truncated());
    let th = snap.section(diag::THREAD).unwrap();
    assert_eq!((th.entry.count, th.entry.total), (1, 5), "в остаток влезла одна запись потока");
    assert!(Builder::new(head - 1, mask).is_none(), "без места под таблицу — отказ");
}

#[test]
fn busy_section_marks_partial() {
    let (buf, _) = build(4096, diag::bit(diag::MEM), |_| 0, diag::bit(diag::MEM));
    let snap = Snapshot::parse(&buf).unwrap();
    assert!(snap.partial() && snap.section(diag::MEM).unwrap().busy());
}

#[test]
fn builder_refuses_sections_out_of_order_or_mask() {
    let mut b = Builder::new(4096, diag::bit(diag::CPU) | diag::bit(diag::MEM)).unwrap();
    assert!(!b.begin(&section::SYS), "вне маски");
    assert!(b.begin(&section::MEM));
    assert!(!b.begin(&section::CPU), "раздел уже открыт");
    b.end(0, 0).unwrap();
    assert!(!b.begin(&section::CPU), "не по порядку");
    assert!(b.end(0, 0).is_none());
    assert!(!b.complete());
}

#[test]
fn bound_covers_any_snapshot_of_capacities() {
    let caps = |k: u16| [1, 12, 1, 16, 8, 256, 32, 80, 64][usize::from(k)];
    let n = snap::bound(diag::ALL, caps);
    let (buf, b) = build(n, diag::ALL, caps, 0);
    assert_eq!(b.size(), n);
    assert!(!Snapshot::parse(&buf).unwrap().partial());
    assert_eq!(snap::bound(0, caps), diag::HEADER);
}

#[test]
fn parser_rejects_inconsistent_snapshots() {
    let (good, _) = build(4096, diag::bit(diag::OBJ) | diag::bit(diag::PROC), |_| 2, 0);
    let size = Snapshot::parse(&good).unwrap().header.size as usize;
    assert_eq!(Snapshot::parse(&good[..10]).unwrap_err(), snap::Error::Header);
    assert_eq!(Snapshot::parse(&good[..size - 1]).unwrap_err(), snap::Error::Size);
    let mut v = good.clone();
    v[4] = 2;
    assert_eq!(Snapshot::parse(&v).unwrap_err(), snap::Error::Version(2));
    let mut v = good.clone();
    v[12] = 1;
    assert_eq!(Snapshot::parse(&v).unwrap_err(), snap::Error::Header, "резерв");
    let entry = |v: &mut Vec<u8>, f: &dyn Fn(&mut Entry)| {
        let mut e = Entry::decode(&v[diag::HEADER..]).unwrap();
        f(&mut e);
        v[diag::HEADER..diag::HEADER + diag::ENTRY].copy_from_slice(&e.encode());
    };
    for (what, f) in [
        ("смещение в таблице", &(|e: &mut Entry| e.offset = 8) as &dyn Fn(&mut Entry)),
        ("за концом", &|e: &mut Entry| e.count = 1000),
        ("шаг 0", &|e: &mut Entry| e.stride = 0),
        ("count > total", &|e: &mut Entry| e.total = 1),
        ("переполнение", &|e: &mut Entry| e.offset = u32::MAX),
    ] {
        let mut v = good.clone();
        entry(&mut v, f);
        assert_eq!(Snapshot::parse(&v).unwrap_err(), snap::Error::Entry(0), "{what}");
    }
    // Неизвестный код раздела — не ошибка: разбор пропустит его описание.
    let mut v = good.clone();
    entry(&mut v, &|e: &mut Entry| e.kind = 77);
    let s = Snapshot::parse(&v).unwrap();
    assert!(s.sections().next().unwrap().desc().is_none());
    assert_eq!(Header::decode(&good).unwrap().version, diag::VERSION);
}

#[test]
fn machine_line_is_stable() {
    let mut r = Rec::new();
    r.set(&cpu::N, 1);
    r.set(&cpu::CLUSTER, 0);
    r.set(&cpu::CLASS, 1);
    r.set(&cpu::STATE, cpu::ONLINE);
    r.set(&cpu::MCLASS, 0xff);
    r.set(&cpu::MPIDR, 0x100);
    r.set(&cpu::MIDR, 0x410f_d034);
    r.set(&cpu::CURRENT, u64::from(u32::MAX));
    r.set(&cpu::SWITCHES, 12);
    r.set(&cpu::IDLE_NS, 1_500_000);
    r.set(&cpu::MHZ, 2000);
    let line = Line(&section::CPU, &r).to_string();
    assert_eq!(
        line,
        "@aid:diag section=cpu n=1 cluster=0 class=1 state=online mclass=- mpidr=0x100 midr=0x410fd034 current=- switches=12 preemptions=0 wakeups=0 idle_ns=1500000 timer_irqs=0 ipis=0 ipc_fast=0 ipc_slow=0 fp_switches=0 throttles=0 load=0 mhz=2000 stack_peak=0"
    );
    let mut p = Rec::new();
    p.set(&proc::PID, 0);
    p.set(&proc::STATE, 1);
    p.set_signed(&proc::EXIT_CODE, -9);
    p.set(&proc::POOL, 0xffff);
    p.set_text(&proc::NAME, "и\"н\\\n".as_bytes());
    assert_eq!(
        Line(&section::PROC, &p).to_string(),
        "@aid:diag section=proc pid=0 generation=0 state=alive threads=0 exit_code=-9 pages=0 cpu_ns=0 pool=- handles=0 name=\"и\\\"н\\\\\\n\""
    );
    let mut t = Rec::new();
    t.set(&thread::FLAGS, thread::THROTTLED | thread::IN_EXCEPTION | 0x80);
    let line = Line(&section::THREAD, &t).to_string();
    assert!(line.contains(" flags=throttled,exception,0x80 "), "{line}");
}

#[test]
fn every_section_round_trips_through_machine_lines() {
    for s in section::ALL {
        for seed in 0..12 {
            let r = sample(s, seed);
            let line = Line(s, &r).to_string();
            let (got_s, got) = text::parse_line(&line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
            assert_eq!(got_s, s);
            assert_eq!(
                got.bytes(s.stride as usize),
                r.bytes(s.stride as usize),
                "{line}"
            );
        }
    }
}

#[test]
fn line_parser_skips_unknown_fields_and_rejects_bad_values() {
    let (s, r) = text::parse_line("@aid:diag section=mem future=7 ram=4096").unwrap();
    assert_eq!((s.name, r.get(&mem::RAM)), ("mem", 4096));
    for bad in [
        "@aid:diag section=nope ram=1",
        "@aid:diag event=end",
        "section=cpu n=70000",
        "section=cpu n=-1",
        "section=cpu mpidr=256",
        "section=cpu n=0x1",
        "section=cpu state=sleeping",
        "section=proc name=sh",
        "section=proc name=\"unterminated",
        "section=proc name=\"\\q\"",
        "section=proc name=\"12345678901234567\"",
        "section=pool quota=1,2",
        "section=pool quota=1,2,3,4,5,6,7,8,9,10,11,12,13",
        "section=thread flags=throttled,bogus",
        "section=cpu n",
        "section=proc exit_code=-9223372036854775809",
    ] {
        assert!(text::parse_line(bad).is_err(), "{bad}");
    }
    let (_, r) = text::parse_line("section=proc exit_code=-9223372036854775808 name=\"\\u{41}\"").unwrap();
    assert_eq!(r.signed(&proc::EXIT_CODE), i64::MIN);
    assert_eq!(r.text(&proc::NAME), b"A");
    let (_, r) = text::parse_line("section=obj kind=40 live=1").unwrap();
    assert_eq!(r.get(&obj::KIND), 40, "имя вне таблицы — число");
    let (_, r) = text::parse_line("section=dev flags=claimed,pci owner=- intid=33").unwrap();
    assert_eq!(r.get(&dev::FLAGS), dev::CLAIMED | dev::PCI);
    assert_eq!(r.get(&dev::OWNER), u64::from(u32::MAX));
}

#[test]
fn tokens_handle_quotes_and_spaces() {
    let toks: Vec<_> = text::tokens("@aid:diag a=1  b=\"x y \\\" z\" c=-\n")
        .map(|t| t.unwrap())
        .map(|t| (t.key, t.value, t.quoted))
        .collect();
    assert_eq!(
        toks,
        [("a", "1", false), ("b", "x y \\\" z", true), ("c", "-", false)]
    );
    assert!(text::tokens("a=\"x\"y").any(|t| t.is_err()));
    let mut out = [0u8; 8];
    assert_eq!(text::unescape("a\\u{44f}", &mut out), Some(3));
    assert_eq!(text::unescape("abcdefghi", &mut out), None, "не помещается");
    assert_eq!(text::unescape("\\u{110000}", &mut out), None);
}

#[test]
fn human_table_aligns_columns() {
    let mut a = Rec::new();
    a.set(&mem::RAM, 3 << 29);
    a.set(&mem::FRAME_BYTES, 4096);
    let mut out = String::new();
    text::table(&mut out, &section::MEM, [a].into_iter()).unwrap();
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines[0], "Память (1):");
    assert!(lines[1].starts_with("  frame_bytes  ram      kernel"), "{}", lines[1]);
    assert!(lines[2].starts_with("  4096         1,5 ГиБ  0 Б"), "{}", lines[2]);
    assert!(lines.iter().all(|l| !l.ends_with(' ')), "без пробелов в хвосте:\n{out}");
    let mut t = Rec::new();
    t.set(&thread::CPU_NS, 12_345_678);
    let mut out = String::new();
    text::table(&mut out, &section::THREAD, [t].into_iter()).unwrap();
    assert!(out.contains("12,3 мс"), "{out}");
}

fn meta(i: u64) -> Meta {
    Meta {
        time_ns: 1000 + i,
        pid: if i.is_multiple_of(2) { KERNEL } else { i as u32 },
        generation: i as u32 / 3,
        core: (i % 5) as u16,
        level: if i.is_multiple_of(3) { LEVEL_MACHINE } else { LEVEL_TEXT },
        flags: if i.is_multiple_of(7) { CONT } else { 0 },
    }
}

fn ring(bytes: usize) -> (Ring, Vec<u8>, Vec<u32>) {
    let data = vec![0u8; bytes];
    let offs = vec![0u32; Ring::slots_for(bytes)];
    let mut r = Ring::new();
    assert!(r.start(&data, &offs));
    (r, data, offs)
}

/// Запись `seq` целиком, кусками по `chunk`.
fn read_record(r: &Ring, data: &[u8], offs: &[u32], seq: u64, chunk: usize) -> Option<Vec<u8>> {
    let total = r.len_of(data, offs, seq)?;
    let mut out = Vec::new();
    while out.len() < total {
        let mut buf = vec![0u8; chunk];
        let n = r.copy(data, offs, seq, out.len(), &mut buf)?;
        out.extend_from_slice(&buf[..n]);
    }
    Some(out)
}

#[test]
fn ring_keeps_newest_records_and_finds_any_by_seq() {
    let (mut r, mut data, mut offs) = ring(Ring::MIN_BYTES);
    let text = |i: u64| format!("строка {i} {}", "x".repeat((i as usize * 37) % 300));
    for i in 0..200 {
        assert_eq!(r.push(&mut data, &mut offs, &meta(i), text(i).as_bytes()), Some(i));
    }
    assert_eq!(r.next(), 200);
    assert!(r.oldest() > 0 && r.oldest() < 200, "старые вытеснены: {}", r.oldest());
    assert!(r.len_of(&data, &offs, r.oldest() - 1).is_none());
    assert!(r.len_of(&data, &offs, 200).is_none());
    let mut buf = Vec::new();
    for seq in r.oldest()..r.next() {
        buf.extend(read_record(&r, &data, &offs, seq, 61).unwrap());
    }
    let got: Vec<_> = log::records(&buf).map(|x| x.unwrap()).collect();
    assert_eq!(got.len() as u64, r.next() - r.oldest());
    for rec in got {
        assert_eq!(rec.text, text(rec.seq).as_bytes());
        assert_eq!(rec.meta, meta(rec.seq));
    }
}

#[test]
fn ring_wraps_records_across_the_end() {
    let (mut r, mut data, mut offs) = ring(Ring::MIN_BYTES);
    let text = |i: u64| -> Vec<u8> {
        (0..TEXT_MAX - (i as usize * 13)).map(|k| (k as u64 * 7 + i) as u8).collect()
    };
    for i in 0..9 {
        r.push(&mut data, &mut offs, &meta(i), &text(i));
    }
    let mut wrapped = 0;
    for seq in r.oldest()..r.next() {
        let bytes = read_record(&r, &data, &offs, seq, 256).unwrap();
        let rec = log::records(&bytes).next().unwrap().unwrap();
        assert_eq!(rec.seq, seq);
        assert_eq!(rec.text, text(seq).as_slice(), "запись {seq}");
        let at = offs[seq as usize % offs.len()] as usize;
        wrapped += usize::from(at + bytes.len() > data.len());
    }
    assert!(wrapped > 0, "ни одна запись не перешла через конец кольца");
    let over = vec![b'z'; TEXT_MAX + 100];
    let seq = r.push(&mut data, &mut offs, &meta(1), &over).unwrap();
    assert_eq!(r.len_of(&data, &offs, seq), Some(RECORD_MAX), "текст обрезан до TEXT_MAX");
}

#[test]
fn ring_slot_limit_evicts_tiny_records() {
    let (mut r, mut data, mut offs) = ring(Ring::MIN_BYTES);
    let slots = Ring::slots_for(Ring::MIN_BYTES) as u64;
    for i in 0..slots * 3 {
        r.push(&mut data, &mut offs, &meta(i), b"");
    }
    assert!(r.next() - r.oldest() <= slots);
    for seq in r.oldest()..r.next() {
        assert_eq!(r.len_of(&data, &offs, seq), Some(32));
    }
}

#[test]
fn ring_refuses_unsized_or_foreign_arrays() {
    let mut r = Ring::new();
    let mut data = vec![0u8; 3000];
    let mut offs = vec![0u32; 100];
    assert!(!r.start(&data, &offs));
    assert!(r.push(&mut data, &mut offs, &meta(0), b"x").is_none());
    let (mut r, _, _) = ring(1 << 13);
    let mut small = vec![0u8; 1 << 12];
    let mut soffs = vec![0u32; Ring::slots_for(1 << 12)];
    assert!(r.push(&mut small, &mut soffs, &meta(0), b"x").is_none(), "чужие массивы");
}

#[test]
fn log_buffer_parser_rejects_damage() {
    let (mut r, mut data, mut offs) = ring(Ring::MIN_BYTES);
    for i in 0..3 {
        r.push(&mut data, &mut offs, &meta(i), b"abc");
    }
    let mut buf = Vec::new();
    for seq in 0..3 {
        buf.extend(read_record(&r, &data, &offs, seq, 1000).unwrap());
    }
    assert_eq!(log::records(&buf).count(), 3);
    assert_eq!(log::records(&buf[..buf.len() - 1]).last(), Some(Err(log::Error::Short)));
    let mut v = buf.clone();
    v[30] = 1;
    assert_eq!(log::records(&v).next(), Some(Err(log::Error::Garbage)));
    let mut v = buf.clone();
    v[32 + 3] = 1;
    assert_eq!(log::records(&v).next(), Some(Err(log::Error::Garbage)), "дополнение");
    let mut v = buf.clone();
    v[24..26].copy_from_slice(&(TEXT_MAX as u16 + 1).to_le_bytes());
    assert_eq!(log::records(&v).next(), Some(Err(log::Error::TooLong)));
    let mut v = buf.clone();
    v[40..48].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(log::records(&v).nth(1), Some(Err(log::Error::Order)));
    assert_eq!(log::record_len(0), 32);
    assert_eq!(log::record_len(9), 48);
}

mod view_tests {
    use aid_abi::diag;

    use crate::field::Rec;
    use crate::section::{self, Section, cpu, dev, irq, mem, obj, pool, proc, sys, thread};
    use crate::snap::{Builder, Snapshot};
    use crate::view::{self, WIDTH};

    /// Снимок из записей разделов (по возрастанию кода); `busy` — разделы с флагом BUSY.
    fn snapshot(parts: &[(&Section, Vec<Rec>)], busy: u64) -> Vec<u8> {
        let mask = parts.iter().fold(0, |m, (s, _)| m | diag::bit(s.kind));
        let mut buf = vec![0u8; 1 << 16];
        let mut b = Builder::new(buf.len(), mask).unwrap();
        for (s, recs) in parts {
            assert!(b.begin(s));
            for r in recs {
                let at = b.record().unwrap();
                buf[at..at + s.stride as usize].copy_from_slice(r.bytes(s.stride as usize));
            }
            let flags = if busy & diag::bit(s.kind) != 0 { diag::BUSY } else { 0 };
            let (at, e) = b.end(recs.len() as u32, flags).unwrap();
            buf[at..at + diag::ENTRY].copy_from_slice(&e);
        }
        let head = b.finish(5_000_000_000);
        buf[..diag::HEADER].copy_from_slice(&head);
        buf.truncate(b.size());
        buf
    }

    fn system() -> Rec {
        let mut r = Rec::new();
        // Ненулевое начало счётчика у гостя KVM. Время в ядре — ровно 4 с.
        r.set(&sys::UPTIME_NS, 2_706_512_000_000);
        r.set(&sys::ENTRY_NS, 2_702_512_000_000);
        r.set(&sys::INIT_NS, 1_234_000_000);
        r.set(&sys::ABI, 2);
        r.set(&sys::CORES, 12);
        r.set(&sys::ONLINE, 11);
        r.set(&sys::MODE, sys::SERVICE);
        r.set(&sys::PROCS, 6);
        r.set(&sys::THREADS, 40);
        r.set_text(&sys::VERSION, b"0.1.0");
        for i in 0..9 {
            r.set_item(&sys::STAGES_US, i, 100_000 * (i as u64 + 1));
        }
        r
    }

    fn cores() -> Vec<Rec> {
        (0..12)
            .map(|i| {
                let mut r = Rec::new();
                r.set(&cpu::N, i);
                r.set(&cpu::CLUSTER, i / 4);
                r.set(&cpu::CLASS, u64::from(i >= 8));
                r.set(&cpu::MCLASS, if i == 9 { 0 } else { u64::from(u8::MAX) });
                r.set(&cpu::STATE, if i == 11 { cpu::RUNNING } else { cpu::ONLINE });
                r.set(&cpu::MHZ, 2_600);
                r.set(&cpu::IDLE_NS, 1_000_000_000 * (i % 5));
                r.set(&cpu::SWITCHES, 1_234_567 * i);
                r.set(&cpu::TIMER_IRQS, 99_999);
                r.set(&cpu::IPIS, 12_345);
                r.set(&cpu::IPC_FAST, 4_000_000);
                r.set(&cpu::CURRENT, if i == 0 { 17 } else { u64::from(u32::MAX) });
                r
            })
            .collect()
    }

    fn procs() -> Vec<Rec> {
        ["init", "uart", "shell", "mon", "vblk-драйвер-16", "fuzz"]
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let mut r = Rec::new();
                r.set(&proc::PID, i as u64);
                r.set(&proc::GENERATION, 3);
                r.set(&proc::STATE, 1);
                r.set(&proc::THREADS, 4);
                r.set(&proc::PAGES, 4_321);
                r.set(&proc::CPU_NS, 987_654_321);
                r.set(&proc::POOL, i as u64);
                r.set(&proc::HANDLES, 200);
                r.set_signed(&proc::EXIT_CODE, -9);
                r.set_text(&proc::NAME, n.as_bytes());
                r
            })
            .collect()
    }

    fn threads() -> Vec<Rec> {
        (0..40)
            .map(|i| {
                let mut r = Rec::new();
                r.set(&thread::TID, i);
                r.set(&thread::PID, i % 6);
                r.set(&thread::STATE, 4);
                r.set(&thread::WAIT, 1 + i % 10);
                r.set(&thread::BLOCKED_ON, if i % 2 == 0 { 101 } else { u64::from(u32::MAX) });
                r.set(&thread::HOME, i % 12);
                r.set(&thread::CPU_NS, 1_500_000 * i);
                r
            })
            .collect()
    }

    fn devs() -> Vec<Rec> {
        (0..34)
            .map(|i| {
                let mut r = Rec::new();
                r.set(&dev::N, i);
                r.set(&dev::KIND, if i < 32 { 1 } else { 2 });
                r.set(&dev::BASE, 0x1_0a00_0000 + 0x200 * i);
                r.set(&dev::SIZE, 0x200);
                r.set(&dev::INTID, 48 + i);
                let claimed = i == 3;
                r.set(&dev::FLAGS, dev::COHERENT | if claimed { dev::CLAIMED } else { 0 });
                r.set(&dev::OWNER, if claimed { 3 } else { u64::from(u32::MAX) });
                r.set(&dev::OWNER_GEN, if claimed { 3 } else { 0 });
                r
            })
            .collect()
    }

    fn render(f: fn(&mut dyn core::fmt::Write, &Snapshot<'_>) -> core::fmt::Result, buf: &[u8]) -> String {
        let s = Snapshot::parse(buf).unwrap();
        let mut out = String::new();
        f(&mut out, &s).unwrap();
        out
    }

    fn assert_fits(out: &str) {
        for line in out.lines() {
            assert!(line.chars().count() <= WIDTH, "шире {WIDTH}: «{line}» ({})", line.chars().count());
            assert!(!line.ends_with(' '), "пробел в хвосте: «{line}»");
        }
    }

    #[test]
    fn every_view_fits_eighty_columns() {
        let mut m = Rec::new();
        m.set(&mem::RAM, 16 << 30);
        m.set(&mem::FRAME_BYTES, 4096);
        m.set(&mem::KERNEL, 2 << 30);
        let objs: Vec<Rec> = (0..16)
            .map(|k| {
                let mut r = Rec::new();
                r.set(&obj::KIND, k);
                r.set(&obj::LIVE, if k == 11 { u64::from(u32::MAX) } else { k * 3 });
                r.set(&obj::CAPACITY, 256);
                r
            })
            .collect();
        let pools: Vec<Rec> = (0..5)
            .map(|i| {
                let mut r = Rec::new();
                r.set(&pool::ID, i);
                r.set(&pool::PARENT, if i == 0 { u64::from(u16::MAX) } else { 0 });
                r.set(&pool::LIMIT, 15 << 30);
                r.set(&pool::USED, 1 << 30);
                r.set(&pool::PEAK, 3 << 29);
                r.set_item(&pool::QUOTA, 0, 32);
                r.set_item(&pool::OBJS, 0, 7);
                r
            })
            .collect();
        let lines: Vec<Rec> = (0..20)
            .map(|i| {
                let mut r = Rec::new();
                r.set(&irq::INTID, if i < 3 { i } else { 8192 + i });
                r.set(&irq::KIND, if i < 3 { irq::SGI } else { irq::LPI });
                r.set(&irq::OWNER, if i < 3 { irq::IPI } else { irq::DEVICE_OWNED });
                r.set(&irq::DEVICE, if i < 3 { u64::from(u32::MAX) } else { i });
                r.set(&irq::FIRED, 123_456_789);
                r
            })
            .collect();
        let buf = snapshot(
            &[
                (&section::SYS, vec![system()]),
                (&section::CPU, cores()),
                (&section::MEM, vec![m]),
                (&section::OBJ, objs),
                (&section::PROC, procs()),
                (&section::THREAD, threads()),
                (&section::POOL, pools),
                (&section::IRQ, lines),
                (&section::DEV, devs()),
            ],
            diag::bit(diag::MEM),
        );
        for (name, _, f) in view::COMMANDS {
            let out = render(f, &buf);
            assert!(!out.is_empty(), "{name}: пусто");
            assert_fits(&out);
        }
    }

    #[test]
    fn cpu_view_shows_states_idle_share_and_current_thread() {
        let buf = snapshot(&[(&section::SYS, vec![system()]), (&section::CPU, cores())], 0);
        let out = render(view::cpus, &buf);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "ЦП-ядра: в сети 11 из 12");
        assert!(lines[1].contains("простой") && lines[1].contains("поток"), "{}", lines[1]);
        assert!(lines[2].trim_start().starts_with("0 в сети") && lines[2].ends_with(" 17"), "{}", lines[2]);
        assert!(lines[4].contains(" 50%"), "ЦП-ядро 2: 2 с простоя из 4 с — {}", lines[4]);
        assert!(lines[11].contains("1/0"), "класс по замеру отличается: {}", lines[11]);
        assert!(lines[13].contains("висит"), "{}", lines[13]);
    }

    #[test]
    fn cpu_idle_does_not_wrap_or_divide_by_zero() {
        let mut r = system();
        r.set(&sys::UPTIME_NS, 1);
        let buf = snapshot(&[(&section::SYS, vec![r]), (&section::CPU, cores())], 0);
        assert!(render(view::uptime, &buf).starts_with("время работы: 0 мс\n"));
        assert!(!render(view::cpus, &buf).contains('%'));

        let mut r = system();
        r.set(&sys::ENTRY_NS, 0);
        r.set(&sys::UPTIME_NS, u64::MAX);
        let mut list = cores();
        list[0].set(&cpu::IDLE_NS, u64::MAX);
        let buf = snapshot(&[(&section::SYS, vec![r]), (&section::CPU, list)], 0);
        assert!(render(view::cpus, &buf).contains("100%"));
    }

    #[test]
    fn uptime_view_lists_boot_stages() {
        let buf = snapshot(&[(&section::SYS, vec![system()])], 0);
        let out = render(view::uptime, &buf);
        assert!(out.starts_with("время работы: 4000 мс\n"), "{out}");
        assert!(out.contains("режим: служба") && out.contains("в сети 11 из 12"), "{out}");
        assert!(out.contains("init — через 1,2 с после входа"), "{out}");
        assert!(out.contains("probe 100") && out.contains("init-start 900"), "{out}");
        assert!(!out.contains(" init 0"), "непройденный этап не печатается: {out}");
        assert_fits(&out);
    }

    #[test]
    fn device_view_names_the_owner_process() {
        let buf = snapshot(&[(&section::PROC, procs()), (&section::DEV, devs())], 0);
        let out = render(view::devices, &buf);
        assert!(out.starts_with("Устройства: 34, взято 1\n"), "{out}");
        let row = out.lines().find(|l| l.trim_start().starts_with("3 ")).unwrap();
        assert!(row.ends_with("3 mon"), "{row}");
        assert!(out.contains("PCIe") && out.contains("0x10a000000"), "{out}");
    }

    #[test]
    fn views_say_what_is_missing_or_incomplete() {
        let buf = snapshot(&[(&section::SYS, vec![system()])], 0);
        let out = render(view::processes, &buf);
        assert_eq!(out, "Процессы: нет в снимке (нужно право INSPECT у Diag)\n");
        let mut m = Rec::new();
        m.set(&mem::RAM, 1 << 30);
        let buf = snapshot(&[(&section::MEM, vec![m])], diag::bit(diag::MEM));
        let out = render(view::memory, &buf);
        assert!(out.ends_with("(данные неполны: блокировка была занята)\n"), "{out}");
        let (mask, _) = view::command("cpu").unwrap();
        assert_eq!(mask, diag::bit(diag::SYS) | diag::bit(diag::CPU));
        assert!(view::command("nope").is_none());
    }

    /// Запись `HANDLE_LIST`: дескриптор, вид, права (резервы — нули).
    fn cap(h: u32, kind: u16, rights: u32) -> [u8; aid_abi::handle_list::RECORD] {
        let mut r = [0u8; aid_abi::handle_list::RECORD];
        r[0..4].copy_from_slice(&h.to_le_bytes());
        r[4..6].copy_from_slice(&kind.to_le_bytes());
        r[8..12].copy_from_slice(&rights.to_le_bytes());
        r
    }

    #[test]
    fn caps_view_counts_transferable_and_wraps_rights() {
        use aid_abi::{obj, rights as r};
        let render = |list: &[u8]| {
            let mut out = String::new();
            view::caps(&mut out, list).unwrap();
            assert_fits(&out);
            out
        };
        let mut list = Vec::new();
        list.extend(cap(1, obj::LOG, r::READ | r::WRITE));
        list.extend(cap(258, obj::DIAG, r::READ | r::INSPECT | r::TRANSFER));
        list.extend(cap(7, 99, 0));
        list.extend([1, 2, 3]);
        let out = render(&list);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines,
            [
                "Capabilities: 3, передаваемых (TRANSFER) — 1",
                "  дескр. вид          права",
                "       1 Log          READ WRITE",
                "     258 Diag         READ TRANSFER INSPECT",
                "       7 ?            —",
            ],
            "хвост короче записи не читается"
        );
        // Все права и неизвестный бит: перенос под столбец прав; дескриптор шире — столбцы шире у
        // всех строк.
        let mut list = Vec::new();
        list.extend(cap(4_000_000_000, obj::POOL, r::ALL | 1 << 20));
        list.extend(cap(3, obj::CLOCK, r::READ));
        let out = render(&list);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[1..],
            [
                "    дескр. вид          права",
                "4000000000 Pool         READ WRITE EXECUTE MAP DUPLICATE TRANSFER SIGNAL WAIT",
                "                        MANAGE INSPECT TERMINATE 0x100000",
                "         3 Clock        READ",
            ]
        );
    }

    #[test]
    fn kind_and_right_names_follow_the_abi() {
        use aid_abi::{obj, rights as r};
        assert_eq!(view::KIND_NAMES.len(), usize::from(obj::FRAMEBUFFER) + 1);
        for (kind, name) in [(obj::LOG, "Log"), (obj::PROCESS, "Process"), (obj::BOOT_PACKAGE, "BootPackage"), (obj::POOL, "Pool"), (obj::DIAG, "Diag"), (obj::FRAMEBUFFER, "Framebuffer")] {
            assert_eq!(view::KIND_NAMES[usize::from(kind)], name);
        }
        assert_eq!(r::ALL, (1 << view::RIGHT_NAMES.len()) - 1);
        for (bit, name) in [(r::READ, "READ"), (r::TRANSFER, "TRANSFER"), (r::INSPECT, "INSPECT"), (r::TERMINATE, "TERMINATE")] {
            assert_eq!(view::RIGHT_NAMES[bit.trailing_zeros() as usize], name);
        }
    }
}

#[test]
fn monitor_lines_parse_like_kernel_lines() {
    use crate::text::Fields;
    let r = sample(&section::PROC, 4);
    let mon = format!("@mon {}", Fields(&section::PROC, &r));
    let (s, got) = text::parse_line(&mon).unwrap();
    assert_eq!(s.name, "proc");
    assert_eq!(got.bytes(64), r.bytes(64));
    assert_eq!(Line(&section::PROC, &r).to_string(), format!("@aid:diag {}", Fields(&section::PROC, &r)));
    assert!(text::parse_line("@mon").is_err());
}
