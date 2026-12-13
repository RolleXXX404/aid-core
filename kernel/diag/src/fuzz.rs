// SPDX-License-Identifier: Apache-2.0
//! Мутационные фаззеры недоверенного ввода (ADR 060): снимок, машинные строки, буфер журнала;
//! кольцо журнала — против модели.

use std::collections::VecDeque;

use aid_abi::diag;
use aid_abi::log::TEXT_MAX;

use crate::field::{Kind, Rec, Record};
use crate::log::{self, Meta, Ring};
use crate::section::{self, Section};
use crate::snap::{Builder, Snapshot};
use crate::tests::sample;
use crate::text::{self, Line};

/// Снимок: разделы маски по `per` записей в буфере `cap`.
fn snapshot(cap: usize, mask: u64, per: u32) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let mut b = Builder::new(cap, mask).unwrap();
    for s in section::ALL {
        if !b.begin(s) {
            continue;
        }
        for i in 0..per {
            if let Some(at) = b.record() {
                let r = sample(s, u64::from(i) * 7 + u64::from(s.kind));
                buf[at..at + s.stride as usize].copy_from_slice(r.bytes(s.stride as usize));
            }
        }
        let (at, e) = b.end(per, if s.kind == diag::MEM { diag::BUSY } else { 0 }).unwrap();
        buf[at..at + diag::ENTRY].copy_from_slice(&e);
    }
    let head = b.finish(7);
    buf[..diag::HEADER].copy_from_slice(&head);
    buf.truncate(b.size());
    buf
}

/// Поля записей `a` и `b` раздела `s` совпадают (текст — если он верный UTF-8 у `a`).
fn same_fields(s: &Section, a: &impl Record, b: &impl Record) -> Result<(), String> {
    for f in s.fields {
        let ok = match f.kind {
            Kind::Text(_) => {
                core::str::from_utf8(a.text(f)).is_err() || a.text(f) == b.text(f)
            }
            _ => (0..f.kind.items()).all(|i| a.item(f, i) == b.item(f, i)),
        };
        if !ok {
            return Err(format!("{}.{} не сошлось", s.name, f.name));
        }
    }
    Ok(())
}

fn text_ok(s: &Section, r: &impl Record) -> bool {
    s.fields
        .iter()
        .filter(|f| matches!(f.kind, Kind::Text(_)))
        .all(|f| core::str::from_utf8(r.text(f)).is_ok())
}

#[test]
fn fuzz_snapshot_parser() {
    let seeds = vec![
        snapshot(1 << 14, diag::ALL, 2),
        snapshot(600, diag::bit(diag::CPU) | diag::bit(diag::DEV), 9),
        snapshot(diag::HEADER, 0, 0),
    ];
    aid_mutfuzz::run("diag-snapshot", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        let Ok(snap) = Snapshot::parse(data) else {
            return;
        };
        for sv in snap.sections() {
            let Some(s) = sv.desc() else {
                continue;
            };
            let mut out = String::new();
            text::table(&mut out, s, sv.records()).unwrap();
            for r in sv.records() {
                let line = Line(s, &r).to_string();
                if !text_ok(s, &r) {
                    continue;
                }
                let (got_s, got) = text::parse_line(&line)
                    .unwrap_or_else(|e| panic!("строка снимка не разобрана ({e:?}): {line}"));
                assert_eq!(got_s, s);
                if let Err(why) = same_fields(s, &r, &got) {
                    panic!("{why}: {line}");
                }
            }
        }
    });
}

#[test]
fn fuzz_machine_lines() {
    let mut seeds: Vec<Vec<u8>> = section::ALL
        .iter()
        .flat_map(|s| (0..3).map(move |i| Line(s, &sample(s, i)).to_string().into_bytes()))
        .collect();
    seeds.push(b"@aid:diag event=end reason=panic sections=9".to_vec());
    aid_mutfuzz::run("diag-line", &seeds, 6000, aid_mutfuzz::as_is, |data| {
        // Любая запись строкой разбирается обратно в те же поля.
        for s in section::ALL {
            let r = Rec::from_bytes(data);
            if text_ok(s, &r) {
                let line = Line(s, &r).to_string();
                let (_, got) = text::parse_line(&line)
                    .unwrap_or_else(|e| panic!("строка записи не разобрана ({e:?}): {line}"));
                if let Err(why) = same_fields(s, &r, &got) {
                    panic!("{why}: {line}");
                }
            }
        }
        let line = String::from_utf8_lossy(data);
        for t in text::tokens(&line) {
            if t.is_err() {
                break;
            }
        }
        let Ok((s, r)) = text::parse_line(&line) else {
            return;
        };
        let again = Line(s, &r).to_string();
        let (s2, r2) = text::parse_line(&again)
            .unwrap_or_else(|e| panic!("своя строка не разобрана ({e:?}): {again}"));
        assert_eq!(s2, s);
        if let Err(why) = same_fields(s, &r, &r2) {
            panic!("{why}: {again}");
        }
    });
}

fn meta(i: u64) -> Meta {
    Meta {
        time_ns: i * 1000,
        pid: (i % 3) as u32,
        generation: 1,
        core: (i % 4) as u16,
        level: (i % 2) as u8,
        flags: 0,
    }
}

#[test]
fn fuzz_log_buffer_parser() {
    let mut data = vec![0u8; Ring::MIN_BYTES];
    let mut offs = vec![0u32; Ring::slots_for(Ring::MIN_BYTES)];
    let mut r = Ring::new();
    assert!(r.start(&data, &offs));
    for i in 0..20 {
        let t = "журнал ".repeat(i as usize % 9);
        r.push(&mut data, &mut offs, &meta(i), t.as_bytes());
    }
    let mut seed = Vec::new();
    for seq in r.oldest()..r.next() {
        let n = r.len_of(&data, &offs, seq).unwrap();
        let mut out = vec![0u8; n];
        r.copy(&data, &offs, seq, 0, &mut out).unwrap();
        seed.extend(out);
    }
    aid_mutfuzz::run("diag-log", &[seed], 4000, aid_mutfuzz::as_is, |buf| {
        let mut used = 0;
        let mut last = None;
        for rec in log::records(buf) {
            let Ok(rec) = rec else {
                break;
            };
            assert!(rec.text.len() <= TEXT_MAX);
            assert!(last.is_none_or(|l| rec.seq > l), "номера не растут");
            last = Some(rec.seq);
            used += log::record_len(rec.text.len());
            assert!(used <= buf.len(), "запись за концом буфера");
        }
    });
}

#[test]
fn fuzz_ring_against_model() {
    let bytes = Ring::MIN_BYTES;
    let slots = Ring::slots_for(bytes);
    let seeds = vec![vec![3u8, 200, 7, 255, 0, 9, 128, 64], (0..=255).collect()];
    aid_mutfuzz::run("diag-ring", &seeds, 1500, aid_mutfuzz::as_is, |ops| {
        let mut data = vec![0u8; bytes];
        let mut offs = vec![0u32; slots];
        let mut r = Ring::new();
        assert!(r.start(&data, &offs));
        let mut model: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut used = 0usize;
        let mut next = 0u64;
        for (i, &op) in ops.iter().enumerate() {
            if op < 224 {
                let len = (usize::from(op) * 37 + i * 11) % (TEXT_MAX + 40);
                let text: Vec<u8> = (0..len).map(|k| (k as u8).wrapping_add(op)).collect();
                let kept = &text[..len.min(TEXT_MAX)];
                let need = log::record_len(kept.len());
                while used + need > bytes || model.len() >= slots {
                    let (_, t) = model.pop_front().unwrap();
                    used -= log::record_len(t.len());
                }
                assert_eq!(r.push(&mut data, &mut offs, &meta(next), &text), Some(next));
                model.push_back((next, kept.to_vec()));
                used += need;
                next += 1;
            } else {
                let probe = next.saturating_sub(u64::from(op - 224) * 3);
                let want = model.iter().find(|(s, _)| *s == probe);
                let got = r.len_of(&data, &offs, probe);
                assert_eq!(got, want.map(|(_, t)| log::record_len(t.len())), "запись {probe}");
            }
            assert_eq!(r.oldest(), model.front().map_or(next, |m| m.0));
            assert_eq!(r.next(), next);
        }
        for (seq, t) in &model {
            let n = r.len_of(&data, &offs, *seq).unwrap();
            let mut out = vec![0u8; n];
            assert_eq!(r.copy(&data, &offs, *seq, 0, &mut out), Some(n));
            let rec = log::records(&out).next().unwrap().unwrap();
            assert_eq!((rec.seq, rec.text), (*seq, t.as_slice()));
        }
    });
}
