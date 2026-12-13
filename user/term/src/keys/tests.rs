// SPDX-License-Identifier: Apache-2.0
use aid_abi::term::key::*;
use aid_abi::term::session::{FromServer, parse_from_server};

use super::*;

fn k(code: u16, mods: u8) -> Event {
    Event::Key(Key { code, mods, ch: 0 })
}

fn ch(c: char, mods: u8) -> Event {
    Event::Key(Key { code: CHAR, mods, ch: c as u32 })
}

fn decode_with(bytes: &[u8], intr_as_key: bool) -> Vec<Event> {
    let mut d = Keys::new();
    let mut v = Vec::new();
    for &b in bytes {
        d.feed(b, intr_as_key, |e| v.push(e));
    }
    v
}

fn decode(bytes: &[u8]) -> Vec<Event> {
    decode_with(bytes, false)
}

/// Клавиша проходит строгий разбор протокола сеанса (туда и обратно).
fn valid(e: &Event) -> bool {
    let Event::Key(key) = *e else { return true };
    let mut buf = [0u8; 16];
    let Some(n) = FromServer::Key(key).encode(&mut buf) else { return false };
    parse_from_server(&buf[..n], 0) == Ok(FromServer::Key(key))
}

#[test]
fn sequence_table() {
    let table: &[(&[u8], Event)] = &[
        (b"\x1b[A", k(UP, 0)),
        (b"\x1b[B", k(DOWN, 0)),
        (b"\x1b[C", k(RIGHT, 0)),
        (b"\x1b[D", k(LEFT, 0)),
        (b"\x1b[H", k(HOME, 0)),
        (b"\x1b[F", k(END, 0)),
        (b"\x1bOA", k(UP, 0)),
        (b"\x1bOB", k(DOWN, 0)),
        (b"\x1bOC", k(RIGHT, 0)),
        (b"\x1bOD", k(LEFT, 0)),
        (b"\x1bOH", k(HOME, 0)),
        (b"\x1bOF", k(END, 0)),
        (b"\x1b[1~", k(HOME, 0)),
        (b"\x1b[2~", k(INSERT, 0)),
        (b"\x1b[3~", k(DELETE, 0)),
        (b"\x1b[4~", k(END, 0)),
        (b"\x1b[5~", k(PAGE_UP, 0)),
        (b"\x1b[6~", k(PAGE_DOWN, 0)),
        (b"\x1b[7~", k(HOME, 0)),
        (b"\x1b[8~", k(END, 0)),
        (b"\x1bOP", k(F1, 0)),
        (b"\x1bOQ", k(F1 + 1, 0)),
        (b"\x1bOR", k(F1 + 2, 0)),
        (b"\x1bOS", k(F1 + 3, 0)),
        (b"\x1b[11~", k(F1, 0)),
        (b"\x1b[15~", k(F1 + 4, 0)),
        (b"\x1b[17~", k(F1 + 5, 0)),
        (b"\x1b[21~", k(F1 + 9, 0)),
        (b"\x1b[23~", k(F1 + 10, 0)),
        (b"\x1b[24~", k(F12, 0)),
        (b"\x1b[[A", k(F1, 0)),
        (b"\x1b[[E", k(F1 + 4, 0)),
        (b"\x1b[Z", k(TAB, SHIFT)),
        (b"\x9b", ch('\u{fffd}', 0)),
    ];
    for (bytes, want) in table {
        let got = decode(bytes);
        assert_eq!(got, [*want], "{bytes:x?}");
        assert!(valid(want));
    }
}

#[test]
fn xterm_modifiers() {
    let table: &[(&[u8], Event)] = &[
        (b"\x1b[1;5C", k(RIGHT, CTRL)),
        (b"\x1b[1;2A", k(UP, SHIFT)),
        (b"\x1b[1;3D", k(LEFT, ALT)),
        (b"\x1b[1;8H", k(HOME, SHIFT | ALT | CTRL)),
        (b"\x1b[3;5~", k(DELETE, CTRL)),
        (b"\x1b[15;2~", k(F1 + 4, SHIFT)),
        (b"\x1b[1;2P", k(F1, SHIFT)),
        (b"\x1b[1;6R", k(F1 + 2, SHIFT | CTRL)),
        (b"\x1bO5P", k(F1, CTRL)),
        (b"\x1b[1;5Z", k(TAB, SHIFT | CTRL)),
        // Meta (8) отбрасывается, `;` без первого параметра — 1.
        (b"\x1b[1;9A", k(UP, 0)),
        (b"\x1b[;5B", k(DOWN, CTRL)),
    ];
    for (bytes, want) in table {
        assert_eq!(decode(bytes), [*want], "{bytes:x?}");
    }
}

#[test]
fn plain_keys_and_ctrl_letters() {
    let table: &[(&[u8], &[Event])] = &[
        (b"a", &[ch('a', 0)]),
        ("ж".as_bytes(), &[ch('ж', 0)]),
        (b"\r", &[k(ENTER, 0)]),
        (b"\n", &[k(ENTER, 0)]),
        (b"\r\n", &[k(ENTER, 0)]),
        (b"\r\r", &[k(ENTER, 0), k(ENTER, 0)]),
        (b"\t", &[k(TAB, 0)]),
        (b"\x7f", &[k(BACKSPACE, 0)]),
        (b"\x08", &[k(BACKSPACE, 0)]),
        (b"\x01", &[ch('a', CTRL)]),
        (b"\x04", &[ch('d', CTRL)]),
        (b"\x1a", &[ch('z', CTRL)]),
        (b"\x00", &[ch(' ', CTRL)]),
        (b"\x1c", &[ch('\\', CTRL)]),
        (b"\x1d", &[ch(']', CTRL)]),
        (b"\x1e", &[ch('^', CTRL)]),
        (b"\x1f", &[ch('_', CTRL)]),
        (b"a\xffb", &[ch('a', 0), ch('\u{fffd}', 0), ch('b', 0)]),
        ("\u{85}x".as_bytes(), &[ch('x', 0)]),
    ];
    for (bytes, want) in table {
        let got = decode(bytes);
        assert_eq!(got, *want, "{bytes:x?}");
        assert!(got.iter().all(valid));
    }
}

#[test]
fn alt_is_an_esc_prefix() {
    let table: &[(&[u8], &[Event])] = &[
        (b"\x1bx", &[ch('x', ALT)]),
        ("\x1bж".as_bytes(), &[ch('ж', ALT)]),
        (b"\x1b\r", &[k(ENTER, ALT)]),
        (b"\x1b\x7f", &[k(BACKSPACE, ALT)]),
        (b"\x1b\x01", &[ch('a', CTRL | ALT)]),
        (b"\x1b\x1b[A", &[k(UP, ALT)]),
        (b"\x1b\x1bx", &[k(ESC, 0), ch('x', ALT)]),
        (b"\x1b\x1b\x1bx", &[k(ESC, 0), k(ESC, 0), ch('x', ALT)]),
        (b"\x1b\xffz", &[ch('\u{fffd}', ALT), ch('z', 0)]),
    ];
    for (bytes, want) in table {
        assert_eq!(decode(bytes), *want, "{bytes:x?}");
    }
}

#[test]
fn ctrl_c_is_intr_in_any_state() {
    for bytes in [&b"\x03"[..], b"\x1b\x03", b"\x1b[1;\x03", b"\x1bO\x03", b"\x1b\x1b[\x03"] {
        assert_eq!(decode(bytes), [Event::Intr], "{bytes:x?}");
    }
    // Оборванный знак UTF-8 — U+FFFD, затем `Intr`; после — разбор с начала.
    assert_eq!(decode(b"\xd0\x03x"), [ch('\u{fffd}', 0), Event::Intr, ch('x', 0)]);
    assert_eq!(decode(b"\x1b\x1b\x03"), [k(ESC, 0), Event::Intr]);
    // `INTR_AS_KEY`: Ctrl+C — клавиша, и Alt к ней тоже.
    assert_eq!(decode_with(b"\x03", true), [ch('c', CTRL)]);
    assert_eq!(decode_with(b"\x1b\x03", true), [ch('c', CTRL | ALT)]);
}

#[test]
fn unknown_and_long_sequences_are_dropped_whole() {
    let long = [&b"\x1b["[..], &[b'1'; 40], b"A"].concat();
    let many = [&b"\x1b["[..], &b"1;".repeat(20), b"A"].concat();
    for bytes in [
        &b"\x1b[200~"[..],
        b"\x1b[?1;2c",
        b"\x1b[1;2;3;4;5A",
        b"\x1b[1;5;7A",
        b"\x1b[1;17A",
        b"\x1b[5A",
        b"\x1b[I",
        b"\x1b[ ~",
        b"\x1b[[F",
        b"\x1bOx",
        b"\x1bO12P",
        b"\x1b[~",
        &long,
        &many,
    ] {
        let mut got = decode(bytes);
        assert_eq!(got, [], "{bytes:x?}");
        // Следующее нажатие — как обычно.
        let mut d = Keys::new();
        got.clear();
        for &b in bytes.iter().chain(b"q") {
            d.feed(b, false, |e| got.push(e));
        }
        assert_eq!(got, [ch('q', 0)], "{bytes:x?}");
        assert!(!d.pending());
    }
}

#[test]
fn timeout_finishes_lone_escape_and_broken_char() {
    let cases: &[(&[u8], &[Event])] = &[
        (b"\x1b", &[k(ESC, 0)]),
        (b"\x1b\x1b", &[k(ESC, 0), k(ESC, 0)]),
        (b"\x1b[", &[ch('[', ALT)]),
        (b"\x1bO", &[ch('O', ALT)]),
        (b"\x1b[1", &[]),
        (b"\x1b[1;", &[]),
        (b"\xd0", &[ch('\u{fffd}', 0)]),
        (b"\x1b\xd0", &[ch('\u{fffd}', ALT)]),
    ];
    for (bytes, want) in cases {
        let mut d = Keys::new();
        let mut got = Vec::new();
        for &b in *bytes {
            d.feed(b, false, |e| got.push(e));
        }
        assert!(d.pending(), "{bytes:x?}");
        assert_eq!(got, [], "{bytes:x?}");
        d.timeout(|e| got.push(e));
        assert_eq!(got, *want, "{bytes:x?}");
        assert!(!d.pending());
        // Пустой срок ничего не даёт.
        d.timeout(|e| got.push(e));
        assert_eq!(got.len(), want.len());
    }
}

#[test]
fn reset_forgets_started_sequence() {
    let mut d = Keys::new();
    d.feed(0x1b, false, |_| {});
    d.feed(b'[', false, |_| {});
    d.reset();
    let mut got = Vec::new();
    d.feed(b'A', false, |e| got.push(e));
    assert_eq!(got, [ch('A', 0)]);
}

/// Н5 (ADR 059, 062): клавиши ведёт недоверенное устройство. Каждая выданная клавиша проходит
/// строгий разбор протокола (`KEY`: известный код, модификаторы, `ch` — скалярное значение без
/// управляющих); Ctrl+C всегда даёт `Intr` последним итогом своего байта (с `INTR_AS_KEY` —
/// никогда); байт даёт не больше трёх итогов; срок после каждого байта ничего не ломает.
#[test]
fn keys_survive_mutated_input() {
    let seeds: Vec<Vec<u8>> = vec![
        b"\x1b[A\x1bOP\x1b[3~\x1b[1;5C\x1b[15;2~\x1b[[A\x1b[Z".to_vec(),
        "ls\r\nж\x7f\x08\x1bx\x1b\x1b[A\x1b\x1bx\x03\x04".as_bytes().to_vec(),
        b"\x1b[200~paste\x1b[201~\x1b[?1;2c\x1b[1;2;3;4;5A".to_vec(),
        [&b"\x1b["[..], &[b'1'; 40], b"A\x1b[", &b"1;".repeat(20), b"B"].concat(),
        b"\xd0\x03\xff\x1b\xd0\x9b\xc2\x9bA\xc2\x8fP\x00\x1c\x1f".to_vec(),
    ];
    aid_mutfuzz::run("term-keys", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        let Some((&mode, data)) = data.split_first() else { return };
        let intr_as_key = mode & 1 != 0;
        let slow = mode & 2 != 0;
        let mut d = Keys::new();
        for &b in data {
            let mut got = Vec::new();
            d.feed(b, intr_as_key, |e| got.push(e));
            assert!(got.len() <= 3, "{got:?}");
            assert!(got.iter().all(valid), "{got:?}");
            if b == 0x03 {
                assert_eq!(got.last() == Some(&Event::Intr), !intr_as_key, "{got:?}");
            }
            assert!(intr_as_key || b == 0x03 || !got.contains(&Event::Intr));
            assert!(!intr_as_key || !got.contains(&Event::Intr));
            if slow && d.pending() {
                let mut late = Vec::new();
                d.timeout(|e| late.push(e));
                assert!(late.len() <= 2 && late.iter().all(valid), "{late:?}");
                assert!(!d.pending());
            }
        }
    });
}
