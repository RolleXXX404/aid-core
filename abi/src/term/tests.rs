// SPDX-License-Identifier: Apache-2.0
extern crate std;

use std::vec::Vec;

use super::*;
use crate::Error;

fn enc(f: impl Fn(&mut [u8]) -> Option<usize>) -> Vec<u8> {
    let mut b = [0u8; DATA_MAX];
    let n = f(&mut b).expect("собирается");
    b[..n].to_vec()
}

/// Образцы всех сообщений всех направлений (и исходные входы фаззера).
fn samples() -> Vec<Vec<u8>> {
    use control::{FromTty, ToTty};
    use device::{FromDriver, Info, ToDriver};
    use session::{FromClient, FromServer, Hello, Key};
    let info = Info { kind: device::UART, flags: device::ANSI | device::HAS_BREAK | device::GUARDED, cols: 80, rows: 24, chunk: 480 };
    let hello = Hello { kind: device::VIRTIO, caps: session::CAP_ANSI, cols: 0, rows: 0, id: 7 };
    let k = Key { code: key::CHAR, mods: key::CTRL, ch: 'c' as u32 };
    let f1 = Key { code: key::F1 + 4, mods: key::SHIFT, ch: 0 };
    let mut v: Vec<Vec<u8>> = Vec::new();
    for m in [ToDriver::Output(b"ab\r\n"), ToDriver::Barrier] {
        v.push(enc(|o| m.encode(o)));
    }
    for m in [
        FromDriver::Info(info),
        FromDriver::Info(Info { kind: device::SCREEN, flags: device::ANSI, ..info }),
        FromDriver::Input(b"x\x03"),
        FromDriver::Keys(k),
        FromDriver::Keys(f1),
        FromDriver::Break,
        FromDriver::Klines(3),
        FromDriver::Barrier,
    ] {
        v.push(enc(|o| m.encode(o)));
    }
    let modes = [
        FromClient::Mode { mode: session::MODE_LINE, flags: session::ECHO_OFF },
        FromClient::Mode { mode: session::MODE_LINE, flags: session::HISTORY | session::COMPLETE },
        FromClient::Mode { mode: session::MODE_KEYS, flags: session::INTR_AS_KEY },
        FromClient::Edit { rev: 7, cursor: 4, text: "run hog " },
        FromClient::Edit { rev: u32::MAX, cursor: 2, text: "жё" },
        // Многобайтные знаки подряд: любой нечётный курсор — внутри знака (фаззеру — на один шаг).
        FromClient::Edit { rev: 1, cursor: 4, text: "жжжжжжжж" },
    ];
    for m in [FromClient::Write(b"\x1b[1mhi"), FromClient::Barrier, FromClient::Prompt("aid> "), FromClient::Push]
        .into_iter()
        .chain(modes)
    {
        v.push(enc(|o| m.encode(o)));
    }
    for m in [
        FromServer::Hello(hello),
        FromServer::Line("ёлка"),
        FromServer::Key(k),
        FromServer::Key(f1),
        FromServer::Eof,
        FromServer::Intr,
        FromServer::ChildIntr(9),
        FromServer::Pushed { id: 3, status: Error::BadState.status() as i32 },
        FromServer::Popped(3),
        FromServer::Resize { cols: 132, rows: 43 },
        FromServer::Redraw,
        FromServer::Barrier,
        FromServer::Tab { rev: 1, cursor: 2, text: "ru" },
        FromServer::Tab { rev: 0, cursor: 0, text: "" },
        FromServer::Tab { rev: 2, cursor: 6, text: "中中中中" },
    ] {
        v.push(enc(|o| m.encode(o)));
    }
    for m in [ToTty::Device { terminal: 0, handle: 0x103 }, ToTty::Session { terminal: 2, handle: 5 }, ToTty::Hangup(1), ToTty::Ping(42)] {
        v.push(enc(|o| m.encode(o)));
    }
    for m in [
        FromTty::Ready { terminals: 3 },
        FromTty::Sak(0),
        FromTty::HungUp { terminal: 1, reason: control::DEVICE_GONE },
        FromTty::Pong(42),
        FromTty::Opened { terminal: 0, id: 11 },
    ] {
        v.push(enc(|o| m.encode(o)));
    }
    v
}

/// Независимый оракул: что бы ни разобрал парсер, значения — в пределах v0. Пишется отдельно от
/// разбора: снятая проверка разборщика ловится фаззером здесь.
fn sane_text(s: &str, max: usize) -> bool {
    s.len() <= max && s.chars().all(|c| c >= ' ' && !('\u{7f}'..='\u{9f}').contains(&c))
}

fn known_key(code: u16) -> bool {
    matches!(code, 0..=14 | 0x101..=0x10c)
}

fn check_key(k: session::Key) {
    assert!(known_key(k.code) && k.mods <= 7, "{k:?}");
    if k.code == 0 {
        assert!(char::from_u32(k.ch).is_some_and(|c| sane_text(c.encode_utf8(&mut [0; 4]), 4)), "{k:?}");
    } else {
        assert_eq!(k.ch, 0, "{k:?}");
    }
}

/// Разобрать всеми разборщиками; каждое удачное — собирается в те же байты и проходит оракул.
fn check_all(msg: &[u8]) {
    let same = |n: Option<usize>, b: &[u8; DATA_MAX]| n.is_some_and(|n| &b[..n] == msg);
    let mut b = [0u8; DATA_MAX];
    if let Ok(m) = device::parse_to_driver(msg, 0) {
        assert!(same(m.encode(&mut b), &b), "ToDriver не собирается обратно: {m:?}");
        if let device::ToDriver::Output(d) = m {
            assert!(!d.is_empty() && d.len() <= OUTPUT_MAX);
        }
    }
    if let Ok(m) = device::parse_from_driver(msg, 0) {
        assert!(same(m.encode(&mut b), &b), "FromDriver не собирается обратно: {m:?}");
        match m {
            device::FromDriver::Info(i) => {
                assert!(matches!(i.kind, 1..=3) && i.flags <= 15, "{i:?}");
                assert!(i.chunk == 0 || (256..=OUTPUT_MAX).contains(&usize::from(i.chunk)), "{i:?}");
            }
            device::FromDriver::Input(d) => assert!(!d.is_empty() && d.len() <= INPUT_MAX),
            device::FromDriver::Klines(n) => assert!(n > 0),
            device::FromDriver::Keys(k) => check_key(k),
            _ => {}
        }
    }
    for caps in [0, 1, 2] {
        if let Ok(m) = session::parse_from_client(msg, caps) {
            assert!(same(m.encode(&mut b), &b), "FromClient не собирается обратно: {m:?}");
            assert_eq!(caps == 1, matches!(m, session::FromClient::Push), "capability — только у PUSH");
            match m {
                session::FromClient::Prompt(t) => assert!(sane_text(t, PROMPT_MAX), "{t:?}"),
                session::FromClient::Mode { mode, flags } => {
                    assert!((mode == 0 && flags <= 7) || (mode == 1 && (flags == 0 || flags == 2)), "{mode} {flags}")
                }
                session::FromClient::Edit { cursor, text, .. } => {
                    assert!(sane_text(text, LINE_MAX) && text.is_char_boundary(usize::from(cursor)), "{cursor} {text:?}")
                }
                session::FromClient::Write(d) => assert!(!d.is_empty() && d.len() <= WRITE_MAX),
                _ => {}
            }
        }
    }
    for caps in [0, 1] {
        if let Ok(d) = stream::parse(msg, caps) {
            assert_eq!(caps, 0, "capability в потоке");
            assert!(!d.is_empty() && d.len() <= WRITE_MAX);
            assert!(same(stream::encode(d, &mut b), &b), "поток не собирается обратно");
        }
    }
    if let Ok(m) = session::parse_from_server(msg, 0) {
        assert!(same(m.encode(&mut b), &b), "FromServer не собирается обратно: {m:?}");
        match m {
            session::FromServer::Line(t) => assert!(sane_text(t, LINE_MAX), "{t:?}"),
            session::FromServer::Key(k) => check_key(k),
            session::FromServer::Hello(h) => assert!(matches!(h.kind, 1..=3) && h.caps <= 1, "{h:?}"),
            session::FromServer::Tab { cursor, text, .. } => {
                assert!(sane_text(text, LINE_MAX) && text.is_char_boundary(usize::from(cursor)), "{cursor} {text:?}")
            }
            _ => {}
        }
    }
    if let Ok(m) = control::parse_to_tty(msg, 0) {
        assert!(same(m.encode(&mut b), &b), "ToTty не собирается обратно: {m:?}");
        match m {
            control::ToTty::Device { terminal, handle } | control::ToTty::Session { terminal, handle } => {
                assert!(usize::from(terminal) < TERMINALS_MAX && handle != 0)
            }
            control::ToTty::Hangup(t) => assert!(usize::from(t) < TERMINALS_MAX),
            control::ToTty::Ping(_) => {}
        }
    }
    if let Ok(m) = control::parse_from_tty(msg, 0) {
        assert!(same(m.encode(&mut b), &b), "FromTty не собирается обратно: {m:?}");
        match m {
            control::FromTty::Ready { terminals } => assert!((1..=TERMINALS_MAX as u8).contains(&terminals)),
            control::FromTty::Sak(t) | control::FromTty::Opened { terminal: t, .. } => {
                assert!(usize::from(t) < TERMINALS_MAX)
            }
            control::FromTty::HungUp { terminal, reason } => {
                assert!(usize::from(terminal) < TERMINALS_MAX && (1..=3).contains(&reason))
            }
            control::FromTty::Pong(_) => {}
        }
    }
}

#[test]
fn every_message_round_trips() {
    for s in samples() {
        check_all(&s);
        // Каждый образец разбирается хотя бы одним разборщиком.
        let parsed = device::parse_to_driver(&s, 0).is_ok()
            || device::parse_from_driver(&s, 0).is_ok()
            || session::parse_from_client(&s, usize::from(s[0] == session::PUSH)).is_ok()
            || session::parse_from_server(&s, 0).is_ok()
            || control::parse_to_tty(&s, 0).is_ok()
            || control::parse_from_tty(&s, 0).is_ok();
        assert!(parsed, "образец не разобрался: {s:?}");
    }
}

#[test]
fn stream_is_session_write_one_way() {
    let mut b = [0u8; DATA_MAX];
    let n = stream::encode(b"12 lines\n", &mut b).unwrap();
    let mut w = [0u8; DATA_MAX];
    let m = session::FromClient::Write(b"12 lines\n").encode(&mut w).unwrap();
    assert_eq!(&b[..n], &w[..m], "те же байты, что WRITE сеанса");
    assert_eq!(stream::parse(&b[..n], 0), Ok(&b"12 lines\n"[..]));
    assert_eq!(stream::parse(&b[..n], 1), Err(Violation::Caps));
    assert_eq!(stream::encode(b"", &mut b), None, "пустых данных нет");
    assert_eq!(stream::encode(&[b'x'; WRITE_MAX + 1], &mut b), None);
    // Прочие сообщения сеанса — не поток.
    let n = session::FromClient::Barrier.encode(&mut b).unwrap();
    assert_eq!(stream::parse(&b[..n], 0), Err(Violation::Op));
    let n = session::FromClient::Prompt("> ").encode(&mut b).unwrap();
    assert_eq!(stream::parse(&b[..n], 0), Err(Violation::Op));
    let n = session::FromClient::Push.encode(&mut b).unwrap();
    assert_eq!(stream::parse(&b[..n], 1), Err(Violation::Caps));
}

/// Все строки потока из кусков `chunks` (конец — `finish`).
fn stream_lines(chunks: &[&[u8]]) -> Vec<std::string::String> {
    let mut l = stream::Lines::new();
    let mut out = Vec::new();
    for c in chunks {
        let mut at = 0;
        loop {
            at += l.feed(&c[at..]);
            match l.line() {
                Some(s) => {
                    out.push(s.into());
                    l.take();
                }
                None => break,
            }
        }
        assert_eq!(at, c.len(), "кусок взят целиком");
    }
    if l.finish() {
        out.push(l.line().unwrap().into());
    }
    out
}

#[test]
fn stream_lines_are_split_bounded_and_valid() {
    assert_eq!(stream_lines(&[b"ab\ncd", b"e\r\n\nf"]), ["ab", "cde", "", "f"]);
    assert_eq!(stream_lines(&[b"x\xff\xd0y\xe2\x82\n"]), ["x??y??"], "неверные байты и оборванный знак");
    assert_eq!(stream_lines(&["ёлка\r".as_bytes()]), ["ёлка"]);
    let long = [b'z'; LINE_MAX * 2 + 3];
    let got = stream_lines(&[&long, b"\n"]);
    assert_eq!(got.iter().map(|s| s.len()).collect::<Vec<_>>(), [LINE_MAX, LINE_MAX, 3]);
    assert!(stream_lines(&[b""]).is_empty());
}

/// Оракул строк потока — своя сборка: строка до `\n` или до `LINE_MAX` байт, `\r` в конце
/// убран, неверный UTF-8 — «?» на байт (`utf8_chunks` std); куски данных — произвольные.
fn check_stream_lines(data: &[u8]) {
    let fix = |mut v: Vec<u8>| -> std::string::String {
        if v.last() == Some(&b'\r') {
            v.pop();
        }
        let mut s = std::string::String::new();
        for c in v.utf8_chunks() {
            s.push_str(c.valid());
            s.extend(c.invalid().iter().map(|_| '?'));
        }
        s
    };
    let (mut want, mut cur) = (Vec::new(), Vec::new());
    for &b in data {
        if b == b'\n' {
            want.push(fix(core::mem::take(&mut cur)));
            continue;
        }
        if cur.len() == LINE_MAX {
            want.push(fix(core::mem::take(&mut cur)));
        }
        cur.push(b);
    }
    if !cur.is_empty() {
        want.push(fix(cur));
    }
    let cut = usize::from(data.first().copied().unwrap_or(1)).max(1);
    let chunks: Vec<&[u8]> = data.chunks(cut).collect();
    assert_eq!(stream_lines(&chunks), want);
}

#[test]
fn fuzz_stream_lines() {
    let seeds = [
        b"\x05ab\ncd\r\n\xffe".to_vec(),
        [b"\x01".to_vec(), "ёлка\n".repeat(300).into_bytes()].concat(),
        // Длиннее предела без перевода строки; разрыв по пределу посреди двухбайтного знака.
        [b"\x07".to_vec(), std::vec![b'z'; LINE_MAX * 2 + 5], b"\n\xd0\x8f".to_vec()].concat(),
        [b"\xffa".to_vec(), "я".repeat(600).into_bytes(), b"\r\n".to_vec()].concat(),
    ];
    aid_mutfuzz::run("term-stream", &seeds, 5_000, |_, _| {}, check_stream_lines);
}

#[test]
fn parsing_is_strict() {
    use session::{parse_from_client as client, parse_from_server as server};
    let line = |b: &[u8]| enc(|o| encode(o, session::LINE, &[], b));
    // Заголовок: короче, флаги, резерв, длиннее канала.
    assert_eq!(server(&[session::EOF, 0, 0], 0), Err(Violation::Short));
    assert_eq!(server(&[session::EOF, 1, 0, 0], 0), Err(Violation::Reserved));
    assert_eq!(server(&[session::EOF, 0, 0, 1], 0), Err(Violation::Reserved));
    assert_eq!(device::parse_to_driver(&[device::OUTPUT; DATA_MAX + 1], 0), Err(Violation::Long));
    // Текст: управляющие знаки, C1 в UTF-8, неверный UTF-8, длина.
    assert_eq!(server(&line(b"a\x1b[2J"), 0), Err(Violation::Text));
    assert_eq!(server(&line("a\u{9b}b".as_bytes()), 0), Err(Violation::Text));
    assert_eq!(server(&line(b"a\xff"), 0), Err(Violation::Text));
    assert_eq!(server(&line(&[b'x'; LINE_MAX + 1]), 0), Err(Violation::Long));
    assert!(server(&line(&[b'x'; LINE_MAX]), 0).is_ok());
    // Направление: операция клиента — не от сервера, и наоборот.
    let write = enc(|o| encode(o, session::WRITE, &[], b"x"));
    assert_eq!(server(&write, 0), Err(Violation::Op));
    assert_eq!(client(&line(b"x"), 0), Err(Violation::Op));
    // Capability: только у PUSH и ровно одна.
    let push = enc(|o| encode(o, session::PUSH, &[], &[]));
    assert_eq!(client(&push, 0), Err(Violation::Caps));
    assert_eq!(client(&push, 2), Err(Violation::Caps));
    assert_eq!(client(&write, 1), Err(Violation::Caps));
    assert_eq!(server(&enc(|o| encode(o, session::EOF, &[], &[])), 1), Err(Violation::Caps));
    // Режим: флаг не своего режима, неизвестный режим, резерв.
    let mode = |m: u8, f: u8, r: u8| enc(|o| encode(o, session::MODE, &[m, f, r, 0], &[]));
    assert_eq!(client(&mode(0, 8, 0), 0), Err(Violation::Value));
    assert_eq!(client(&mode(1, session::COMPLETE, 0), 0), Err(Violation::Value));
    assert_eq!(
        client(&mode(0, session::HISTORY | session::ECHO_OFF | session::COMPLETE, 0), 0),
        Ok(session::FromClient::Mode { mode: 0, flags: 7 })
    );
    // EDIT и TAB: курсор — граница знака, не дальше конца; резерв; текст; длина полей.
    let edit = |op: u8, cursor: u16, reserved: u16, text: &[u8]| {
        let mut f = [0u8; 8];
        f[0..4].copy_from_slice(&5u32.to_le_bytes());
        f[4..6].copy_from_slice(&cursor.to_le_bytes());
        f[6..8].copy_from_slice(&reserved.to_le_bytes());
        enc(|o| encode(o, op, &f, text))
    };
    assert_eq!(client(&edit(session::EDIT, 2, 0, "жё".as_bytes()), 0), Ok(session::FromClient::Edit { rev: 5, cursor: 2, text: "жё" }));
    assert_eq!(client(&edit(session::EDIT, 4, 0, "жё".as_bytes()), 0), Ok(session::FromClient::Edit { rev: 5, cursor: 4, text: "жё" }));
    assert_eq!(client(&edit(session::EDIT, 1, 0, "жё".as_bytes()), 0), Err(Violation::Value));
    assert_eq!(client(&edit(session::EDIT, 5, 0, "жё".as_bytes()), 0), Err(Violation::Value));
    assert_eq!(client(&edit(session::EDIT, 0, 1, b"x"), 0), Err(Violation::Reserved));
    assert_eq!(client(&edit(session::EDIT, 0, 0, b"a	b"), 0), Err(Violation::Text));
    assert_eq!(client(&edit(session::EDIT, 0, 0, &[b'x'; LINE_MAX + 1]), 0), Err(Violation::Long));
    assert_eq!(client(&enc(|o| encode(o, session::EDIT, &[0; 7], &[])), 0), Err(Violation::Short));
    assert_eq!(server(&edit(session::TAB, 3, 0, b"run"), 0), Ok(session::FromServer::Tab { rev: 5, cursor: 3, text: "run" }));
    assert_eq!(server(&edit(session::TAB, 4, 0, b"run"), 0), Err(Violation::Value));
    assert_eq!(server(&edit(session::EDIT, 0, 0, b""), 0), Err(Violation::Op));
    assert_eq!(client(&edit(session::TAB, 0, 0, b""), 0), Err(Violation::Op));
    assert_eq!(client(&edit(session::EDIT, 0, 0, b""), 1), Err(Violation::Caps));
    assert_eq!(client(&mode(1, session::ECHO_OFF, 0), 0), Err(Violation::Value));
    assert_eq!(client(&mode(2, 0, 0), 0), Err(Violation::Value));
    assert_eq!(client(&mode(0, 0, 1), 0), Err(Violation::Reserved));
    // Клавиша: неизвестный код, модификатор, управляющий знак у CHAR, знак у не-CHAR.
    let keyb = |code: u16, mods: u8, ch: u32| {
        let mut f = [0u8; 8];
        f[0..2].copy_from_slice(&code.to_le_bytes());
        f[2] = mods;
        f[4..8].copy_from_slice(&ch.to_le_bytes());
        enc(|o| encode(o, session::KEY, &f, &[]))
    };
    assert_eq!(server(&keyb(15, 0, 0), 0), Err(Violation::Value));
    assert_eq!(server(&keyb(key::CHAR, 8, 'a' as u32), 0), Err(Violation::Value));
    assert_eq!(server(&keyb(key::CHAR, 0, 3), 0), Err(Violation::Value));
    assert_eq!(server(&keyb(key::CHAR, 0, 0xd800), 0), Err(Violation::Value));
    assert_eq!(server(&keyb(key::UP, 0, 'a' as u32), 0), Err(Violation::Value));
    assert!(server(&keyb(key::F12, key::MODS, 0), 0).is_ok());
    // Устройство: чужая версия, пустой ввод, KLINES = 0, неизвестное свойство.
    let info = |ver: u16, kind: u8, flags: u8, chunk: u16, reserved: u8| {
        let mut f = [0u8; 12];
        f[0..2].copy_from_slice(&ver.to_le_bytes());
        f[2] = kind;
        f[3] = flags;
        f[8..10].copy_from_slice(&chunk.to_le_bytes());
        f[11] = reserved;
        enc(|o| encode(o, device::INFO, &f, &[]))
    };
    assert!(device::parse_from_driver(&info(0, device::UART, 15, 256, 0), 0).is_ok());
    assert!(device::parse_from_driver(&info(0, device::VIRTIO, 0, 0, 0), 0).is_ok());
    assert_eq!(device::parse_from_driver(&info(1, device::UART, 0, 0, 0), 0), Err(Violation::Value));
    assert_eq!(device::parse_from_driver(&info(0, 4, 0, 0, 0), 0), Err(Violation::Value));
    for (code, mods, ch) in [(0, 0, 3), (0, 0, 0xd800), (1, 0, 65), (16, 0, 0), (1, 8, 0)] {
        let mut b = keyb(code, mods, ch);
        b[0] = device::KEYS;
        assert_eq!(device::parse_from_driver(&b, 0), Err(Violation::Value));
    }
    assert_eq!(device::parse_from_driver(&info(0, device::UART, 16, 0, 0), 0), Err(Violation::Value));
    // Кусок: 0 — без своего предела, иначе от `CHUNK_MIN` до `OUTPUT_MAX`.
    assert_eq!(device::parse_from_driver(&info(0, device::UART, 0, 255, 0), 0), Err(Violation::Value));
    assert_eq!(device::parse_from_driver(&info(0, device::UART, 0, 4093, 0), 0), Err(Violation::Value));
    assert_eq!(device::parse_from_driver(&info(0, device::UART, 0, 480, 1), 0), Err(Violation::Reserved));
    assert_eq!(device::parse_from_driver(&enc(|o| encode(o, device::INPUT, &[], &[])), 0), Err(Violation::Short));
    assert_eq!(device::parse_from_driver(&enc(|o| encode(o, device::KLINES, &[0; 4], &[])), 0), Err(Violation::Value));
    // Управление: номер терминала, нулевой дескриптор, причина, число терминалов.
    let dev = |t: u8, h: u32| {
        let mut f = [0u8; 8];
        f[0] = t;
        f[4..8].copy_from_slice(&h.to_le_bytes());
        enc(|o| encode(o, control::DEVICE, &f, &[]))
    };
    assert_eq!(control::parse_to_tty(&dev(TERMINALS_MAX as u8, 1), 0), Err(Violation::Value));
    assert_eq!(control::parse_to_tty(&dev(0, 0), 0), Err(Violation::Value));
    let hung = enc(|o| encode(o, control::HUNG_UP, &[0, 4, 0, 0], &[]));
    assert_eq!(control::parse_from_tty(&hung, 0), Err(Violation::Value));
    let ready = enc(|o| encode(o, control::READY, &[0, 0, 0, 0], &[]));
    assert_eq!(control::parse_from_tty(&ready, 0), Err(Violation::Value));
    // Сборка: не влезает в буфер или в сообщение канала.
    assert_eq!(encode(&mut [0u8; 4], session::WRITE, &[], b"x"), None);
    assert_eq!(encode(&mut [0u8; DATA_MAX + 8], session::WRITE, &[], &[0; WRITE_MAX + 1]), None);
}

#[test]
fn fuzz_protocol_parsers() {
    let seeds = samples();
    aid_mutfuzz::run("term-proto", &seeds, 20_000, |_, _| {}, check_all);
}
