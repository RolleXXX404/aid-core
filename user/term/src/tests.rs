use super::*;

fn feed_all(e: &mut Editor, bytes: &[u8]) -> Vec<Input> {
    bytes.iter().map(|&b| e.feed(b)).collect()
}

fn enters(inputs: &[Input]) -> usize {
    inputs.iter().filter(|i| **i == Input::Enter).count()
}

fn map_all(o: &mut Output, bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for &b in bytes {
        let mut buf = [0u8; MAP_MAX];
        let n = o.map(b, &mut buf);
        v.extend_from_slice(&buf[..n]);
    }
    v
}

#[test]
fn typed_line_is_echoed_and_entered() {
    let mut e = Editor::new();
    let got = feed_all(&mut e, b"ls\r");
    assert_eq!(got, [Input::Echo(b'l'), Input::Echo(b's'), Input::Enter]);
    assert_eq!(e.line(), b"ls");
    e.clear();
    assert_eq!(e.line(), b"");
}

#[test]
fn crlf_is_one_line_cr_and_lf_alone_are_lines() {
    let mut e = Editor::new();
    assert_eq!(enters(&feed_all(&mut e, b"a\r\nb\r\n")), 2);
    assert_eq!(enters(&feed_all(&mut e, b"\n\n")), 2);
    assert_eq!(enters(&feed_all(&mut e, b"\r\r")), 2);
    // LF после CR пропускается только сразу за ним.
    assert_eq!(enters(&feed_all(&mut e, b"\rx\n")), 2);
}

#[test]
fn backspace_removes_whole_utf8_char() {
    let mut e = Editor::new();
    feed_all(&mut e, "aж".as_bytes());
    assert_eq!(e.feed(0x7f), Input::Erase);
    assert_eq!(e.line(), b"a");
    assert_eq!(e.feed(0x08), Input::Erase);
    assert_eq!(e.line(), b"");
    assert_eq!(e.feed(0x08), Input::Nothing);
}

#[test]
fn arrow_keys_and_alt_are_dropped_whole() {
    let mut e = Editor::new();
    // Стрелка вверх (CSI A), F1 в SS3 (ESC O P), Del (CSI 3 ~), Alt+x.
    let got = feed_all(&mut e, b"a\x1b[A\x1bOP\x1b[3~\x1bxb");
    assert_eq!(e.line(), b"ab");
    assert_eq!(
        got.iter().filter(|i| matches!(i, Input::Echo(_))).count(),
        2
    );
}

#[test]
fn control_byte_inside_escape_is_executed() {
    let mut e = Editor::new();
    feed_all(&mut e, b"ab");
    // Оборванная последовательность и Enter в ней: Enter не теряется.
    assert_eq!(e.feed(0x1b), Input::Nothing);
    assert_eq!(e.feed(b'\r'), Input::Enter);
    assert_eq!(e.line(), b"ab");
    e.clear();
    // Внутри CSI: Enter тоже исполняется, последовательность обрывается.
    feed_all(&mut e, b"d\x1b[1");
    assert_eq!(e.feed(b'\n'), Input::Enter);
    assert_eq!(e.line(), b"d");
    e.clear();
    feed_all(&mut e, b"\x1b[1;");
    assert_eq!(e.feed(0x7f), Input::Nothing); // строка пуста — нечего стирать
    feed_all(&mut e, b"c");
    assert_eq!(e.line(), b"c");
}

#[test]
fn other_controls_are_ignored() {
    let mut e = Editor::new();
    let got = feed_all(&mut e, b"\x00\x01\t\x07z");
    assert_eq!(e.line(), b"z");
    assert_eq!(got[4], Input::Echo(b'z'));
}

#[test]
fn line_is_bounded() {
    let mut e = Editor::new();
    for _ in 0..LINE_MAX {
        assert!(matches!(e.feed(b'x'), Input::Echo(_)));
    }
    assert_eq!(e.feed(b'y'), Input::Nothing);
    assert_eq!(e.line().len(), LINE_MAX);
    assert_eq!(e.feed(b'\r'), Input::Enter);
}

#[test]
fn output_newline_becomes_crlf() {
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, b"a\nb\n"), b"a\r\nb\r\n");
}

#[test]
fn output_drops_controls_but_keeps_tab_and_utf8() {
    let mut o = Output::new();
    assert_eq!(
        map_all(&mut o, "x\x1b[2J\r\x07\t\x7fж".as_bytes()),
        "x[2J\tж".as_bytes()
    );
}

#[test]
fn output_at_line_start_cannot_forge_kernel_event() {
    let mut o = Output::new();
    assert_eq!(
        map_all(&mut o, b"@aid:done status=ok\nok @x\n@y"),
        b"\\@aid:done status=ok\r\nok @x\r\n\\@y"
    );
    // Отброшенный управляющий байт начало строки не сбрасывает и не создаёт.
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, b"a\r@"), b"a@");
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, b"\x1b@"), b"\\@");
}

#[test]
fn output_drops_c1_controls_in_utf8() {
    // U+009B — CSI для части эмуляторов терминала, U+0085 — NEL (перевод строки): в порт не
    // идут. U+00A0 (неразрывный пробел, тоже C2 xx) — обычный знак.
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, "a\u{9b}31mb\u{85}c\u{a0}d".as_bytes()), "a31mbc\u{a0}d".as_bytes());
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, "\u{80}\u{9f}ж".as_bytes()), "ж".as_bytes());
}

#[test]
fn output_drops_malformed_utf8() {
    // Таблица 3-7 Unicode: одиночный продолжающий байт, слишком длинные формы (C0 80, E0 80 80,
    // F0 80 80 80), суррогаты (ED A0 80), выше U+10FFFF (F4 90 80 80), F5–FF, оборванный знак.
    let cases: [&[u8]; 9] = [
        b"a\x80b",
        b"a\xc0\x80b",
        b"a\xc1\xbfb",
        b"a\xe0\x80\x80b",
        b"a\xed\xa0\x80b",
        b"a\xf0\x80\x80\x80b",
        b"a\xf4\x90\x80\x80b",
        b"a\xf5\xffb",
        b"a\xd0b",
    ];
    for case in cases {
        let mut o = Output::new();
        assert_eq!(map_all(&mut o, case), b"ab", "{case:x?}");
    }
    // Верные формы на границах таблицы — как есть, и знак, пришедший по байту в разных вызовах.
    let mut o = Output::new();
    let good = "\u{7ff}\u{800}\u{d7ff}\u{e000}\u{ffff}\u{10000}\u{10ffff}😀ж";
    assert_eq!(map_all(&mut o, good.as_bytes()), good.as_bytes());
}

#[test]
fn output_at_sign_after_multibyte_is_mid_line() {
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, "ж@\n@".as_bytes()), "ж@\r\n\\@".as_bytes());
    // Отброшенный неверный байт строку не начинает.
    let mut o = Output::new();
    assert_eq!(map_all(&mut o, b"\x80@"), b"\\@");
}

/// Н5 (ADR 059): дисциплина строки разбирает ввод недоверенного устройства. Инварианты: строка
/// не длиннее `LINE_MAX` и без управляющих байтов; эхо — ровно добавленного байта, стирание
/// укорачивает строку, прочее строку не меняет.
#[test]
fn editor_survives_mutated_input() {
    let seeds: Vec<Vec<u8>> = vec![
        b"ls -l\r".to_vec(),
        "привет\x7f\x7fмир\r\n".as_bytes().to_vec(),
        b"a\x1b[A\x1bOP\x1b[3~\x1bxb\x08\x08c\n".to_vec(),
        [b'x'; 300].iter().copied().chain(*b"\r").collect(),
        b"\x1b[1;5C\x03\x04\x15\x17\t\r\r\n\n\x1b\x1b[\x7f".to_vec(),
    ];
    aid_mutfuzz::run("term-editor", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        let mut e = Editor::new();
        for &b in data {
            let before = e.line().len();
            match e.feed(b) {
                Input::Echo(c) => {
                    assert_eq!(c, b);
                    assert_eq!(e.line().len(), before + 1);
                }
                Input::Erase => assert!(e.line().len() < before),
                Input::Enter => {
                    assert_eq!(e.line().len(), before);
                    e.clear();
                }
                Input::Nothing => assert_eq!(e.line().len(), before),
            }
            assert!(e.line().len() <= LINE_MAX);
            assert!(e.line().iter().all(|&c| !is_control(c)), "{:?}", e.line());
        }
    });
}

/// Н5, Н6 (ADR 059): фильтр вывода — к порту только верный UTF-8 без управляющих знаков (кроме
/// табуляции и `\r` перед `\n`) и без C1; `@` не первым в строке; за раз — не больше `MAP_MAX`.
#[test]
fn output_survives_mutated_input() {
    let seeds: Vec<Vec<u8>> = vec![
        "строка\n@aid:done status=ok\n\tж😀 @x\n".as_bytes().to_vec(),
        b"\x1b[31m\x1b]0;t\x07\xc2\x9b31m\xc2\x85\r\n\x7f@".to_vec(),
        b"\x80\xc0\x80\xe0\x80\x80\xed\xa0\x80\xf4\x90\x80\x80\xf5\xd0\n@".to_vec(),
        "\u{7ff}\u{800}\u{d7ff}\u{e000}\u{ffff}\u{10000}\u{10ffff}\n".as_bytes().to_vec(),
    ];
    aid_mutfuzz::run("term-output", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        let mut o = Output::new();
        let mut out = Vec::new();
        for &b in data {
            let mut buf = [0u8; MAP_MAX];
            let n = o.map(b, &mut buf);
            assert!(n <= MAP_MAX);
            out.extend_from_slice(&buf[..n]);
        }
        let text = std::str::from_utf8(&out).expect("вывод — верный UTF-8");
        let mut line_start = true;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' => assert_eq!(chars.peek(), Some(&'\n'), "\\r только перед \\n"),
                '\n' | '\t' => {}
                c => assert!(!c.is_control(), "управляющий знак {c:?}"),
            }
            assert!(!(line_start && c == '@'), "@ в начале строки");
            line_start = c == '\n';
        }
    });
}
