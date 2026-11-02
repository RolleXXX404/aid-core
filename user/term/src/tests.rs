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
        let mut buf = [0u8; 2];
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
