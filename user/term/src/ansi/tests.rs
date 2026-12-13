// SPDX-License-Identifier: Apache-2.0
use aid_fbcon::Guard;

use super::*;
use crate::oracle::{Look, Messages, Screen};

/// Кусок сеанса целиком (`begin`, `feed`, `end`).
fn chunk(t: &mut Term, s: &mut Stream, input: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut out = |u: &[u8]| v.extend_from_slice(u);
    s.begin(t, &mut out);
    s.feed(t, input, &mut out);
    s.end(t, &mut out);
    v
}

fn filter(ansi: bool, cols: u16, input: &[u8]) -> Vec<u8> {
    chunk(&mut Term::new(ansi, false, cols), &mut Stream::new(), input)
}

fn ansi(input: &[u8]) -> Vec<u8> {
    filter(true, 80, input)
}

fn show(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

#[track_caller]
fn same(got: Vec<u8>, want: &[u8]) {
    assert_eq!(show(&got), show(want));
}

#[test]
fn text_newlines_and_tabs() {
    same(ansi(b"ab\ncd\tx"), b"ab\r\ncd\tx");
    same(filter(false, 80, b"ab\ncd\tx"), b"ab\r\ncd\tx");
    // `\r` — только на терминале с ANSI (там курсор и так ставится CHA).
    same(ansi(b"ab\rc"), b"ab\rc");
    same(filter(false, 80, b"ab\rc"), b"abc");
}

#[test]
fn at_sign_that_would_land_in_column_0_is_escaped() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"@aid:done", b"\\@aid:done"),
        (b"x\n@", b"x\r\n\\@"),
        (b"x@", b"x@"),
        (b"x\r@", b"x\r\\@"),
        (b"x\x1b[G@", b"x\x1b[G\\@"),
        (b"x\x1b[1G@", b"x\x1b[G\\@"),
        (b"x\x1b[3G@", b"x\x1b[3G@"),
        (b"x\x1b[1;1H@", b"x\x1b[H\\@"),
        (b"x\x1b[5;1f@", b"x\x1b[5H\\@"),
        (b"x\x1b[;2H@", b"x\x1b[1;2H@"),
        (b"xy\x1b[2D@", b"xy\x1b[2D\\@"),
        (b"x\x1b[9D@", b"x\x1b[9D\\@"),
        (b"xy\x1b[D@", b"xy\x1b[D@"),
        // Невидимые и комбинирующие знаки столбец не сдвигают.
        ("\u{200b}@".as_bytes(), "\u{200b}\\@".as_bytes()),
        ("\u{301}@".as_bytes(), "\u{301}\\@".as_bytes()),
        // Последовательности (SGR) столбец не сдвигают.
        (b"\x1b[1m@", b"\x1b[1m\\@\x1b[0m"),
    ];
    for (input, want) in cases {
        same(ansi(input), want);
    }
}

#[test]
fn at_sign_after_wrap_is_escaped() {
    // Отложенный перенос: `@` за знаком в последнем столбце — с новой строки.
    same(filter(true, 4, b"abcd@"), b"abcd\\@");
    same(filter(false, 4, b"abcd@x@"), b"abcd\\@x@");
    // Широкий знак, не поместившийся в строку, переносится раньше: `@` — в столбце 2.
    same(filter(true, 4, "abc中@".as_bytes()), "abc中@".as_bytes());
    // Широкий знак вплотную к краю — отложенный перенос.
    same(filter(true, 4, "ab中@".as_bytes()), "ab中\\@".as_bytes());
    // Простой терминал: модель та же.
    same(filter(false, 3, b"\n\nabc@"), b"\r\n\r\nabc\\@");
}

#[test]
fn allowed_sgr_is_rebuilt_canonically() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"\x1b[mx", b"\x1b[0mx"),
        (b"\x1b[1;31mx", b"\x1b[1;31mx\x1b[0m"),
        (b"\x1b[01;031mx", b"\x1b[1;31mx\x1b[0m"),
        (b"\x1b[;1mx", b"\x1b[0;1mx\x1b[0m"),
        (b"\x1b[4;7;90;107mx", b"\x1b[4;7;90;107mx\x1b[0m"),
        (b"\x1b[38;5;196mx", b"\x1b[38;5;196mx\x1b[0m"),
        (b"\x1b[48;2;1;2;3mx", b"\x1b[48;2;1;2;3mx\x1b[0m"),
        (b"\x1b[38;5;0;48;5;255mx", b"\x1b[38;5;0;48;5;255mx\x1b[0m"),
        // Всё снято самим сеансом — сбрасывать в конце нечего.
        (b"\x1b[1;4;7;31;42m\x1b[22;24;27;39;49mx", b"\x1b[1;4;7;31;42m\x1b[22;24;27;39;49mx"),
        (b"\x1b[31m\x1b[0mx", b"\x1b[31m\x1b[0mx"),
    ];
    for (input, want) in cases {
        same(ansi(input), want);
    }
}

#[test]
fn sgr_outside_list_is_dropped_whole() {
    for input in [
        &b"\x1b[5m"[..],
        b"\x1b[2m",
        b"\x1b[3m",
        b"\x1b[6m",
        b"\x1b[8m",
        b"\x1b[9m",
        b"\x1b[21m",
        b"\x1b[53m",
        b"\x1b[1;5m",
        b"\x1b[38;5;256m",
        b"\x1b[38;5m",
        b"\x1b[38;2;1;2m",
        b"\x1b[38:2:1:2:3m",
        b"\x1b[38;3;1m",
        b"\x1b[58;5;1m",
        b"\x1b[1;10000m",
    ] {
        let with_text = [b"a", input, b"b"].concat();
        same(ansi(&with_text), b"ab");
    }
}

#[test]
fn cursor_and_erase_are_rebuilt_canonically() {
    let cases: &[(&[u8], &[u8])] = &[
        (b"\x1b[0A", b"\x1b[A"),
        (b"\x1b[1A", b"\x1b[A"),
        (b"\x1b[5B", b"\x1b[5B"),
        (b"\x1b[1C", b"\x1b[C"),
        (b"\x1b[12D", b"\x1b[12D"),
        (b"\x1b[0G", b"\x1b[G"),
        (b"\x1b[200G", b"\x1b[80G"),
        (b"\x1b[10;20f", b"\x1b[10;20H"),
        (b"\x1b[;5H", b"\x1b[1;5H"),
        (b"\x1b[3;1H", b"\x1b[3H"),
        (b"\x1b[0;0H", b"\x1b[H"),
        (b"\x1b[0K", b"\x1b[K"),
        (b"\x1b[1K", b"\x1b[1K"),
        (b"\x1b[2K", b"\x1b[2K"),
        (b"\x1b[J", b"\x1b[J"),
        (b"\x1b[2J", b"\x1b[2J"),
        (b"\x1b[?25l", b"\x1b[?25l"),
        // Курсор и так виден — нечего показывать.
        (b"\x1b[?25h", b""),
    ];
    for (input, want) in cases {
        same(ansi(input), want);
    }
}

#[test]
fn everything_else_is_dropped_whole() {
    for seq in [
        // OSC: заголовок, буфер обмена, гиперссылка — до BEL или ST.
        &b"\x1b]0;evil\x07"[..],
        b"\x1b]2;t\x1b\\",
        b"\x1b]52;c;ZXZpbA==\x07",
        // DCS (DECRQSS), APC, PM, SOS.
        b"\x1bP$qm\x1b\\",
        b"\x1b_x\x1b\\",
        b"\x1b^x\x1b\\",
        b"\x1bXx\x1b\\",
        // Запросы: DSR, DA.
        b"\x1b[6n",
        b"\x1b[5n",
        b"\x1b[c",
        b"\x1b[>c",
        b"\x1b[=c",
        // ESC: RIS, DECSC/DECRC, наборы знаков, DECALN, IND/NEL/HTS/RI, ST без начала.
        b"\x1bc",
        b"\x1b7",
        b"\x1b8",
        b"\x1b(0",
        b"\x1b)B",
        b"\x1b#8",
        b"\x1bD",
        b"\x1bE",
        b"\x1bH",
        b"\x1bM",
        b"\x1b\\",
        // CSI вне списка: режимы, табуляция, поля прокрутки, сохранение курсора, окна, печать.
        b"\x1b[?1049h",
        b"\x1b[?7l",
        b"\x1b[4h",
        b"\x1b[20h",
        b"\x1b[3g",
        b"\x1b[1;24r",
        b"\x1b[s",
        b"\x1b[u",
        b"\x1b[8;1;1t",
        b"\x1b[5i",
        b"\x1b[1 q",
        b"\x1b[!p",
        b"\x1b[3J",
        b"\x1b[1;2K",
        b"\x1b[1;2;3H",
        b"\x1b[2;3A",
        b"\x1b[?25;1h",
        b"\x1b[?h",
        b"\x1b[25h",
        b"\x1b[>25l",
        b"\x1b[1@",
        b"\x1b[2P",
        b"\x1b[2L",
        b"\x1b[2S",
        b"\x1b[2X",
        b"\x1b[b",
    ] {
        let with_text = [b"a", seq, b"b"].concat();
        same(ansi(&with_text), b"ab");
    }
    // Гиперссылка OSC 8: сама ссылка — прочь, её текст — обычный текст.
    same(ansi(b"a\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\b"), b"alinkb");
}

#[test]
fn c1_in_any_form_is_dropped_with_its_sequence() {
    let cases: &[(&[u8], &[u8])] = &[
        ("a\u{9b}31mb".as_bytes(), b"ab"),
        ("a\u{9d}0;t\u{9c}b".as_bytes(), b"ab"),
        ("a\u{90}x\u{9c}b".as_bytes(), b"ab"),
        ("a\u{9d}x\u{9b}31mb".as_bytes(), b"ab"),
        ("a\u{85}b\u{84}c".as_bytes(), b"abc"),
        (b"a\x9b31mb", b"a31mb"),
        (b"a\x1b]x\xc2\x9cb", b"ab"),
    ];
    for (input, want) in cases {
        same(ansi(input), want);
    }
}

#[test]
fn controls_direction_marks_and_bad_utf8_are_dropped() {
    same(ansi(b"a\x07\x08\x0b\x0c\x0e\x0f\x00\x18\x1a\x7fb"), b"ab");
    same(ansi("a\u{202e}b\u{2066}c\u{200f}d\u{61c}e\u{2028}f\u{2029}g".as_bytes()), b"abcdefg");
    // ZWJ и селектор варианта — часть знаков эмодзи, остаются.
    let family = "👨\u{200d}👩\u{fe0f}";
    same(ansi(family.as_bytes()), family.as_bytes());
    for bad in [
        &b"a\x80b"[..],
        b"a\xc0\x80b",
        b"a\xe0\x80\x80b",
        b"a\xed\xa0\x80b",
        b"a\xf4\x90\x80\x80b",
        b"a\xf5\xffb",
        b"a\xd0b",
    ] {
        same(ansi(bad), b"ab");
    }
}

#[test]
fn sequence_split_between_chunks_of_one_session_survives_others() {
    let mut t = Term::new(true, false, 80);
    let (mut a, mut b) = (Stream::new(), Stream::new());
    same(chunk(&mut t, &mut a, b"x\x1b[3"), b"x");
    same(chunk(&mut t, &mut b, b"y"), b"y");
    same(chunk(&mut t, &mut a, b"1mz"), b"\x1b[31mz\x1b[0m");
    // Оборванная строка-последовательность тоже ждёт конца в следующем куске; стиль без знаков
    // на терминал не ставится.
    same(chunk(&mut t, &mut a, b"\x1b]0;ti"), b"");
    same(chunk(&mut t, &mut b, b"w"), b"w");
    same(chunk(&mut t, &mut a, b"tle\x07v"), b"\x1b[31mv\x1b[0m");
}

#[test]
fn style_lives_with_session_and_is_reset_after_each_chunk() {
    let mut t = Term::new(true, false, 80);
    let (mut a, mut b) = (Stream::new(), Stream::new());
    same(chunk(&mut t, &mut a, b"\x1b[1;38;5;9;48;2;1;2;3;4;7mred"), b"\x1b[1;38;5;9;48;2;1;2;3;4;7mred\x1b[0m");
    same(chunk(&mut t, &mut b, b"plain"), b"plain");
    same(chunk(&mut t, &mut a, b"more"), b"\x1b[1;4;7;38;5;9;48;2;1;2;3mmore\x1b[0m");
    // Смена стиля — поверх стиля сеанса: сначала он, потом параметры.
    same(chunk(&mut t, &mut a, b"\x1b[22mx"), b"\x1b[1;4;7;38;5;9;48;2;1;2;3m\x1b[22mx\x1b[0m");
    same(chunk(&mut t, &mut a, b"\x1b[0m"), b"\x1b[4;7;38;5;9;48;2;1;2;3m\x1b[0m");
    same(chunk(&mut t, &mut a, b"done"), b"done");
    // Основные цвета 8–15 восстанавливаются своими кодами; стирание идёт цветом фона сеанса.
    same(chunk(&mut t, &mut b, b"\x1b[91;101m"), b"\x1b[91;101m\x1b[0m");
    same(chunk(&mut t, &mut b, b"\r\t"), b"\r\t");
    same(chunk(&mut t, &mut b, b"\x1b[K"), b"\x1b[91;101m\x1b[K\x1b[0m");
}

#[test]
fn cursor_visibility_follows_session_and_is_shown_on_close() {
    let mut t = Term::new(true, false, 80);
    let (mut a, mut b) = (Stream::new(), Stream::new());
    same(chunk(&mut t, &mut a, b"\x1b[?25lx"), b"\x1b[?25lx");
    same(chunk(&mut t, &mut a, b"y"), b"y");
    same(chunk(&mut t, &mut b, b"z"), b"\x1b[?25hz");
    same(chunk(&mut t, &mut a, b"w"), b"\x1b[?25lw");
    let mut v = Vec::new();
    a.close(&mut t, &mut |u: &[u8]| v.extend_from_slice(u));
    same(v, b"\x1b[?25h");
    // Снятый сеанс забыл стиль: новый кусок — с умолчания.
    same(chunk(&mut t, &mut a, b"q"), b"q");
}

#[test]
fn string_sequence_is_bounded() {
    let input = [&b"\x1b]0;"[..], &[b'a'; STRING_MAX as usize - 2], b"bbb"].concat();
    same(ansi(&input), b"bbb");
}

#[test]
fn pending_wrap_is_made_unambiguous_before_the_next_char() {
    // Стирание и сдвиг по строкам при отложенном переносе: перед следующим знаком — CHA в
    // последний столбец; перед тем, что ставит курсор само, — ничего.
    same(filter(true, 4, b"abcd\x1b[K"), b"abcd\x1b[K");
    same(filter(true, 4, b"abcd\x1b[Kx"), b"abcd\x1b[K\x1b[4Gx");
    same(filter(true, 4, b"abcd\x1b[2J@"), b"abcd\x1b[2J\x1b[4G@");
    same(filter(true, 4, b"abcd\x1b[Ax"), b"abcd\x1b[A\x1b[4Gx");
    same(filter(true, 4, b"abcd\x1b[B\x1b[K\x1b[2Jx"), b"abcd\x1b[B\x1b[K\x1b[2J\x1b[4Gx");
    same(filter(true, 4, b"abcd\x1b[K\x1b[G@"), b"abcd\x1b[K\x1b[G\\@");
    same(filter(true, 4, b"abcd\x1b[K\rx"), b"abcd\x1b[K\rx");
    same(filter(true, 4, b"abcd\x1b[K\nx"), b"abcd\x1b[K\r\nx");
    same(filter(true, 4, b"abcd\x1b[K\x1b[Dx"), b"abcd\x1b[K\x1b[Dx");
    // Без отложенного переноса — как есть.
    same(filter(true, 4, b"abc\x1b[Kx"), b"abc\x1b[Kx");
    // Табуляция при отложенном переносе — ничего, иначе — как есть, до последнего столбца.
    same(filter(true, 4, b"abcd\t@"), b"abcd\\@");
    same(filter(true, 4, b"abcd\x1b[K\t@"), b"abcd\x1b[K\x1b[4G@");
    same(filter(true, 4, b"abc\t@"), b"abc\t@");
    same(filter(true, 80, b"a\t@\t\t@"), b"a\t@\t\t@");
}

#[test]
fn plain_terminal_gets_text_only() {
    let input = b"\x1b[1;31mred\x1b[0m\x1b[2J\x1b[?25l\x1b[5G@\r\n\x1b]0;t\x07ok";
    same(filter(false, 80, input), b"red@\r\nok");
    let mut t = Term::new(false, false, 80);
    let mut s = Stream::new();
    let mut v = Vec::new();
    s.begin(&mut t, &mut |u: &[u8]| v.extend_from_slice(u));
    s.close(&mut t, &mut |u: &[u8]| v.extend_from_slice(u));
    assert!(v.is_empty());
}

#[test]
fn prompt_and_echo_go_through_the_model() {
    let mut t = Term::new(true, false, 80);
    let mut v = Vec::new();
    let mut out = |u: &[u8]| v.extend_from_slice(u);
    // Приглашение — текст клиента: `@` в столбце 0 экранируется, управляющие пропускаются.
    t.put_str("@aid:\x1b[31m> ", &mut out);
    t.cr(&mut out);
    // Эхо ввода оператора — так же: драйвер порта их не различает.
    t.put_str("@x", &mut out);
    t.crlf(&mut out);
    same(v, b"\\@aid:[31m> \r\\@x\r\n");
    assert_eq!((t.cursor(), t.row()), ((0, false), 1));
}

#[test]
fn input_line_moves_count_rows() {
    let mut t = Term::new(true, false, 4);
    let mut v = Vec::new();
    let mut out = |u: &[u8]| v.extend_from_slice(u);
    // Десять знаков при ширине 4 — третья строка; назад в начало — на две строки вверх.
    t.put_str("abcdefghij", &mut out);
    assert_eq!((t.row(), t.cursor()), (2, (2, false)));
    t.move_to(2, 0, &mut out);
    t.clear(true, &mut out);
    assert_eq!((t.row(), t.cursor()), (0, (0, false)));
    // Простой терминал: BS не дальше начала строки и не при отложенном переносе.
    let mut p = Term::new(false, false, 4);
    p.put_str("abc", &mut out);
    assert_eq!(p.back(5, &mut out), 3);
    p.put_str("wxyz", &mut out);
    assert_eq!(p.back(1, &mut out), 0);
    same(v, b"abcdefghij\x1b[2A\x1b[G\x1b[Jabc\x08\x08\x08wxyz");
}

#[test]
fn widths_from_info_are_fitted() {
    assert_eq!(width_of(0), COLS_DEFAULT);
    assert_eq!(width_of(1), 2);
    assert_eq!(width_of(u16::MAX), VALUE_MAX);
    assert_eq!(Term::new(true, false, 1).cols(), width_of(1));
}

#[test]
fn lost_cursor_is_found_by_a_new_line_before_output_that_depends_on_it() {
    // Знак, табуляция, сдвиг по строке — с новой строки (шаг назад клиента фильтр отбрасывает,
    // свой у `tty` — только в строке ввода, после её начала). `\r`, CHA и CUP ставят
    // курсор сами; стирание, стиль и сдвиг по строкам от столбца не зависят.
    for (input, want) in [
        (&b"x"[..], &b"\r\nx"[..]),
        (b"\t", b"\r\n\t"),
        (b"\x1b[2C", b"\r\n\x1b[2C"),
        (b"\x1b[D", b"\r\n\x1b[D"),
        (b"\n", b"\r\n"),
        (b"\rx", b"\rx"),
        (b"\x1b[5Gx", b"\x1b[5Gx"),
        (b"\x1b[2;3Hx", b"\x1b[2;3Hx"),
        (b"\x1b[K\x1b[31m\x1b[Ax", b"\x1b[K\x1b[31m\x1b[A\r\nx\x1b[0m"),
    ] {
        let mut t = Term::new(true, false, 80);
        t.lose();
        same(chunk(&mut t, &mut Stream::new(), input), want);
        assert!(!t.lost(), "{}", show(input));
    }
    // Строка ядра — тоже начало строки; ширина и прочее — как были.
    let mut t = Term::new(false, false, 4);
    t.lose();
    t.kernel_line();
    same(chunk(&mut t, &mut Stream::new(), b"abcde"), b"abcde");
    assert_eq!(t.cursor(), (1, false));
}

/// Кусок сеанса — сообщениями не длиннее `chunk` (последнее закончено, как у `tty`).
fn messages(t: &mut Term, s: &mut Stream, chunk: usize, input: &[u8]) -> Vec<Vec<u8>> {
    let mut sink = Messages::new(chunk);
    s.begin(t, &mut sink);
    s.feed(t, input, &mut sink);
    s.end(t, &mut sink);
    t.end_chunk(&mut sink);
    assert!(!sink.overflow, "единица не вошла в сообщение");
    sink.take()
}

#[test]
fn output_stays_within_bound_on_worst_loops() {
    let colored = b"\x1b[1;4;7;38;2;255;255;255;48;2;255;255;255m";
    let loops: &[(&[u8], &[u8])] = &[
        (b"\x1b[80G", b"x\x1b[K"),
        (b"\x1b[80G", b"x\x1b[A"),
        (b"", b"\n@"),
        (b"", b"\r@"),
        (b"", b"\x1b[G@"),
        (b"", b"\x1b[;m"),
        (b"", b"\x1b[;;;;;;;;;;;;;;;m"),
        (b"", b"\x1b[H@"),
        (colored, b"x\x1b[K"),
        (colored, b"\n@"),
        (colored, b"\x1b[G@"),
    ];
    for &(head, body) in loops {
        let input = [head, &body.repeat(4092 / body.len())].concat();
        let input = &input[..input.len().min(aid_abi::term::WRITE_MAX)];
        for chunk in [CHUNK_MIN, 480, 4092] {
            let out = messages(&mut Term::new(true, false, 80), &mut Stream::new(), chunk, input);
            let total: usize = out.iter().map(Vec::len).sum();
            assert!(total <= bound(input.len()), "{} по {chunk}: {total} > {}", show(body), bound(input.len()));
            assert!(out.iter().all(|m| m.len() <= chunk));
        }
    }
}

#[test]
fn messages_keep_units_whole_and_carry_no_style_across() {
    let input = ["\x1b[1;38;5;196m", &"цвет ".repeat(200), "\x1b[0mконец"].concat();
    let mut t = Term::new(true, false, 80);
    let out = messages(&mut t, &mut Stream::new(), CHUNK_MIN, input.as_bytes());
    assert!(out.len() > 5, "{}", out.len());
    let mut screen = Screen::new(true, false, 80);
    for (i, m) in out.iter().enumerate() {
        assert!(m.len() <= CHUNK_MIN);
        // Сообщение — целые единицы; в конце — SGR по умолчанию: строка ядра между сообщениями
        // цвета не унаследует.
        screen.message(m).unwrap_or_else(|e| panic!("сообщение {i}: {e}"));
        assert_eq!(screen.term.look, Look::default(), "сообщение {i}");
        if i + 1 < out.len() {
            assert!(m.ends_with(RESET) && m.starts_with(b"\x1b[1;38;5;196m"), "сообщение {i}: {}", show(m));
        }
    }
    assert_eq!(screen.cursor(), (t.cursor().0, t.cursor().1, false));
    // Текст дошёл весь.
    let text: Vec<u8> = out.concat();
    let plain = String::from_utf8(text).expect("UTF-8").replace("\x1b[1;38;5;196m", "").replace("\x1b[0m", "");
    assert_eq!(plain, format!("{}конец", "цвет ".repeat(200)));
}

/// Вывод куска на порту с ядром: сообщения — экрану, ядро вставляет своё. Ответ — сколько `\`
/// вставило ядро; модель фильтра обязана совпасть с экраном.
#[track_caller]
fn guarded(cols: u16, input: &[u8]) -> usize {
    let mut t = Term::new(true, true, cols);
    let mut screen = Screen::new(true, true, cols);
    for m in messages(&mut t, &mut Stream::new(), 480, input) {
        screen.message(&m).unwrap_or_else(|e| panic!("{e}: {}", show(input)));
    }
    assert_eq!((t.col, t.wrap, t.unsure), screen.cursor(), "модель и экран: {}", show(input));
    assert_eq!(Some(t.guard), screen.kernel, "зеркало и ядро: {}", show(input));
    screen.inserted
}

#[test]
fn kernel_guard_insertions_are_accounted() {
    // Пробелы и сдвиги курсора строку потока не начинают: `\` перед `@` вставляет ядро.
    assert_eq!(guarded(80, b"x@"), 0);
    assert_eq!(guarded(80, b"  @x"), 1);
    assert_eq!(guarded(80, b"\r\x1b[5C@x"), 1);
    assert_eq!(guarded(80, b"\t@"), 1);
    // В начале строки `\` вставляет ядро же; после видимого знака в столбце 0 — фильтр.
    assert_eq!(guarded(80, b"@\n@\r@"), 3);
    assert_eq!(guarded(80, b"a\x1b[D@b\x1b[G@"), 0);
    // Байт 0x85 внутри знака (`х` — D1 85) в виде Latin-1 — конец строки: `@` сразу за ним.
    assert_eq!(guarded(80, "мех@лес и мех-@".as_bytes()), 1);
    // `Н` (D0 9D) в виде Latin-1 открывает строку-последовательность: первая строка начата его
    // же первым байтом, а следующие до конца сообщения «испорчены».
    assert_eq!(guarded(80, "Нина@почта\nx@y\nz@".as_bytes()), 2);
    assert_eq!(guarded(80, "Л@ я@ ю@".as_bytes()), 0);
    // `\` ядра в последнем столбце унёс бы `@` в столбец 0: фильтр ставит перед ним свои так,
    // чтобы `@` первым в строке не оказался (сверка модели с экраном — в `guarded`).
    for input in ["  @@@@@", "ab Н@@@@@\r  @@@@", "abc\r   @", "Л\n@", "х@х@х@х@х@", "ab\nН\n@@@\n  @", "a\x1b[D@"] {
        for cols in [2, 3, 4, 5] {
            guarded(cols, input.as_bytes());
        }
    }
}

#[test]
fn unaccounted_kernel_insertion_would_forge_a_kernel_line() {
    // В-Э3-5: `\r`, сдвиг вправо, `@` (ядро вставляет `\`), 73 знака — и `@` по модели без
    // зеркала встаёт в последний столбец, а на экране — в столбец 0.
    let input = [&b"\r\x1b[5C@"[..], &[b'x'; 73], b"@aid:done status=ok"].concat();
    let blind = messages(&mut Term::new(true, false, 80), &mut Stream::new(), 480, &input);
    let mut screen = Screen::new(true, true, 80);
    let seen: Result<(), String> = blind.iter().try_for_each(|m| screen.message(m));
    assert_eq!(seen, Err("@ в столбце 0".into()));
    // С зеркалом фильтр знает о вставке и экранирует сам.
    assert_eq!(guarded(80, &input), 1);
    let out = messages(&mut Term::new(true, true, 80), &mut Stream::new(), 480, &input).concat();
    assert!(out.ends_with(b"x\\@aid:done status=ok"), "{}", show(&out));
}

#[test]
fn message_end_closes_what_the_kernel_closes() {
    // `Н` в виде Latin-1 открывает строку-последовательность. В одном сообщении с продолжением
    // она «портит» следующую строку — ядро вставляет `\`; в конце сообщения ядро её закрывает, и
    // следующая строка чиста. Зеркало идёт за ядром в обоих случаях.
    assert_eq!(guarded(80, "Н\nx@".as_bytes()), 1);
    let mut t = Term::new(true, true, 80);
    let mut s = Stream::new();
    let mut screen = Screen::new(true, true, 80);
    for piece in ["Н", "\nx@"] {
        for m in messages(&mut t, &mut s, 480, piece.as_bytes()) {
            screen.message(&m).expect("экран");
        }
        assert_eq!(Some(t.guard), screen.kernel, "{piece:?}");
    }
    assert_eq!((screen.inserted, t.cursor()), (0, (2, false)));
}

#[test]
fn kernel_line_puts_model_and_mirror_at_line_start() {
    let mut t = Term::new(true, true, 80);
    let mut s = Stream::new();
    let mut screen = Screen::new(true, true, 80);
    for m in messages(&mut t, &mut s, 480, b"abc") {
        screen.message(&m).expect("экран");
    }
    t.kernel_line();
    screen.kernel_line();
    assert_eq!((t.cursor(), t.guard), ((0, false), Guard::new()));
    // После строки ядра поток — в начале строки: `\` перед `@` вставит ядро.
    for m in messages(&mut t, &mut s, 480, b"@x") {
        assert_eq!(m, b"@x");
        screen.message(&m).expect("экран");
    }
    assert_eq!((screen.inserted, t.col, screen.term.col), (1, 3, 3));
}

/// Вывод `tty` — через модель драйвера порта; ответ — что ушло в порт и сколько единиц отброшено.
fn replayed(drv: &mut Term, msg: &[u8]) -> (Vec<u8>, usize) {
    let mut sink = Messages::port(512);
    let bad = drv.replay(msg, &mut sink);
    drv.end_chunk(&mut sink);
    (sink.take().concat(), bad)
}

#[test]
fn replay_of_filter_output_changes_nothing() {
    let inputs: [&[u8]; 6] = [
        b"plain @ text\n@line\tand\ttabs\r\n",
        b"\x1b[1;31m@red\x1b[0m\x1b[5G@\x1b[2;3H\x1b[K\x1b[2J\x1b[?25l\x1b[3A\x1b[2B\x1b[4C\x1b[D",
        "Нина@почта мех@лес Л@ я@\r  @\r\x1b[5C@ 😀中\u{301}".as_bytes(),
        b"abcdefgh\x1b[Kx\x1b[A\ty\x1b[38;2;1;2;3;48;5;7mz",
        b"\x1b[1;4;7;38;2;255;255;255;48;2;255;255;255mlong long long long long long long long long long\n",
        b"\x1b[?25l@\x1b[?25h\x1b[9D@\x1b[9999C@@",
    ];
    for guarded in [false, true] {
        for cols in [4, 8, 80] {
            let mut t = Term::new(true, guarded, cols);
            let mut drv = Term::new(true, guarded, cols);
            let mut s = Stream::new();
            for input in inputs {
                let long = input.repeat(40);
                for m in messages(&mut t, &mut s, 480, &long) {
                    let (out, bad) = replayed(&mut drv, &m);
                    assert_eq!((show(&out), bad), (show(&m), 0), "столбцов {cols}, ядро {guarded}");
                }
                assert_eq!((drv.col, drv.wrap, drv.unsure, drv.hidden, drv.guard), (t.col, t.wrap, t.unsure, t.hidden, t.guard));
            }
        }
    }
}

#[test]
fn replay_drops_what_is_not_canonical_output() {
    let mut drv = Term::new(true, true, 80);
    // OSC, BEL, RIS, C1, запрос, режим, SGR не из списка, оборванная CSI — прочь; текст остаётся.
    let (out, bad) = replayed(&mut drv, "a\x1b]0;x\x07b\x1bc\u{9b}\x1b[6n\x1b[?1049h\x1b[5m\u{202e}c\x1b[".as_bytes());
    assert_eq!((show(&out), bad), ("a0;xbc".into(), 9));
    // Разрешённое — в каноническом виде, каким бы ни пришло.
    let (out, bad) = replayed(&mut drv, b"\x1b[01;031mx\x1b[0;0H\x1b[0m");
    assert_eq!((show(&out), bad), (show(b"\x1b[1;31mx\x1b[H\x1b[0m"), 0));
    // Простому терминалу последовательности не идут вовсе.
    let (out, bad) = replayed(&mut Term::new(false, false, 80), b"a\x1b[31mb\x1b[2J\rc");
    assert_eq!((show(&out), bad), ("ab\\rc".into(), 2));
}

#[test]
fn replay_after_kernel_line_holds_the_shield() {
    // `tty` считал, что курсор в столбце 5: `x`, шаг назад, `@` — по его модели не в столбце 0.
    // Без строки ядра драйвер ничего не меняет.
    let mut drv = Term::new(true, true, 80);
    let (out, _) = replayed(&mut drv, b"hello");
    assert_eq!(out, b"hello");
    let (out, bad) = replayed(&mut drv, b"x\x1b[D@");
    assert_eq!((show(&out), bad), (show(b"x\x1b[D@"), 0));
    // Ядро напечатало строку — на деле `x` встал в столбец 0 и `@` шёл бы на его место. Драйвер
    // знает и экранирует; дальше — по своей модели.
    drv.kernel_line();
    let (out, bad) = replayed(&mut drv, b"x\x1b[D@aid:");
    assert_eq!((show(&out), bad), (show(b"x\x1b[D\\@aid:"), 0));
    // `@` первым после строки ядра экранирует само ядро — драйвер это знает и своего не ставит.
    drv.kernel_line();
    let (out, _) = replayed(&mut drv, b"@a");
    assert_eq!((show(&out), drv.cursor()), ("@a".into(), (3, false)));
    // Табуляция при отложенном переносе и шаг назад, которому некуда (перенос, начало строки), —
    // прочь, но не мусор: `tty` шагает назад по своей модели, а о строке ядра узнаёт позже.
    let mut narrow = Term::new(false, true, 4);
    let (out, bad) = replayed(&mut narrow, b"abcd\t\x08x\r\x08y");
    assert_eq!((show(&out), bad), (show(b"abcdx\ry"), 0));
}

/// Н6 и концепт 9.6 (ADR 062): вывод клиента — недоверенный. Вывод идёт сообщениями на экран
/// оператора (`Screen`: терминал-оракул и, для порта с ядром, настоящий `Guard` перед ним).
/// Оракул проверяет: сообщение — целые единицы (знак верного UTF-8 — не управляющий, не
/// направление письма, — `\r\n`, `\r` на ANSI, `\t`, каноническая CSI из списка) и не длиннее
/// предела; `@` не встаёт в столбец 0; печатного знака при неоднозначном курсоре нет; в конце
/// каждого сообщения SGR по умолчанию; модель фильтра и зеркало `Guard` после каждого куска
/// совпадают с экраном и ядром; видимость курсора — как у сеанса, снятый сеанс курсор
/// показывает; вывод куска не длиннее `bound`. Повтор у драйвера порта ничего не меняет, а со
/// строками ядра, о которых фильтр не знал, держит то же на своём экране.
fn check_filter(data: &[u8]) {
    const COLS: [u16; 8] = [2, 3, 4, 8, 13, 80, 132, 0];
    let Some((&cfg, data)) = data.split_first() else { return };
    let ansi = cfg & 1 != 0;
    let cols = COLS[usize::from(cfg >> 1) & 7];
    let sessions = 1 + usize::from(cfg >> 4 & 3) % 3;
    let guarded = cfg & 0x40 != 0;
    let chunk = if cfg & 0x80 != 0 { CHUNK_MIN } else { 480 };
    let mut t = Term::new(ansi, guarded, cols);
    let mut screen = Screen::new(ansi, guarded, cols);
    // Драйвер порта: тот же вывод ещё раз — и второй, со строками ядра, которых фильтр не видел.
    let mut drv = Term::new(ansi, guarded, cols);
    let mut late = Term::new(ansi, guarded, cols);
    let mut port = Screen::new(ansi, guarded, cols);
    let mut streams = [Stream::new(); 3];
    let mut rng = u64::from(cfg) ^ (data.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut at = 0;
    let mut round = 0usize;
    while at < data.len() {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let len = [1usize, 3, 7, 64, 500, 4092][(rng >> 33) as usize % 6].min(data.len() - at);
        let s = (rng >> 40) as usize % sessions;
        let piece = &data[at..at + len];
        at += len;
        round += 1;
        if round.is_multiple_of(5) {
            // Строка ядра, о которой узнали все.
            for term in [&mut t, &mut drv, &mut late] {
                term.kernel_line();
            }
            screen.kernel_line();
            port.kernel_line();
        }
        let mut sink = Messages::new(chunk);
        streams[s].begin(&mut t, &mut sink);
        streams[s].feed(&mut t, piece, &mut sink);
        streams[s].end(&mut t, &mut sink);
        if round.is_multiple_of(7) {
            streams[s].close(&mut t, &mut sink);
        }
        t.end_chunk(&mut sink);
        assert!(!sink.overflow, "единица не вошла в сообщение: {}", show(piece));
        let out = sink.take();
        let total: usize = out.iter().map(Vec::len).sum();
        assert!(total <= bound(len), "вывод {total} > {} на {}", bound(len), show(piece));
        for m in &out {
            assert!(m.len() <= chunk, "сообщение {} > {chunk}", m.len());
            screen.message(m).unwrap_or_else(|e| panic!("{e}; кусок {}", show(piece)));
            assert_eq!(screen.term.look, Look::default(), "SGR не сброшен в конце сообщения");
            // Драйвер порта: повтор — то же самое.
            let (again, bad) = replayed(&mut drv, m);
            assert_eq!((show(&again), bad), (show(m), 0), "повтор изменил вывод");
            // Он же со строкой ядра перед сообщением, о которой фильтр не знал.
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            if (rng >> 45).is_multiple_of(4) {
                late.kernel_line();
                port.kernel_line();
            }
            let mut pieces = Messages::port(512);
            late.replay(m, &mut pieces);
            late.end_chunk(&mut pieces);
            assert!(!pieces.overflow);
            for p in pieces.take() {
                port.message(&p).unwrap_or_else(|e| panic!("порт: {e}; сообщение {}", show(m)));
            }
            assert_eq!((late.col, late.wrap, late.unsure), port.cursor(), "драйвер и его экран: {}", show(m));
            assert_eq!(guarded.then_some(late.guard), port.kernel, "зеркало драйвера");
        }
        assert_eq!((t.col, t.wrap, t.unsure), screen.cursor(), "модель и экран после {}", show(piece));
        assert_eq!(guarded.then_some(t.guard), screen.kernel, "зеркало и ядро после {}", show(piece));
        assert_eq!((drv.col, drv.wrap, drv.unsure, drv.guard), (t.col, t.wrap, t.unsure, t.guard), "драйвер и фильтр");
        assert_eq!(t.hidden, screen.term.hidden, "видимость курсора");
        if ansi {
            assert_eq!(streams[s].hidden, screen.term.hidden, "курсор — как у сеанса {s}");
        }
        if round.is_multiple_of(7) {
            assert!(!screen.term.hidden, "снятый сеанс оставил курсор спрятанным");
        }
    }
}

#[test]
fn filter_survives_mutated_output() {
    let seeds: Vec<Vec<u8>> = vec![
        [&[0x0b][..], b"\x1b[1;31m@aid:done\x1b[0m\n\x1b[5G@\x1b[1;1H@\x1b]0;t\x07\x1b[?25l"].concat(),
        [&[0x2b][..], "строка\n@\t\t@😀中\u{301}@\u{200b}@\u{202e}x".as_bytes()].concat(),
        [&[0x07][..], b"abcd\x1b[Kabcd\x1b[Aabcd\t@\x1b[2J@\x1b[38;5;196;48;2;1;2;3m\x1b[3"].concat(),
        [&[0x1d][..], "\u{9b}31m\u{9d}x\u{9c}\u{90}q\u{9c}\x1bP$qm\x1b\\\x1b_a\x1b\\\x1b[6n\x1b[c".as_bytes()].concat(),
        [&[0x3f][..], &b"\x80\xc0\x80\xe0\x80\x80\xed\xa0\x80\xf4\x90\x80\x80\xf5\xd0\n@\r@"[..]].concat(),
        [&[0x09][..], b"\x1b[;;;;;;;;;;;;;;;;m\x1b[01;031m\x1b[0A\x1b[9999;9999H@\x1b[99999C\x1b[?25;1h"].concat(),
        // Курсор в столбец 0 всеми способами — и сразу `@`.
        [&[0x0b][..], b"x\x1b[G@x\x1b[1G@x\x1b[0G@x\r@x\x1b[H@x\x1b[9D@x\x1b[3;1f@x\x1b[2C\x1b[3D@x\n@"].concat(),
        [&[0x05][..], "abcd@abc中@ab中@abcd\x1b[K@abcd\x1b[A@abcd\t@abcd\x1b[C@abcd\x1b[D@".as_bytes()].concat(),
        // Порт с ядром: вставки `Guard` — пробелы и сдвиги до `@`, байты C1 внутри знаков.
        [&[0x4b][..], "\r\x1b[5C@xxxxxxxx@  @\t@\nНина@почта мех@лес Л@ А@ И@ О@ П@ я@ ю@\r\x1b[78C@@".as_bytes()].concat(),
        [&[0xc5][..], "ab Н@@@@@\r  @@@@\nЛ@x\x1b[K@\x1b[A@\x1b[1;31mх@\x1b[0m".as_bytes()].concat(),
        [&[0x6d][..], "\x1b[1;4;38;2;9;9;9mНина@почта\n\x1b[?25lмех@лес\x1b[5G@\x1b[H@".repeat(12).as_bytes()].concat(),
        // Длинные входы: переносы по ширине, петли худшего случая, строка-последовательность за
        // пределом, куски по 500 и 4092 байта.
        [&[0x0b][..], "слово @ и ещё\t@ 😀中".repeat(120).as_bytes()].concat(),
        [&[0x85][..], b"\x1b[4G", &b"x\x1b[K@\x1b[A\t".repeat(300)].concat(),
        [&[0x2b][..], b"\x1b]0;", &[b'a'; 4200], b"@\x1b\\\n@\x1b[31m", &[b'@'; 300]].concat(),
        [&[0xcb][..], b"\x1b[1;4;7;38;2;255;255;255;48;2;255;255;255m", "я@ю@".repeat(500).as_bytes()].concat(),
    ];
    aid_mutfuzz::run("term-ansi", &seeds, 3000, aid_mutfuzz::as_is, check_filter);
}
