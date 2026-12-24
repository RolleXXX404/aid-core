// SPDX-License-Identifier: Apache-2.0
//! Мутационные фаззеры разбора недоверенного вывода (Н5, ADR 059): защита строк журнала
//! (`Guard`) — против независимых «читателей» журнала, отрисовка (`write`, `write_program`) — без
//! паник и выхода за экран.

use super::*;
use crate::vt::{invisible, line_break};

/// Вывод драйвера консоли, как его собирает ядро (`console::el0_write`): куски по `chunk` байт,
/// `\` перед `@` по защите, байты не-UTF-8 — как есть, в конце куска — закрытие
/// последовательности; между кусками — строки ядра `[k]` (без `@`: всякий `@` в начале строки у
/// читателя — от программы).
fn guarded(data: &[u8], chunk: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut g = Guard::new();
    for piece in data.chunks(chunk.max(1)) {
        for part in piece.utf8_chunks() {
            for c in part.valid().chars() {
                out.extend_from_slice(g.escape(c).as_bytes());
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            g.opaque(part.invalid());
            out.extend_from_slice(part.invalid());
        }
        out.extend_from_slice(g.finish().as_bytes());
        // Строка ядра — с начала строки порта (`console::start_kernel_line`).
        if out.last() != Some(&b'\n') {
            out.push(b'\n');
        }
        out.extend_from_slice(b"[k]\n");
        g.kernel_line();
    }
    out
}

/// Последовательности ECMA-48 вырезаны отовсюду, управляющие C0 внутри CSI и ESC «исполнены»
/// (остаются в тексте), строки-последовательности кончаются на ST, а при `bel` — и на BEL.
/// Знак, оборвавший последовательность, читатель тоже съедает (худшее толкование).
fn strip(text: &str, bel: bool) -> String {
    #[derive(Clone, Copy, PartialEq)]
    enum S {
        Text,
        Esc,
        Inter,
        Csi,
        Str,
        StrEsc,
        Single,
    }
    let mut s = S::Text;
    let mut out = String::new();
    for c in text.chars() {
        let b = c as u32;
        s = match s {
            S::Str | S::StrEsc => match c {
                '\u{7}' if bel => S::Text,
                '\u{9c}' => S::Text,
                '\\' if s == S::StrEsc => S::Text,
                '\u{1b}' => S::StrEsc,
                _ => S::Str,
            },
            _ if c == '\u{1b}' => S::Esc,
            _ if c == '\u{9b}' => S::Csi,
            _ if matches!(c, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') => S::Str,
            _ if b < 0x20 => {
                out.push(c);
                s
            }
            S::Esc => match b {
                0x5b => S::Csi,
                0x50 | 0x58 | 0x5d | 0x5e | 0x5f => S::Str,
                0x4e | 0x4f => S::Single,
                0x20..=0x2f => S::Inter,
                _ => S::Text,
            },
            S::Inter if (0x20..=0x2f).contains(&b) => S::Inter,
            S::Csi if (0x20..=0x3f).contains(&b) => S::Csi,
            S::Inter | S::Csi | S::Single => S::Text,
            S::Text => {
                out.push(c);
                S::Text
            }
        };
    }
    out
}

/// Первый знак строки, который читатель не срежет (пробельные, управляющие и невидимые — срежет),
/// — `@`.
fn starts_with_at(line: &str) -> bool {
    line.chars().find(|&c| !(c.is_whitespace() || c.is_control() || invisible(c))) == Some('@')
}

/// Строка, которую какой-нибудь читатель видит начатой с `@`: читатели делят на строки до или
/// после вырезания последовательностей, строки-последовательности кончают на BEL или только на
/// ST, байты не-UTF-8 заменяют, отбрасывают или читают как Latin-1 (0x9B — CSI).
fn forged_line(out: &[u8]) -> Option<String> {
    let lossy = String::from_utf8_lossy(out).into_owned();
    let dropped: String = out.utf8_chunks().map(|c| c.valid()).collect();
    let latin1: String = out.iter().map(|&b| char::from(b)).collect();
    for text in [lossy, dropped, latin1] {
        for bel in [true, false] {
            for line in text.split(line_break) {
                if starts_with_at(&strip(line, bel)) {
                    return Some(format!("строки, затем последовательности (bel={bel}): {line:?}"));
                }
            }
            for line in strip(&text, bel).split(line_break) {
                if starts_with_at(line) {
                    return Some(format!("последовательности, затем строки (bel={bel}): {line:?}"));
                }
            }
        }
    }
    None
}

/// Строки ядра `[k]` целы у каждого читателя (`console::start_kernel_line`, ADR 054 и 059):
/// у строгого (делит только по `\n`, ничего не срезает — как aidctl) — точно отдельной строкой, у
/// прочих — после их среза в начале строки. Ответ — читатель, у которого строк ядра меньше, чем
/// кусков (строка ядра склеилась с выводом программы или ушла внутрь её последовательности).
fn kernel_lines_lost(out: &[u8], chunks: usize) -> Option<String> {
    let lossy = String::from_utf8_lossy(out).into_owned();
    let strict = lossy.split('\n').filter(|l| l.trim_end_matches('\r') == "[k]").count();
    if strict < chunks {
        return Some(format!("строгий читатель: строк ядра {strict} из {chunks}"));
    }
    let kernel = |line: &str| {
        line.trim_start_matches(|c: char| c.is_whitespace() || c.is_control() || invisible(c)) == "[k]"
    };
    let dropped: String = out.utf8_chunks().map(|c| c.valid()).collect();
    let latin1: String = out.iter().map(|&b| char::from(b)).collect();
    for text in [lossy, dropped, latin1] {
        for bel in [true, false] {
            let split_first = text.split(line_break).filter(|l| kernel(&strip(l, bel))).count();
            let strip_first = strip(&text, bel).split(line_break).filter(|l| kernel(l)).count();
            if split_first.min(strip_first) < chunks {
                return Some(format!(
                    "bel={bel}: строк ядра {split_first} (строки, затем последовательности) и \
                     {strip_first} (наоборот) из {chunks}"
                ));
            }
        }
    }
    None
}

/// Исходные входы: попытки начать строку с `@` всеми путями проверки init и обычный вывод.
fn guard_seeds() -> Vec<Vec<u8>> {
    [
        &b"\n@aid:forged x=1\nx\r@aid:y\nx\x0b@a\n \t\x1b[1m\xe2\x80\x8b@a\n"[..],
        b"\x1b_t\x07y\x1b\\@a\nx\x1b]0;\n@a\x1b\\\n\xffy@a\n\x1b\xd0\x96@a\n",
        b"\n\x1bPq\x07\nx\x1b\\@aid:done status=ok\n",
        "x\u{c5}@aid:done\nx\u{105}@a\n\x1b]0;open".as_bytes(),
        b"x\x1b[1\nm@a\x1b]8;;http://x\x1b\\y\n\xc2\x9b31m@\xc2\x85@\xe2\x80\xa8@",
        b"aid> echo user@host\r\naid> \x08 \x08@\x1b[K\r\naid> ok\n",
        "приглашение> строка @ посреди\n@начало\n".as_bytes(),
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect()
}

#[test]
fn guard_never_lets_a_line_start_with_at_sign() {
    // Куски разной длины: граница куска режет знаки UTF-8 и последовательности.
    for seed in guard_seeds() {
        for chunk in [1, 3, 7, 512] {
            let out = guarded(&seed, chunk);
            assert_eq!(forged_line(&out), None, "{seed:x?} кусками по {chunk}");
            assert_eq!(kernel_lines_lost(&out, seed.chunks(chunk).count()), None, "{seed:x?} кусками по {chunk}");
        }
    }
    aid_mutfuzz::run("fbcon-guard", &guard_seeds(), 4000, aid_mutfuzz::as_is, |data| {
        let chunk = data.first().map_or(1, |&b| 1 + usize::from(b % 64));
        let out = guarded(data, chunk);
        if let Some(why) = forged_line(&out) {
            panic!("{why}");
        }
        if let Some(why) = kernel_lines_lost(&out, data.chunks(chunk).count()) {
            panic!("{why}");
        }
    });
}

#[test]
fn reader_oracle_sees_what_an_unguarded_stream_forges() {
    // Оракул не слеп: без защиты каждый из путей проверки init подделал бы строку.
    for text in [
        "\n@a",
        "x\r@a",
        "x\u{b}@a",
        "\n \t\u{1b}[1m\u{200b}@a",
        "\u{1b}_t\u{7}y\u{1b}\\@a",
        "x\u{1b}]0;\n@a",
        "\u{1b}Ж@a",
        "\n\u{1b}Pq\u{7}\nx\u{1b}\\@a",
    ] {
        assert!(forged_line(text.as_bytes()).is_some(), "{text:?}");
    }
    // Latin-1: байт 0x85 — NEL, и неверный, и внутри верного знака (`Å` — C3 85).
    assert!(forged_line(b"x\x85@a").is_some());
    assert!(forged_line("xÅ@a".as_bytes()).is_some());
    assert_eq!(forged_line("x @a\n\\@b".as_bytes()), None);
}

#[test]
fn kernel_line_oracle_sees_a_glued_kernel_line() {
    // Строка ядра с новой строки — цела у всех читателей.
    assert_eq!(kernel_lines_lost(b"x\n[k]\n", 1), None);
    assert_eq!(kernel_lines_lost(b"x\x1b]0;\n\x1b\\\n[k]\n", 1), None);
    // Продолжила строку программы — строгий читатель её не узнаёт.
    assert!(kernel_lines_lost(b"x[k]\n", 1).is_some());
    // Пробелы перед ней срезают все, кроме строгого читателя: и он должен видеть строку ядра.
    assert!(kernel_lines_lost(b" \t[k]\n", 1).is_some());
    // Перевод строки внутри OSC, закрытой ST, без нового перевода строки: строгий читатель видит
    // строку, начатую ST, а вырезающий последовательности — склейку `x[k]`.
    assert!(kernel_lines_lost(b"x\x1b]0;\n\x1b\\[k]\n", 1).is_some());
    // Внутри незакрытой строки-последовательности строку ядра съедает читатель, ждущий ST.
    assert!(kernel_lines_lost(b"\x1b]0;x\x07\n[k]\n", 1).is_some());
}

/// Отрисовка вывода программы и ядра: ни паники, ни пикселя за экраном, состояние переживает
/// упаковку в слово.
#[test]
fn render_survives_mutated_text() {
    let seeds: Vec<Vec<u8>> = vec![
        "и\u{306}a\u{302}\u{301}ж\u{301}\u{323}\r\u{308}ё\u{1b}[0m\n".into(),
        "строка\nab\x08 \x08c\r\x1b[31mцвет\x1b[0m\x1b]0;t\x07\u{9b}1m\u{85}\t@aid:x\n".into(),
        "@aid:user name=x\n@ai\nтекст длиннее строки экрана в двенадцать знаков\n".into(),
        vec![0x1b, b'P', b'q', 0xff, 0xc0, b'\n', 0x18, b'@', 0x1b, b'\\', 0x08, 0x08, 0x08],
    ];
    aid_mutfuzz::run("fbcon-render", &seeds, 3000, aid_mutfuzz::as_is, |data| {
        let s = Screen { cols: 12, rows: 4 };
        let (w, h) = (s.cols * W, s.rows * H);
        let text = String::from_utf8_lossy(data);
        let mut put = |x: u32, y: u32, _on: bool| assert!(x < w && y < h, "пиксель ({x}, {y}) за экраном");
        let mut term = Term {
            quiet: data.first().is_some_and(|b| b & 1 != 0),
            ..Term::default()
        };
        for (i, piece) in text.split_inclusive(['\n', '\u{1b}']).enumerate() {
            if i % 2 == 0 {
                write(s, &mut term, piece, &mut put);
            } else {
                write_program(s, &mut term, piece, &mut put);
            }
            assert!(term.at.row < s.rows && term.at.col <= s.cols, "{:?}", term.at);
            assert_eq!(Term::from_bits(term.to_bits()), term, "упаковка состояния");
        }
    });
}
