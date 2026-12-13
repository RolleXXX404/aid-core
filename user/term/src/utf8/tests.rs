// SPDX-License-Identifier: Apache-2.0
use super::*;

fn steps(bytes: &[u8]) -> Vec<Step> {
    let mut u = Utf8::new();
    let mut v = Vec::new();
    for &b in bytes {
        u.feed(b, |s| v.push(s));
    }
    v
}

#[test]
fn width_table_is_sorted() {
    for w in WIDTHS.windows(2) {
        assert!(w[0].1 < w[1].0, "{:x?} и {:x?} пересекаются или не по порядку", w[0], w[1]);
    }
    for &(lo, hi, wd) in WIDTHS {
        assert!(lo <= hi && wd != 1 && wd <= 2, "{lo:x}–{hi:x}: {wd}");
    }
}

#[test]
fn widths_of_common_chars() {
    let cases = [
        ('a', 1),
        ('@', 1),
        ('ж', 1),
        ('\u{a0}', 1),
        ('中', 2),
        ('한', 2),
        ('\u{3000}', 2),
        ('\u{303f}', 1),
        ('\u{ff21}', 2),
        ('\u{ff61}', 1),
        ('😀', 2),
        ('\u{1f321}', 1),
        ('\u{20000}', 2),
        ('\u{301}', 0),
        ('\u{483}', 0),
        ('\u{200b}', 0),
        ('\u{200d}', 0),
        ('\u{fe0f}', 0),
        ('\u{feff}', 0),
        ('\u{e0001}', 0),
    ];
    for (c, w) in cases {
        assert_eq!(width(c), w, "{c:?} U+{:04X}", c as u32);
    }
}

#[test]
fn assembler_takes_valid_chars_whole() {
    for s in [
        "\u{7f}",
        "\u{80}",
        "\u{7ff}",
        "\u{800}",
        "\u{d7ff}",
        "\u{e000}",
        "\u{ffff}",
        "\u{10000}",
        "\u{10ffff}",
        "ж",
        "😀",
    ] {
        let v = steps(s.as_bytes());
        let (last, head) = v.split_last().expect("итог есть");
        assert_eq!(*last, Step::Char(s.chars().next().expect("знак")), "{s:?}");
        assert!(head.iter().all(|x| *x == Step::Pending), "{s:?}: {v:?}");
    }
}

#[test]
fn assembler_rejects_table_3_7_and_restarts_on_breaking_byte() {
    use Step::{Char, Invalid, Pending};
    let cases: [(&[u8], &[Step]); 8] = [
        (b"\x80", &[Invalid]),
        (b"\xc0\x80", &[Invalid, Invalid]),
        (b"\xe0\x80", &[Pending, Invalid, Invalid]),
        (b"\xed\xa0\x80", &[Pending, Invalid, Invalid, Invalid]),
        (b"\xf4\x90", &[Pending, Invalid, Invalid]),
        (b"\xf5", &[Invalid]),
        (b"\xd0a", &[Pending, Invalid, Char('a')]),
        (b"\xe2\x82\xd0\xb6", &[Pending, Pending, Invalid, Pending, Char('ж')]),
    ];
    for (bytes, want) in cases {
        assert_eq!(steps(bytes), want, "{bytes:x?}");
    }
}

#[test]
fn reset_drops_a_started_char() {
    let mut u = Utf8::new();
    u.feed(0xd0, |_| {});
    assert!(u.pending());
    u.reset();
    assert!(!u.pending());
    let mut got = Vec::new();
    u.feed(b'a', |s| got.push(s));
    assert_eq!(got, [Step::Char('a')]);
}
