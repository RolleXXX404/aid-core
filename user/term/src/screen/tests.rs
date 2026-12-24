// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::oracle::{Messages, Oracle, units};
use aid_abi::framebuffer::{FILL_MAX, PRESENT_MAX};

struct Target {
    w: usize,
    h: usize,
    writes: usize,
    buffer: Vec<u32>,
    fail: bool,
}

impl Target {
    fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            writes: 0,
            buffer: vec![0; w * h],
            fail: false,
        }
    }
    fn check(&mut self, x: usize, y: usize, w: usize, h: usize) {
        assert!(w > 0 && h > 0 && x + w <= self.w && y + h <= self.h);
        self.writes += 1;
    }
}

impl Display for Target {
    fn present(&mut self, x: usize, y: usize, w: usize, h: usize, pixels: &[u32]) -> bool {
        self.check(x, y, w, h);
        assert!(w * h <= PRESENT_MAX && pixels.len() == w * h);
        for (dy, src) in pixels.chunks_exact(w).enumerate() {
            let at = x + (y + dy) * self.w;
            self.buffer[at..at + w].copy_from_slice(src);
        }
        !self.fail
    }
    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) -> bool {
        self.check(x, y, w, h);
        assert!(w * h <= FILL_MAX);
        for dy in 0..h {
            let at = x + (y + dy) * self.w;
            self.buffer[at..at + w].fill(color);
        }
        !self.fail
    }
}

impl Grid<'_> {
    fn row(&self, y: usize) -> String {
        let start = self.offset(y);
        self.cells[start..start + self.cols]
            .iter()
            .map(|c| if c.ch == '\0' { ' ' } else { c.ch })
            .collect()
    }
}

#[test]
fn composition_preserves_cursor_style_and_scroll() {
    let mut store = vec![Cell::EMPTY; 12];
    let mut g = Grid::new(32, 48, &mut store, false).unwrap();
    assert_eq!(g.output("\u{301}и\u{306}е\u{308}e\u{301}a".as_bytes()), 0);
    let mut target = Target::new(32, 48);
    assert!(g.flush(&mut target));
    assert_eq!(g.output("\u{302}\u{301}".as_bytes()), 0);
    assert_eq!(g.row(0), "иеea");
    assert_eq!(
        g.cells[..4].iter().map(Cell::displayed).collect::<String>(),
        "йёéấ"
    );
    assert_eq!((g.x, g.y, g.wrap), (3, 0, true));
    assert!(g.flush(&mut target));
    assert_eq!(g.output("ж\u{301}\u{323}".as_bytes()), 0);
    let cell = g.cells[g.offset(1)];
    for (i, &byte) in cell.accents.iter().enumerate() {
        assert_eq!(
            byte,
            aid_fbcon::glyph('\u{301}')[i] | aid_fbcon::glyph('\u{323}')[i]
        );
    }
    assert_eq!(g.output(b"\r\n"), 0);
    assert!(g.cells[g.offset(0)] == cell);
    g.output("\u{308}\u{1b}[1;1Hи".as_bytes());
    assert_eq!(g.cells[g.offset(0)].accents, [0; 16]);
    let style = g.cells[g.offset(0)].style;
    g.output("\u{1b}[31m\u{306}".as_bytes());
    assert_eq!(g.cells[g.offset(0)].ch, 'и');
    assert_eq!(g.cells[g.offset(0)].displayed(), 'й');
    assert!(g.cells[g.offset(0)].style == style);
    g.output("\r\u{301}".as_bytes());
    assert_eq!(g.cells[g.offset(0)].displayed(), 'й');
}

#[test]
fn dimensions_scroll_and_private_status() {
    let mut store = vec![Cell::EMPTY; CELLS];
    assert!(Grid::new(15, 48, &mut store, true).is_none());
    assert!(Grid::new(16, 47, &mut store, true).is_none());
    assert!(Grid::new(40, 48, &mut store[..14], true).is_none());
    let mut large = Grid::new(u32::MAX, u32::MAX, &mut store, true).unwrap();
    assert_eq!((large.info().cols, large.info().rows), (240, 66));
    large.status(&Switch::default());
    let status = large.row(large.rows);
    assert!(status.contains("Оболочка") && status.contains("Журнал") && status.ends_with("EN"));
    let mut target = Target::new(1920, 1080);
    assert!(large.flush(&mut target));
    let mut g = Grid::new(40, 48, &mut store, true).unwrap();
    g.status(&Switch::default());
    let status = g.row(2);
    assert_eq!(g.output("язык中Z\r\nещё".as_bytes()), 0);
    assert_eq!(g.row(0), "中 Z  ");
    assert_eq!(g.row(1), "ещё  ");
    assert_eq!(g.output(b"\x1b[9999;9999H!\x1b[2J\x1b[H"), 0);
    assert_eq!(g.row(0), "     ");
    assert_eq!(g.row(1), "     ");
    assert_eq!(g.row(2), status);
}

#[test]
fn canonical_stream_matches_independent_terminal() {
    let mut store = vec![Cell::EMPTY; 40 * 20];
    let mut g = Grid::new(320, 320, &mut store, true).unwrap();
    let mut t = ansi::Term::new(true, false, 40);
    let mut stream = ansi::Stream::new();
    let mut out = Messages::new(512);
    let mut expected = Oracle::new(true, 40);
    for chunk in [
        "строка 中e\u{301}\tдо конца\n@проверка",
        "\x1b[2;2H\x1b[1;4;7;38;5;185;48;2;1;2;3mцвет\x1b[m",
        "\x1b[?25l\x1b[4D\x1b[Kодин\rдва\x1b[2B\ny",
        "\x1b[1J\x1b[2A\x1b[36G12345x\x1b[?25h",
        "\x1b[2J\x1b[H\x1b[9999Cя\x1b[1Gзнак",
    ] {
        stream.begin(&mut t, &mut out);
        stream.feed(&mut t, chunk.as_bytes(), &mut out);
        stream.end(&mut t, &mut out);
        t.end_chunk(&mut out);
        for m in out.take() {
            assert_eq!(g.output(&m), 0);
            for u in units(&m).unwrap() {
                expected.unit(u).unwrap();
            }
            assert_eq!(
                (g.x, g.y, g.wrap, g.visible),
                (
                    usize::from(expected.col),
                    expected.row,
                    expected.wrap,
                    !expected.hidden
                )
            );
            for y in 0..g.rows {
                let mut row = expected.rows.get(y).cloned().unwrap_or_default();
                row.resize(g.cols, ' ');
                assert_eq!(
                    g.row(y),
                    row.into_iter().collect::<String>().replace('\0', " ")
                );
            }
        }
    }
}

#[test]
fn changed_tiles_cursor_and_retry() {
    let mut c = [Cell::EMPTY; 80];
    let mut g = Grid::new(160, 64, &mut c, true).unwrap();
    let mut d = Target::new(160, 64);
    assert!(g.flush(&mut d));
    let n = d.writes;
    assert!(g.flush(&mut d));
    assert_eq!(d.writes, n);
    assert_eq!(g.output(b"\x1b[?25l\x1b[38;2;11;12;13;48;5;196;4mQ"), 0);
    d.fail = true;
    assert!(!g.flush(&mut d));
    d.fail = false;
    assert!(g.flush(&mut d));
    assert_eq!(d.writes, n + 2);
    for (dy, &bits) in aid_fbcon::glyph('Q').iter().enumerate() {
        for x in 0..8 {
            let ink = bits & (0x80 >> x) != 0 || dy == 14;
            assert_eq!(
                d.buffer[dy * d.w + x],
                if ink { 0x0b0c0d } else { 0xff0000 }
            );
        }
    }
    assert_eq!(g.output(b"\x1b[7m\x1b[K\x1b[?25h"), 0);
    assert!(g.flush(&mut d));
    assert_eq!(d.buffer[8], 0xff0000);
    assert_ne!(d.buffer[15 * d.w + 8], 0xff0000);
    assert_eq!(g.output(b"\x1b[2G\x1b[?25l"), 0);
    assert!(g.flush(&mut d));
    assert_eq!(d.buffer[15 * d.w + 8], 0xff0000);
}

#[test]
fn journal_cannot_execute_commands_or_feed_the_hidden_shell() {
    let mut c = [Cell::EMPTY; 80];
    let mut g = Grid::new(160, 64, &mut c, false).unwrap();
    let mut state = Switch::default();
    let f = |i| Key {
        code: key::F1 + i,
        mods: key::ALT,
        ch: 0,
    };
    let letter = Key {
        code: key::CHAR,
        mods: 0,
        ch: 'a' as u32,
    };
    assert!(state.forward(letter));
    assert!(!state.forward(f(1)) && state.journal);
    assert!(!state.forward(letter));
    assert!(
        !state.forward(Key {
            code: key::CHAR,
            mods: key::CTRL,
            ch: 32
        }) && state.russian
    );
    g.log(0, b"@aid:fake", false);
    g.log(1, b"machine", false);
    g.log(0, b"test\x1b[2J\r", true);
    g.log(0, b"text", false);
    assert_eq!(g.row(0).trim(), "test[2Jtext");
    assert_eq!(g.y, 1);
    g.status(&state);
    assert!(g.row(g.rows).ends_with("RU"));
    assert!(!state.forward(f(0)) && !state.journal);
    assert!(state.forward(letter));
}

#[test]
fn mutated_screen_output_stays_in_the_text_area() {
    let seeds: Vec<_> = [
        "абв中г\u{301}д\r\nZ\t!\x08",
        "\x1b[9999;9999Hx\x1b[9999G?",
        "\x1b[1;4;7;38;2;255;0;128;48;5;255mЯ\x1b[?25l\x1b[m",
        "\x1b[2J\x1b[1K\x1b[A\x1b[B\x1b[9C\x1b[2D",
        "abcd\x1b[9;9fYX\x1b[65537C.\x1b[99999J\x1b[?25h",
        "\x1b[3m\x1b[1;2;3;4;5;6;7;8;9;0;0;0;0;0;0;0;0H",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    aid_mutfuzz::run("term-screen", &seeds, 8000, aid_mutfuzz::as_is, |b| {
        let mut c = [Cell::EMPTY; 32];
        let mut d = Target::new(64, 64);
        let cols = 2 + usize::from(b.first().copied().unwrap_or(0) % 7);
        let mut g = Grid::new(cols as u32 * 8, 64, &mut c, true).unwrap();
        g.status(&Switch::default());
        let status = g.row(g.rows);
        let mut rest = b;
        let mut params = [0; ansi::PARAMS_MAX];
        while !rest.is_empty() {
            let (n, unit) = ansi::decode(rest, &mut params);
            assert!((1..=rest.len()).contains(&n));
            match unit {
                Some(Unit::Column(v)) => assert!(v < 9999),
                Some(Unit::Move(_, v)) => assert!((1..=9999).contains(&v)),
                Some(Unit::Position(y, x)) => {
                    assert!((1..=9999).contains(&x) && (1..=9999).contains(&y))
                }
                Some(Unit::Sgr(p)) => assert!(p.len() <= 16 && p.iter().all(|&v| v <= 9999)),
                _ => {}
            }
            rest = &rest[n..];
        }
        g.output(b);
        assert!(g.x < cols && g.y < 3 && g.top < 3 && (!g.wrap || g.x + 1 == cols));
        assert_eq!(g.row(3), status);
        assert!(g.flush(&mut d));
    });
}
