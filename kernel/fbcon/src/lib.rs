// SPDX-License-Identifier: Apache-2.0
//! Текстовая консоль на кадровом буфере (ADR 046): журнал ядра виден на экране, даже если
//! нет ни адаптера UART, ни ОЗУ, пережившего перезагрузку (журнал на томе загрузки). Без
//! unsafe: пиксели пишет вызывающий (`put`), здесь — шрифт 8×16 и раскладка текста.
//! Экран кольцевой: дойдя до низа, вывод продолжается сверху; строка после курсора всегда
//! чистая (её чистит переход на новую строку, а начальные две — `start`) — видно, где конец.
//! Прокрутки нет: до MMU кадровый буфер — память Device, и сдвиг всего экрана стоил бы
//! миллионы обращений на строку. Область вывода — не больше 1920×1080 (левый верхний угол):
//! на экране 4K каждая строка иначе вдвое дороже, а читать мелкий текст на 4K и так трудно.
//!
//! Вывод разбирается как поток терминала (`vt`, ADR 059): BS — шаг назад (стирание знака
//! драйвером — «назад, пробел, назад»), управляющие последовательности (ESC, CSI, строки OSC и
//! прочие, C1) поглощаются, а не рисуются мусором. Состояние экрана между вызовами — `Term`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod font;
#[cfg(test)]
mod fuzz;
pub mod vt;

pub use vt::{Act, Guard, Vt};

/// Размер знака в пикселях.
pub const W: u32 = 8;
pub const H: u32 = 16;

/// Экран в знаках.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Screen {
    pub cols: u32,
    pub rows: u32,
}

/// Область вывода, пикселей.
const MAX_WIDTH: u32 = 1920;
const MAX_HEIGHT: u32 = 1080;

impl Screen {
    /// Экран по размеру кадрового буфера в пикселях; `None` — меньше трёх строк.
    pub fn new(width: u32, height: u32) -> Option<Screen> {
        let s = Screen {
            cols: width.min(MAX_WIDTH) / W,
            rows: height.min(MAX_HEIGHT) / H,
        };
        (s.cols > 0 && s.rows >= 3).then_some(s)
    }
}

/// Подготовить экран к выводу с начала: две первые строки очищаются (строка курсора и
/// следующая за ней), остальное — по мере вывода.
pub fn start(screen: Screen, put: &mut impl FnMut(u32, u32, bool)) -> Cursor {
    if screen.rows != 0 {
        clear_row(screen, 0, put);
        clear_row(screen, 1 % screen.rows, put);
    }
    Cursor::default()
}

/// Позиция следующего знака.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    pub col: u32,
    pub row: u32,
}

fn lookup(ch: char) -> Option<&'static [u8; 16]> {
    font::GLYPHS
        .binary_search_by_key(&(ch as u32), |g| g.0)
        .ok()
        .map(|i| &font::GLYPHS[i].1)
}

/// Глиф знака или «?» для отсутствующего знака.
pub fn glyph(ch: char) -> &'static [u8; 16] {
    lookup(ch).or_else(|| lookup('?')).unwrap_or(&[0; 16])
}

/// Глиф диакритики для наложения на предыдущую клетку.
pub fn mark(ch: char) -> Option<&'static [u8; 16]> {
    match ch as u32 {
        0x300..=0x36f | 0x483..=0x489 | 0x1ab0..=0x1aff | 0x1dc0..=0x1dff | 0x20d0..=0x20ff => {
            lookup(ch)
        }
        _ => None,
    }
}

/// Для предсоставленного знака шрифт уже учитывает высоту буквы
/// и место под акцент. Содержимое исходной строки сохраняется.
pub fn compose(base: char, accent: char) -> Option<char> {
    let b = u16::try_from(base as u32).ok()?;
    let a = u16::try_from(accent as u32).ok()?;
    let key = (u32::from(b) << 16) | u32::from(a);
    let i = font::COMPOSE.binary_search_by_key(&key, |p| p.0).ok()?;
    char::from_u32(u32::from(font::COMPOSE[i].1))
}

/// Состояние экрана между вызовами `write`: позиция, разбор последовательностей и фильтр
/// машинных строк.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Term {
    pub at: Cursor,
    pub vt: Vt,
    /// Не показывать машинные строки — начатые с `@aid:` (режим службы, В6 в ADR 059): они для
    /// aidctl и разбора журнала; в порт, журнал в ОЗУ и QR идут как прежде.
    pub quiet: bool,
    /// Где строка экрана в фильтре машинных строк.
    pub line: Line,
    /// Предыдущий видимый знак и источник. Ноль после движения курсора.
    previous: u16,
}

/// Начало машинной строки.
const MACHINE: [char; 5] = ['@', 'a', 'i', 'd', ':'];

/// Строка экрана для фильтра машинных строк (`Term::quiet`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Line {
    /// Начало строки: знаков ещё не было.
    #[default]
    Start,
    /// Совпало и придержано столько первых знаков `@aid:` (1–4): строка, возможно, машинная.
    Held(u8),
    /// Машинная строка — до перевода строки не рисуется.
    Hidden,
    /// Обычная строка.
    Shown,
}

impl Line {
    const fn to_bits(self) -> u8 {
        match self {
            Line::Start => 0,
            Line::Held(k) => k & 7,
            Line::Hidden => 8,
            Line::Shown => 9,
        }
    }

    const fn from_bits(bits: u8) -> Line {
        match bits {
            1..=4 => Line::Held(bits),
            8 => Line::Hidden,
            9 => Line::Shown,
            _ => Line::Start,
        }
    }
}

impl Term {
    /// Экран с позиции `at`, разбор — с обычного текста, машинные строки видны.
    pub const fn at(at: Cursor) -> Term {
        Term {
            at,
            vt: Vt::Ground,
            quiet: false,
            line: Line::Start,
            previous: 0,
        }
    }

    /// Слово для атомика (ядро держит состояние экрана в атомиках: до MMU блокировок нет):
    /// столбец — биты 0–15, строка — 16–31, разбор — 32–39, фильтр строки — 40–47, `quiet` —
    /// бит 48, предыдущая буква — 49–62, вывод программы — 63.
    pub const fn to_bits(self) -> u64 {
        (self.at.col as u64 & 0xffff)
            | (self.at.row as u64 & 0xffff) << 16
            | (self.vt.to_bits() as u64) << 32
            | (self.line.to_bits() as u64) << 40
            | (self.quiet as u64) << 48
            | (self.previous as u64) << 49
    }

    /// Обратно из `to_bits`; позицию вне экрана `write` сбрасывает сам.
    pub const fn from_bits(bits: u64) -> Term {
        Term {
            at: Cursor {
                col: (bits & 0xffff) as u32,
                row: (bits >> 16 & 0xffff) as u32,
            },
            vt: Vt::from_bits((bits >> 32) as u8),
            line: Line::from_bits((bits >> 40) as u8),
            quiet: bits >> 48 & 1 != 0,
            previous: (bits >> 49) as u16,
        }
    }
}

/// Вывести текст ядра `text` с позиции и в состоянии `term`; `put(x, y, on)` ставит пиксель.
/// Исполняются перевод строки, возврат каретки и BS (шаг назад, не дальше начала строки);
/// прочие управляющие знаки и последовательности пропускаются (`Vt`). При `quiet` строка,
/// начатая с `@aid:`, не рисуется вовсе, вместе со своим переводом строки.
pub fn write(screen: Screen, term: &mut Term, text: &str, put: &mut impl FnMut(u32, u32, bool)) {
    render(screen, term, text, false, put);
}

/// Вывести текст программы (вывод драйвера консоли, `CONSOLE_WRITE`): как `write`, но `@` в
/// первом столбце строки экрана — после переноса, BS или CR — рисуется `\@`. Строку `@aid:`
/// на экране пишет только ядро (Н1, ADR 059).
pub fn write_program(
    screen: Screen,
    term: &mut Term,
    text: &str,
    put: &mut impl FnMut(u32, u32, bool),
) {
    render(screen, term, text, true, put);
}

fn render(
    screen: Screen,
    term: &mut Term,
    text: &str,
    program: bool,
    put: &mut impl FnMut(u32, u32, bool),
) {
    if screen.rows == 0 || screen.cols == 0 {
        return;
    }
    if term.at.row >= screen.rows || term.at.col > screen.cols {
        term.at = Cursor::default();
        term.previous = 0;
    }
    for ch in text.chars() {
        match term.vt.step(ch) {
            Act::Print => {
                if let Some(bits) = mark(ch) {
                    if term.quiet && matches!(term.line, Line::Hidden | Line::Start | Line::Held(_))
                    {
                        continue;
                    }
                    accent(term, program, ch, bits, put);
                    continue;
                }
                if program && ch == '@' && (term.at.col == 0 || term.at.col >= screen.cols) {
                    show(screen, term, '\\', put);
                }
                show(screen, term, ch, put);
                term.previous = if !term.quiet || term.line == Line::Shown {
                    source(program)
                        | u16::try_from(ch as u32)
                            .ok()
                            .filter(|&v| v < SOURCE)
                            .unwrap_or(OVERLAY)
                } else {
                    0
                };
            }
            // Скрытая строка исчезает целиком — и её управляющие знаки, и перевод строки.
            Act::Exec if term.line == Line::Hidden => {
                if ch == '\n' {
                    term.line = Line::Start;
                }
            }
            Act::Exec => {
                term.previous = 0;
                if let Line::Held(k) = term.line {
                    unhold(screen, &mut term.at, usize::from(k), put);
                    term.line = Line::Shown;
                }
                match ch {
                    '\n' => {
                        term.at = next_line(screen, term.at, put);
                        term.line = Line::Start;
                    }
                    '\r' => term.at.col = 0,
                    // После знака в последнем столбце курсор стоит за краем: шаг назад — на него.
                    '\u{8}' => term.at.col = term.at.col.saturating_sub(1),
                    _ => {}
                }
            }
            Act::Absorb => {}
        }
    }
}

const SOURCE: u16 = 1 << 14;
/// После наложения следующая отметка только добавляет пиксели.
const OVERLAY: u16 = SOURCE - 1;

const fn source(program: bool) -> u16 {
    if program { SOURCE } else { 0 }
}

fn accent(
    term: &mut Term,
    program: bool,
    ch: char,
    bits: &[u8; 16],
    put: &mut impl FnMut(u32, u32, bool),
) {
    if term.at.col == 0 || term.previous == 0 || term.previous & SOURCE != source(program) {
        return;
    }
    let pos = Cursor {
        col: term.at.col - 1,
        row: term.at.row,
    };
    let base = term.previous & !SOURCE;
    if base != OVERLAY
        && let Some(c) = char::from_u32(u32::from(base)).and_then(|b| compose(b, ch))
    {
        draw(pos, glyph(c), put);
        term.previous = source(program) | c as u16;
    } else {
        // Ранний вывод не читает видеопамять. Закрашиваем только
        // точки самого акцента, сохраняя исходную букву и другие знаки.
        draw(pos, bits, &mut |x, y, on| {
            if on {
                put(x, y, true)
            }
        });
        term.previous = source(program) | OVERLAY;
    }
}

/// Видимый знак — через фильтр машинных строк (`Term::quiet`).
fn show(screen: Screen, term: &mut Term, ch: char, put: &mut impl FnMut(u32, u32, bool)) {
    if !term.quiet {
        print(screen, &mut term.at, ch, put);
        return;
    }
    match term.line {
        Line::Hidden => {}
        Line::Shown => print(screen, &mut term.at, ch, put),
        Line::Start | Line::Held(_) => {
            let k = match term.line {
                Line::Held(k) => usize::from(k),
                _ => 0,
            };
            term.line = if MACHINE.get(k) != Some(&ch) {
                unhold(screen, &mut term.at, k, put);
                print(screen, &mut term.at, ch, put);
                Line::Shown
            } else if k + 1 == MACHINE.len() {
                Line::Hidden
            } else {
                Line::Held(k as u8 + 1)
            };
        }
    }
}

/// Нарисовать знак в позиции `at` и сдвинуть её (за краем — перенос на новую строку).
fn print(screen: Screen, at: &mut Cursor, ch: char, put: &mut impl FnMut(u32, u32, bool)) {
    if at.col >= screen.cols {
        *at = next_line(screen, *at, put);
    }
    draw(*at, glyph(ch), put);
    at.col += 1;
}

/// Строка оказалась не машинной: нарисовать придержанные `k` знаков `@aid:`.
fn unhold(screen: Screen, at: &mut Cursor, k: usize, put: &mut impl FnMut(u32, u32, bool)) {
    for &ch in &MACHINE[..k.min(MACHINE.len())] {
        print(screen, at, ch, put);
    }
}

/// Новая строка уже чистая (строка после курсора); очищается следующая за ней.
fn next_line(screen: Screen, at: Cursor, put: &mut impl FnMut(u32, u32, bool)) -> Cursor {
    let row = (at.row + 1) % screen.rows;
    clear_row(screen, (row + 1) % screen.rows, put);
    Cursor { col: 0, row }
}

fn clear_row(screen: Screen, row: u32, put: &mut impl FnMut(u32, u32, bool)) {
    for y in row * H..(row + 1) * H {
        for x in 0..screen.cols * W {
            put(x, y, false);
        }
    }
}

fn draw(at: Cursor, glyph: &[u8; 16], put: &mut impl FnMut(u32, u32, bool)) {
    for (dy, bits) in (0u32..).zip(glyph) {
        for dx in 0..W {
            put(at.col * W + dx, at.row * H + dy, bits & (0x80 >> dx) != 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Экран в памяти: пиксели построчно.
    struct Fb {
        w: u32,
        px: Vec<bool>,
    }

    impl Fb {
        fn new(screen: Screen) -> Fb {
            Fb {
                w: screen.cols * W,
                px: vec![true; (screen.cols * W * screen.rows * H) as usize],
            }
        }

        fn cell(&self, at: Cursor) -> [u8; 16] {
            let mut g = [0u8; 16];
            for (dy, row) in (0u32..).zip(g.iter_mut()) {
                for dx in 0..W {
                    let i = ((at.row * H + dy) * self.w + at.col * W + dx) as usize;
                    if self.px[i] {
                        *row |= 0x80 >> dx;
                    }
                }
            }
            g
        }
    }

    fn run(fb: &mut Fb, screen: Screen, term: &mut Term, text: &str) {
        let w = fb.w;
        write(screen, term, text, &mut |x, y, on| {
            // Довод SAFETY в консоли ядра: пиксели — только внутри экрана.
            assert!(x < w && y < screen.rows * H);
            fb.px[(y * w + x) as usize] = on;
        })
    }

    /// Вывести с позиции `at` в обычном состоянии разбора; ответ — новая позиция.
    fn run_at(fb: &mut Fb, screen: Screen, at: Cursor, text: &str) -> Cursor {
        let mut term = Term::at(at);
        run(fb, screen, &mut term, text);
        term.at
    }

    /// Знаки строки `row` экрана: клетки, сверенные с глифами `expect` (пробел — пустая).
    fn row_is(fb: &Fb, row: u32, expect: &str) {
        for (col, ch) in (0u32..).zip(expect.chars()) {
            assert_eq!(&fb.cell(Cursor { col, row }), glyph(ch), "строка {row}, столбец {col}");
        }
    }

    #[test]
    fn combining_at_wrap_and_between_writes() {
        let screen = Screen { cols: 4, rows: 3 };
        let mut fb = Fb::new(screen);
        let mut term = Term::default();
        run(&mut fb, screen, &mut term, "и\u{306}е\u{308}e\u{301}a");
        let mut term = Term::from_bits(term.to_bits());
        run(&mut fb, screen, &mut term, "\u{302}\u{301}");
        assert_eq!(term.at, Cursor { col: 4, row: 0 });
        row_is(&fb, 0, "йёéấ");
        run(&mut fb, screen, &mut term, "X");
        assert_eq!(term.at, Cursor { col: 1, row: 1 });
        let mut altered = false;
        write_program(screen, &mut term, "\u{301}", &mut |_, _, _| altered = true);
        assert!(!altered);
        run(&mut fb, screen, &mut term, "\r\u{301}");
        row_is(&fb, 1, "X");
        run(&mut fb, screen, &mut term, "ж\u{301}\u{323}");
        let mut composite = *glyph('ж');
        for mark in ['\u{301}', '\u{323}'] {
            for (dst, m) in composite.iter_mut().zip(glyph(mark)) {
                *dst |= *m;
            }
        }
        assert_eq!(fb.cell(Cursor { col: 0, row: 1 }), composite);
    }

    #[test]
    fn composition_table_has_valid_distinct_ordered_keys() {
        assert!(font::COMPOSE.windows(2).all(|p| p[0].0 < p[1].0));
        assert!(font::GLYPHS.windows(2).all(|p| p[0].0 < p[1].0));
        for &(key, out) in &font::COMPOSE {
            let base = char::from_u32(key >> 16).unwrap();
            let accent = char::from_u32(key & 0xffff).unwrap();
            let want = char::from_u32(out.into()).unwrap();
            assert!(out < OVERLAY && lookup(base).is_some() && lookup(want).is_some());
            assert!(mark(accent).is_some());
            assert_eq!(compose(base, accent), Some(want));
        }
        assert_eq!(compose('😀', '\u{301}'), None);
    }

    #[test]
    fn latin_and_cyrillic_glyphs_are_drawn() {
        let s = Screen { cols: 4, rows: 3 };
        let mut fb = Fb::new(s);
        let at = run_at(&mut fb, s, Cursor::default(), "AЖ");
        assert_eq!(at, Cursor { col: 2, row: 0 });
        assert_eq!(&fb.cell(Cursor { col: 0, row: 0 }), glyph('A'));
        assert_eq!(&fb.cell(Cursor { col: 1, row: 0 }), glyph('Ж'));
        assert_ne!(glyph('Ж'), glyph('?'), "кириллица есть в шрифте");
        assert_eq!(glyph('漢'), glyph('?'), "нет в шрифте — «?»");
        // Двоичный поиск требует отсортированных кодов без повторов.
        assert!(font::GLYPHS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn lines_wrap_and_screen_rings_with_cleared_rows() {
        let s = Screen { cols: 2, rows: 3 };
        let mut fb = Fb::new(s);
        let w = fb.w;
        let at = start(s, &mut |x, y, on| fb.px[(y * w + x) as usize] = on);
        // Длинная строка переносится, перевод строки на последней строке — наверх.
        let at = run_at(&mut fb, s, at, "abc\nd\n");
        assert_eq!(at, Cursor { col: 0, row: 0 });
        // Строка, куда пришёл курсор, и следующая за ней — очищены.
        assert_eq!(fb.cell(Cursor { col: 0, row: 0 }), [0; 16]);
        assert_eq!(fb.cell(Cursor { col: 0, row: 1 }), [0; 16]);
        assert_eq!(&fb.cell(Cursor { col: 0, row: 2 }), glyph('d'));
        // Управляющие знаки пропускаются, позиция за пределами экрана — сброс.
        let at = run_at(&mut fb, s, Cursor { col: 9, row: 9 }, "\u{7}x");
        assert_eq!(at, Cursor { col: 1, row: 0 });
    }

    #[test]
    fn backspace_steps_back_and_erase_leaves_blank_cell() {
        // Стирание знака на терминале: назад, пробел, назад.
        let s = Screen { cols: 4, rows: 3 };
        let mut fb = Fb::new(s);
        let at = run_at(&mut fb, s, Cursor::default(), "ab\x08 \x08");
        assert_eq!(at, Cursor { col: 1, row: 0 });
        assert_eq!(&fb.cell(Cursor { col: 0, row: 0 }), glyph('a'));
        assert_eq!(fb.cell(Cursor { col: 1, row: 0 }), [0; 16], "клетка стёрта");
        // В начале строки шаг назад никуда не ведёт; за краем — на последний столбец.
        assert_eq!(run_at(&mut fb, s, Cursor::default(), "\x08z"), Cursor { col: 1, row: 0 });
        row_is(&fb, 0, "z");
        let at = run_at(&mut fb, s, Cursor { col: 4, row: 1 }, "\x08q");
        assert_eq!(at, Cursor { col: 4, row: 1 });
        assert_eq!(&fb.cell(Cursor { col: 3, row: 1 }), glyph('q'));
    }

    #[test]
    fn escape_sequences_are_not_drawn() {
        let s = Screen { cols: 8, rows: 3 };
        let mut fb = Fb::new(s);
        let at = run_at(&mut fb, s, Cursor::default(), "x\x1b[31my");
        assert_eq!(at, Cursor { col: 2, row: 0 });
        assert_eq!(&fb.cell(Cursor { col: 1, row: 0 }), glyph('y'));
        // Двузначная (ESC x), с промежуточным (ESC ( B), SS3 со знаком (ESC O P).
        let at = run_at(&mut fb, s, Cursor::default(), "a\x1bxb\x1b(Bc\x1bOPd");
        assert_eq!(at, Cursor { col: 4, row: 0 });
        row_is(&fb, 0, "abcd");
        // DEL не рисуется; не-ASCII посреди CSI обрывает её и рисуется.
        let at = run_at(&mut fb, s, Cursor::default(), "a\x7fb\x1b[1Жz");
        assert_eq!(at, Cursor { col: 4, row: 0 });
        row_is(&fb, 0, "abЖz");
    }

    #[test]
    fn strings_osc_dcs_apc_are_absorbed_to_bel_or_st() {
        let s = Screen { cols: 8, rows: 3 };
        let mut fb = Fb::new(s);
        // Заголовок окна (OSC … BEL), гиперссылка (OSC … ST), DCS и APC до ST.
        let text = "a\x1b]0;title\x07b\x1b]8;;http://x\x1b\\c\x1bPq#0\x1b\\d\x1b_x\x1b\\e";
        assert_eq!(run_at(&mut fb, s, Cursor::default(), text), Cursor { col: 5, row: 0 });
        row_is(&fb, 0, "abcde");
        // Управляющие байты внутри строки — её содержимое, не исполняются.
        let at = run_at(&mut fb, s, Cursor::default(), "\x1b]2;a\nb\x07z");
        assert_eq!(at, Cursor { col: 1, row: 0 });
        row_is(&fb, 0, "z");
    }

    #[test]
    fn c1_controls_as_chars_are_sequences_too() {
        let s = Screen { cols: 8, rows: 3 };
        let mut fb = Fb::new(s);
        // U+009B — CSI, U+009D … U+009C — OSC до ST, U+0085 (NEL) не рисуется.
        let at = run_at(&mut fb, s, Cursor::default(), "x\u{9b}31my\u{9d}t\u{9c}z\u{85}w");
        assert_eq!(at, Cursor { col: 4, row: 0 });
        row_is(&fb, 0, "xyzw");
    }

    #[test]
    fn can_aborts_and_controls_inside_csi_are_executed() {
        let s = Screen { cols: 8, rows: 3 };
        let mut fb = Fb::new(s);
        // CAN обрывает незаконченную строку OSC — дальше обычный текст.
        let at = run_at(&mut fb, s, Cursor::default(), "\x1b]0;t\x18z");
        assert_eq!(at, Cursor { col: 1, row: 0 });
        row_is(&fb, 0, "z");
        // Перевод строки внутри CSI исполняется, завершающий байт поглощается.
        let at = run_at(&mut fb, s, Cursor::default(), "a\x1b[1\nmb");
        assert_eq!(at, Cursor { col: 1, row: 1 });
        row_is(&fb, 1, "b");
    }

    #[test]
    fn sequence_split_between_writes_is_absorbed() {
        let s = Screen { cols: 8, rows: 3 };
        let mut fb = Fb::new(s);
        let mut term = Term::default();
        run(&mut fb, s, &mut term, "x\x1b[3");
        assert_eq!(term.vt, Vt::Csi);
        run(&mut fb, s, &mut term, "1my");
        assert_eq!(term.at, Cursor { col: 2, row: 0 });
        row_is(&fb, 0, "xy");
        // Состояние переживает упаковку в слово (ядро держит его в атомике).
        let deep = Term {
            at: Cursor { col: 239, row: 66 },
            vt: Vt::Str,
            ..Term::default()
        };
        let mut packed = Term::from_bits(deep.to_bits());
        assert_eq!(packed, deep);
        assert_eq!(Term::from_bits(0), Term::default(), "нулевое слово — начало экрана");
        packed.vt = Vt::from_bits(0xff);
        assert_eq!(packed.vt, Vt::Ground, "неизвестное состояние разбора — обычный текст");
    }

    #[test]
    fn machine_lines_are_hidden_on_quiet_screen() {
        // Режим службы (В6): строки `@aid:` — для aidctl и разбора QR, человеку на экране — нет.
        let s = Screen { cols: 8, rows: 4 };
        let mut fb = Fb::new(s);
        let mut term = Term {
            quiet: true,
            ..Term::default()
        };
        run(&mut fb, s, &mut term, "@aid:x y\nok\n@aid:z\n");
        assert_eq!(term.at, Cursor { col: 0, row: 1 }, "скрытые строки не двигают курсор");
        row_is(&fb, 0, "ok");
        // Строка ядра приходит кусками (`write_str` по аргументам формата).
        for piece in ["@ai", "d:user name=", "x", "\nAB\n"] {
            run(&mut fb, s, &mut term, piece);
        }
        assert_eq!(term.at, Cursor { col: 0, row: 2 });
        row_is(&fb, 1, "AB");
        // Начало совпало, но строка не машинная — придержанное выходит целиком.
        run(&mut fb, s, &mut term, "@aix\n@\n");
        row_is(&fb, 2, "@aix");
        row_is(&fb, 3, "@");
    }

    #[test]
    fn machine_lines_are_shown_unless_quiet_and_only_at_line_start() {
        let s = Screen { cols: 12, rows: 3 };
        let mut fb = Fb::new(s);
        let mut term = Term::default();
        run(&mut fb, s, &mut term, "@aid:x\n");
        row_is(&fb, 0, "@aid:x");
        term.quiet = true;
        run(&mut fb, s, &mut term, "x @aid:y\n");
        row_is(&fb, 1, "x @aid:y");
        // Флаг и состояние строки переживают упаковку.
        run(&mut fb, s, &mut term, "@ai");
        let packed = Term::from_bits(term.to_bits());
        assert_eq!(packed, term);
        assert!(packed.quiet);
    }

    #[test]
    fn program_at_sign_never_lands_in_first_column() {
        // Текст программы (вывод драйвера консоли): `@` в первом столбце строки экрана — после
        // переноса, BS или CR — рисуется `\@`: строку `@aid:` на экране пишет только ядро.
        let s = Screen { cols: 4, rows: 4 };
        let mut fb = Fb::new(s);
        let mut term = Term::default();
        let w = fb.w;
        let mut put = |x: u32, y: u32, on: bool| fb.px[(y * w + x) as usize] = on;
        write_program(s, &mut term, "abcd@", &mut put);
        write_program(s, &mut term, "\nx\x08@\n", &mut put);
        write_program(s, &mut term, "yz\r@", &mut put);
        row_is(&fb, 1, "\\@");
        row_is(&fb, 2, "\\@");
        row_is(&fb, 3, "\\@");
        // Посреди строки — как есть; текст ядра — как есть и в первом столбце.
        let mut fb = Fb::new(s);
        let mut term = Term::default();
        let w = fb.w;
        let mut put = |x: u32, y: u32, on: bool| fb.px[(y * w + x) as usize] = on;
        write_program(s, &mut term, "a@\n", &mut put);
        write(s, &mut term, "@aid\n", &mut put);
        row_is(&fb, 0, "a@");
        row_is(&fb, 1, "@aid");
    }

    #[test]
    fn tiny_framebuffer_is_refused() {
        assert_eq!(Screen::new(1920, 1080), Some(Screen { cols: 240, rows: 67 }));
        // 4K — та же область 1920×1080.
        assert_eq!(Screen::new(3840, 2160), Some(Screen { cols: 240, rows: 67 }));
        // Нулевой экран не паникует.
        let z = Screen { cols: 0, rows: 0 };
        let mut term = Term::default();
        write(z, &mut term, "x\n", &mut |_, _, _| {});
        assert_eq!(term, Term::default());
        assert_eq!(Screen::new(7, 100), None);
        assert_eq!(Screen::new(100, 40), None);
    }
}
