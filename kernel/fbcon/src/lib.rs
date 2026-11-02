//! Текстовая консоль на кадровом буфере (ADR 046): журнал ядра виден на экране, даже если
//! нет ни адаптера UART, ни ОЗУ, пережившего перезагрузку (журнал на томе загрузки). Без
//! unsafe: пиксели пишет вызывающий (`put`), здесь — шрифт 8×16 и раскладка текста.
//! Экран кольцевой: дойдя до низа, вывод продолжается сверху; строка после курсора всегда
//! чистая (её чистит переход на новую строку, а начальные две — `start`) — видно, где конец.
//! Прокрутки нет: до MMU кадровый буфер — память Device, и сдвиг всего экрана стоил бы
//! миллионы обращений на строку. Область вывода — не больше 1920×1080 (левый верхний угол):
//! на экране 4K каждая строка иначе вдвое дороже, а читать мелкий текст на 4K и так трудно.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod font;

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

/// Глиф знака; нет в шрифте — глиф «?».
pub fn glyph(ch: char) -> &'static [u8; 16] {
    let find = |c: u32| {
        font::GLYPHS
            .binary_search_by_key(&c, |g| g.0)
            .ok()
            .map(|i| &font::GLYPHS[i].1)
    };
    find(ch as u32).or_else(|| find('?' as u32)).unwrap_or(&[0; 16])
}

/// Вывести `text` с позиции `at`; `put(x, y, on)` ставит пиксель. Ответ — новая позиция.
/// Управляющие знаки, кроме перевода строки и возврата каретки, пропускаются.
pub fn write(
    screen: Screen,
    mut at: Cursor,
    text: &str,
    put: &mut impl FnMut(u32, u32, bool),
) -> Cursor {
    if screen.rows == 0 || screen.cols == 0 {
        return at;
    }
    if at.row >= screen.rows || at.col > screen.cols {
        at = Cursor::default();
    }
    for ch in text.chars() {
        match ch {
            '\n' => at = next_line(screen, at, put),
            '\r' => at.col = 0,
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => {
                if at.col >= screen.cols {
                    at = next_line(screen, at, put);
                }
                draw(at, glyph(c), put);
                at.col += 1;
            }
        }
    }
    at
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

    fn run(fb: &mut Fb, screen: Screen, at: Cursor, text: &str) -> Cursor {
        let w = fb.w;
        write(screen, at, text, &mut |x, y, on| {
            // Довод SAFETY в консоли ядра: пиксели — только внутри экрана.
            assert!(x < w && y < screen.rows * H);
            fb.px[(y * w + x) as usize] = on;
        })
    }

    #[test]
    fn latin_and_cyrillic_glyphs_are_drawn() {
        let s = Screen { cols: 4, rows: 3 };
        let mut fb = Fb::new(s);
        let at = run(&mut fb, s, Cursor::default(), "AЖ");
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
        let at = run(&mut fb, s, at, "abc\nd\n");
        assert_eq!(at, Cursor { col: 0, row: 0 });
        // Строка, куда пришёл курсор, и следующая за ней — очищены.
        assert_eq!(fb.cell(Cursor { col: 0, row: 0 }), [0; 16]);
        assert_eq!(fb.cell(Cursor { col: 0, row: 1 }), [0; 16]);
        assert_eq!(&fb.cell(Cursor { col: 0, row: 2 }), glyph('d'));
        // Управляющие знаки пропускаются, позиция за пределами экрана — сброс.
        let at = run(&mut fb, s, Cursor { col: 9, row: 9 }, "\u{1b}x");
        assert_eq!(at, Cursor { col: 1, row: 0 });
    }

    #[test]
    fn tiny_framebuffer_is_refused() {
        assert_eq!(Screen::new(1920, 1080), Some(Screen { cols: 240, rows: 67 }));
        // 4K — та же область 1920×1080.
        assert_eq!(Screen::new(3840, 2160), Some(Screen { cols: 240, rows: 67 }));
        // Нулевой экран не паникует.
        let z = Screen { cols: 0, rows: 0 };
        assert_eq!(write(z, Cursor::default(), "x\n", &mut |_, _, _| {}), Cursor::default());
        assert_eq!(Screen::new(7, 100), None);
        assert_eq!(Screen::new(100, 40), None);
    }
}
