// SPDX-License-Identifier: Apache-2.0
//! Экран fbterm (Э5, ADR 069). Текст хранится в кольце строк. Внизу —
//! отдельная строка состояния, недоступная ни ANSI сеанса, ни журналу.
//! Точка входа не кладёт весь экран на стек, память клеток даёт вызывающий.

use crate::ansi::{self, Color, Sgr, Unit};
use crate::utf8::{is_control, width};
use aid_abi::term::{device, key, session::Key};
use aid_fbcon::{H, W};

mod raster;
pub use raster::{BACKGROUND, Display};

const COLS: usize = 240;
const ROWS: usize = 67;
pub const CELLS: usize = COLS * ROWS;

/// Выбор виртуальной консоли живёт отдельно от обоих текстовых экранов.
/// Секреты, набранные на странице журнала, не попадают в скрытую оболочку.
#[derive(Default)]
pub struct Switch {
    pub journal: bool,
    pub russian: bool,
}

impl Switch {
    /// Некоторые сочетания принадлежат экрану. Ctrl+Пробел уже переключил
    /// раскладку в kbd, здесь меняется только её обозначение.
    pub fn forward(&mut self, k: Key) -> bool {
        match (k.mods, k.code) {
            (key::ALT, key::F1) => self.journal = false,
            (key::ALT, code) if code == key::F1 + 1 => self.journal = true,
            (key::CTRL, key::CHAR) if k.ch == u32::from(' ') => self.russian = !self.russian,
            _ => return !self.journal,
        }
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    ch: char,
    style: Sgr,
    /// Предсоставленный глиф не меняет исходный знак в сетке.
    /// Нулевое значение оставляет пустые страницы fbterm в .bss.
    composed: char,
    /// Общая маска наложений. Её размер не зависит от числа
    /// присоединённых к одной клетке комбинирующих знаков.
    accents: [u8; 16],
}

impl Cell {
    pub const EMPTY: Cell = Cell {
        ch: '\0',
        style: Sgr::NONE,
        composed: '\0',
        accents: [0; 16],
    };

    fn displayed(&self) -> char {
        if self.composed == '\0' {
            self.ch
        } else {
            self.composed
        }
    }

    fn accent(&mut self, c: char, mask: &[u8; 16]) {
        if self.accents == [0; 16]
            && let Some(ch) = aid_fbcon::compose(self.displayed(), c)
        {
            self.composed = ch;
            return;
        }
        for (byte, &bits) in self.accents.iter_mut().zip(mask) {
            *byte |= bits;
        }
    }
}

/// Полуоткрытый интервал изменённых клеток в видимой строке.
#[derive(Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
}

impl Span {
    const CLEAN: Self = Self {
        start: COLS,
        end: 0,
    };
    fn mark(&mut self, start: usize, end: usize) {
        self.start = self.start.min(start);
        self.end = self.end.max(end);
    }
}

pub struct Grid<'a> {
    cells: &'a mut [Cell],
    dirty: [Span; ROWS],
    cols: usize,
    rows: usize,
    top: usize,
    x: usize,
    y: usize,
    wrap: bool,
    /// Начальная колонка последнего знака, включая широкий и правый край.
    previous: Option<usize>,
    visible: bool,
    style: Sgr,
}

impl<'a> Grid<'a> {
    /// Размеры передаются в пикселях. Столбцов не меньше двух, чтобы
    /// любой широкий знак всегда помещался в начале следующей строки.
    pub fn new(w: u32, h: u32, cells: &'a mut [Cell], cursor: bool) -> Option<Self> {
        let cols = (w / W).min(COLS as u32) as usize;
        let lines = (h / H).min(ROWS as u32) as usize;
        if cols < 2 || lines < 3 {
            return None;
        }
        let cells = cells.get_mut(..cols * lines)?;
        cells.fill(Cell::EMPTY);
        let mut g = Self {
            cells,
            dirty: [Span::CLEAN; ROWS],
            cols,
            rows: lines - 1,
            top: 0,
            x: 0,
            y: 0,
            wrap: false,
            previous: None,
            visible: cursor,
            style: Sgr::NONE,
        };
        g.invalidate();
        Some(g)
    }

    pub fn info(&self) -> device::Info {
        device::Info {
            kind: device::SCREEN,
            flags: device::ANSI | device::HAS_BREAK,
            cols: self.cols as u16,
            rows: self.rows as u16,
            chunk: 0,
        }
    }

    /// После переключения перерисовать и те строки, которые не менялись.
    pub fn invalidate(&mut self) {
        self.dirty[..=self.rows].fill(Span {
            start: 0,
            end: self.cols,
        });
    }

    fn offset(&self, y: usize) -> usize {
        if y == self.rows {
            y * self.cols
        } else {
            (self.top + y) % self.rows * self.cols
        }
    }

    fn set(&mut self, x: usize, y: usize, c: Cell) {
        let i = self.offset(y) + x;
        if self.cells[i] != c {
            self.cells[i] = c;
            self.dirty[y].mark(x, x + 1);
        }
    }

    fn blank(&mut self, y: usize, start: usize, end: usize) {
        let off = self.offset(y);
        // EL и ED задают фон, без подчёркивания пустого места.
        let style = Sgr {
            bg: self.style.bg,
            ..Sgr::NONE
        };
        self.cells[off + start..off + end].fill(Cell {
            style,
            ..Cell::EMPTY
        });
        self.dirty[y].mark(start, end);
    }

    fn newline(&mut self) {
        self.previous = None;
        self.x = 0;
        self.wrap = false;
        if self.y + 1 < self.rows {
            self.y += 1;
        } else {
            self.top = (self.top + 1) % self.rows;
            self.blank(self.y, 0, self.cols);
            self.dirty[..self.rows].fill(Span {
                start: 0,
                end: self.cols,
            });
        }
    }

    fn put(&mut self, c: char) {
        let n = usize::from(width(c));
        if n == 0 {
            if let Some(x) = self.previous
                && let Some(mask) = aid_fbcon::mark(c)
            {
                let mut cell = self.cells[self.offset(self.y) + x];
                cell.accent(c, mask);
                self.set(x, self.y, cell);
            }
            return;
        }
        if self.wrap || self.x + n > self.cols {
            self.newline();
        }
        self.previous = Some(self.x);
        self.set(
            self.x,
            self.y,
            Cell {
                ch: c,
                style: self.style,
                ..Cell::EMPTY
            },
        );
        if n == 2 {
            self.set(
                self.x + 1,
                self.y,
                Cell {
                    style: self.style,
                    ..Cell::EMPTY
                },
            );
        }
        self.x += n;
        self.wrap = self.x == self.cols;
        if self.wrap {
            self.x -= 1;
        }
    }

    fn erase(&mut self, screen: bool, mode: u16) {
        let start = if mode == 0 { self.x } else { 0 };
        let end = if mode == 1 { self.x + 1 } else { self.cols };
        self.blank(self.y, start, end);
        if screen {
            if mode != 0 {
                for y in 0..self.y {
                    self.blank(y, 0, self.cols);
                }
            }
            if mode != 1 {
                for y in self.y + 1..self.rows {
                    self.blank(y, 0, self.cols);
                }
            }
        }
    }

    fn column(&mut self, x: usize) {
        self.x = x.min(self.cols - 1);
        self.wrap = false;
    }

    fn apply(&mut self, unit: Unit<'_>) -> bool {
        if !matches!(unit, Unit::Text(_) | Unit::Sgr(_) | Unit::Show(_)) {
            self.previous = None;
        }
        match unit {
            Unit::Text(c) => self.put(c),
            Unit::CrLf => self.newline(),
            Unit::Cr => self.column(0),
            Unit::Back => {
                if !self.wrap {
                    self.x = self.x.saturating_sub(1);
                }
            }
            Unit::Tab => {
                if !self.wrap {
                    self.column((self.x / 8 + 1) * 8);
                }
            }
            Unit::Show(on) => self.visible = on,
            Unit::Column(x) => self.column(usize::from(x)),
            Unit::Position(y, x) => {
                self.y = usize::from(y - 1).min(self.rows - 1);
                self.column(usize::from(x - 1));
            }
            Unit::Move(dir, n) => {
                let n = usize::from(n);
                match dir {
                    b'A' => self.y = self.y.saturating_sub(n),
                    b'B' => self.y = (self.y + n).min(self.rows - 1),
                    b'C' => self.column(self.x + n),
                    b'D' => self.column(self.x.saturating_sub(n)),
                    _ => return false,
                }
            }
            Unit::Erase(fin, mode) => self.erase(fin == b'J', mode),
            Unit::Sgr(p) => {
                let Some(style) = self.style.updated(p) else {
                    return false;
                };
                self.style = style;
            }
        }
        true
    }

    fn cursor(&mut self) {
        if self.visible {
            self.dirty[self.y].mark(self.x, self.x + 1);
        }
    }

    /// Сообщение OUTPUT в границах целых единиц. Неизвестная или оборванная
    /// команда не переносится в следующее сообщение. Ответ — число отброшенных.
    pub fn output(&mut self, mut bytes: &[u8]) -> usize {
        self.cursor();
        let mut bad = 0;
        let mut params = [0; ansi::PARAMS_MAX];
        while !bytes.is_empty() {
            let (n, unit) = ansi::decode(bytes, &mut params);
            if !unit.is_some_and(|u| self.apply(u)) {
                self.previous = None;
                bad += 1;
            }
            bytes = &bytes[n..];
        }
        self.cursor();
        bad
    }

    /// В журнале только печатные знаки. Запись DEBUG_WRITE не может
    /// передвинуть курсор или поменять цвет следующих строк.
    pub fn log(&mut self, level: u8, text: &[u8], continued: bool) {
        if level != aid_abi::log::LEVEL_TEXT || text.starts_with(b"@aid:") {
            return;
        }
        self.cursor();
        for part in text.utf8_chunks() {
            for c in part.valid().chars() {
                if !is_control(c) && !ansi::dropped(c) {
                    self.put(c);
                }
            }
            if !part.invalid().is_empty() {
                self.put('?');
            }
        }
        if !continued {
            self.newline();
        }
        self.cursor();
    }

    /// Строка состояния не прокручивается. Сначала оставляем место справа
    /// для раскладки, слева помещаем доступную часть подсказок.
    pub fn status(&mut self, switch: &Switch) {
        let (idle, active, brand) = (
            Sgr {
                fg: Color::Rgb(186, 203, 222),
                bg: Color::Rgb(31, 48, 70),
                ..Sgr::NONE
            },
            Sgr {
                fg: Color::Rgb(13, 30, 46),
                bg: Color::Rgb(119, 221, 202),
                ..Sgr::NONE
            },
            Sgr {
                fg: Color::Rgb(247, 249, 255),
                bg: Color::Rgb(49, 87, 135),
                bold: true,
                ..Sgr::NONE
            },
        );
        let layout = if switch.russian { "RU" } else { "EN" };
        let mark = if self.cols >= 64 {
            "  Ctrl+Пробел  "
        } else {
            ""
        };
        let end = self.cols.saturating_sub(2 + mark.chars().count());
        let panels = if self.cols >= 42 {
            [" AID ", " Alt+F1 Оболочка ", " Alt+F2 Журнал "]
        } else {
            [" AID ", " F1 ", " F2 "]
        };
        let mut x = 0;
        for (i, panel) in panels.iter().enumerate() {
            let style = if i == 0 {
                brand
            } else if (i == 2) == switch.journal {
                active
            } else {
                idle
            };
            for ch in panel.chars() {
                if x == end {
                    break;
                }
                self.set(
                    x,
                    self.rows,
                    Cell {
                        ch,
                        style,
                        ..Cell::EMPTY
                    },
                );
                x += 1;
            }
        }
        for col in x..end {
            self.set(
                col,
                self.rows,
                Cell {
                    ch: ' ',
                    style: idle,
                    ..Cell::EMPTY
                },
            );
        }
        for (i, ch) in mark.chars().chain(layout.chars()).enumerate() {
            let style = if end + i + 2 >= self.cols {
                brand
            } else {
                idle
            };
            self.set(
                end + i,
                self.rows,
                Cell {
                    ch,
                    style,
                    ..Cell::EMPTY
                },
            );
        }
    }
}

#[cfg(test)]
mod tests;
