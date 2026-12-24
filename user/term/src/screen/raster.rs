// SPDX-License-Identifier: Apache-2.0
//! Растр 8×16. Курсор накладывается при выводе и не меняет клетку.
//! Пустой участок одного цвета идёт в FB_FILL, прочие — плитками до 8 знаков.

use super::{Cell, Color, Grid, H, Span, W};
use aid_abi::framebuffer::{FILL_MAX, PRESENT_MAX};

const WIDTH: usize = W as usize;
const HEIGHT: usize = H as usize;
const TILE: usize = PRESENT_MAX / (WIDTH * HEIGHT);
const RUN: usize = FILL_MAX / (WIDTH * HEIGHT);
const _: () = assert!(TILE > 0 && RUN >= TILE);

pub const BACKGROUND: u32 = 0x000c_121d;
const INK: u32 = 0x00df_e8f1;
const PALETTE: [u32; 16] = [
    0x101722, 0xe56b71, 0x68c398, 0xe7bd66, 0x719fdf, 0xb590d9, 0x60bfc7, 0xc0cbd8, 0x70849b,
    0xff8588, 0x91e7b6, 0xffda8b, 0x9ac4ff, 0xd3acff, 0x82e2eb, 0xf6faff,
];

pub trait Display {
    /// Координаты и размеры в пикселях. В каждой строке ровно w пикселей.
    fn present(&mut self, x: usize, y: usize, w: usize, h: usize, pixels: &[u32]) -> bool;
    fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) -> bool;
}

fn rgb(r: u8, g: u8, b: u8) -> u32 {
    u32::from_be_bytes([0, r, g, b])
}

fn color(c: Color, default: u32) -> u32 {
    match c {
        Color::Default => default,
        Color::Rgb(r, g, b) => rgb(r, g, b),
        Color::Basic(i) | Color::Index(i) if i < 16 => PALETTE[i as usize],
        Color::Basic(_) => default,
        Color::Index(i) if i < 232 => {
            let value = |k: u8| if k == 0 { 0 } else { 55 + 40 * k };
            let n = i - 16;
            rgb(value(n / 36), value(n / 6 % 6), value(n % 6))
        }
        Color::Index(i) => {
            let v = 8 + 10 * (i - 232);
            rgb(v, v, v)
        }
    }
}

impl Cell {
    fn colors(&self) -> (u32, u32) {
        let fg = color(self.style.fg, INK);
        let bg = color(self.style.bg, BACKGROUND);
        if self.style.reverse {
            (bg, fg)
        } else {
            (fg, bg)
        }
    }

    fn solid(&self) -> Option<u32> {
        (matches!(self.ch, '\0' | ' ') && !self.style.underline && self.accents == [0; 16])
            .then(|| self.colors().1)
    }

    fn paint(&self, cursor: bool, offset: usize, pitch: usize, pixels: &mut [u32]) {
        let (fg, bg) = self.colors();
        let ch = if self.ch == '\0' {
            ' '
        } else {
            self.displayed()
        };
        for (dy, &bits) in aid_fbcon::glyph(ch).iter().enumerate() {
            let at = dy * pitch + offset;
            let bits = bits | self.accents[dy];
            let bits = if self.style.bold {
                bits | bits >> 1
            } else {
                bits
            };
            for (dx, pixel) in pixels[at..at + WIDTH].iter_mut().enumerate() {
                let on = bits & (0x80 >> dx) != 0 || (dy == HEIGHT - 2 && self.style.underline);
                *pixel = if cursor && dy >= HEIGHT - 2 {
                    if bg == INK { BACKGROUND } else { INK }
                } else if on {
                    fg
                } else {
                    bg
                };
            }
        }
    }
}

impl Grid<'_> {
    /// За один проход только изменённые строки. На отказе оставляем
    /// текущий интервал помеченным, предыдущие строки уже на экране.
    pub fn flush(&mut self, display: &mut impl Display) -> bool {
        let mut pixels = [0; PRESENT_MAX];
        for y in 0..=self.rows {
            let Span { mut start, end } = self.dirty[y];
            let line = self.offset(y);
            let row = &self.cells[line..line + self.cols];
            let cursor = |x: usize| self.visible && y == self.y && x == self.x;
            let background = |x: usize| if cursor(x) { None } else { row[x].solid() };
            while start < end {
                if let Some(bg) = background(start) {
                    let mut to = start + 1;
                    while to < end && to - start < RUN && background(to) == Some(bg) {
                        to += 1;
                    }
                    if !display.fill(start * WIDTH, y * HEIGHT, (to - start) * WIDTH, HEIGHT, bg) {
                        return false;
                    }
                    start = to;
                } else {
                    let n = (end - start).min(TILE);
                    let pitch = n * WIDTH;
                    for (i, c) in row[start..start + n].iter().enumerate() {
                        c.paint(cursor(start + i), i * WIDTH, pitch, &mut pixels);
                    }
                    if !display.present(
                        start * WIDTH,
                        y * HEIGHT,
                        pitch,
                        HEIGHT,
                        &pixels[..pitch * HEIGHT],
                    ) {
                        return false;
                    }
                    start += n;
                }
            }
            self.dirty[y] = Span::CLEAN;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn color_cube_gray_and_reverse() {
        assert_eq!(color(Color::Index(16), 1), 0);
        assert_eq!(color(Color::Index(196), 1), 0xff0000);
        assert_eq!(color(Color::Index(231), 1), 0xffffff);
        assert_eq!(color(Color::Index(232), 1), 0x080808);
        assert_eq!(color(Color::Index(255), 1), 0xeeeeee);
        for i in 0..16 {
            assert_eq!(color(Color::Index(i), 0), color(Color::Basic(i), 0));
        }
        let mut c = Cell::EMPTY;
        c.style.fg = Color::Rgb(0x11, 0x22, 0x33);
        c.style.reverse = true;
        assert_eq!(c.solid(), Some(0x112233));
    }
}
