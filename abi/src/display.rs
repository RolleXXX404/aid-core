// SPDX-License-Identifier: Apache-2.0
//! Канал вывода 2D. Один клиент, один экран, один запрос в полёте.
//! Координаты в пикселях, поля чисел LE, пиксель B8G8R8X8. Ответ на INFO —
//! ширина и высота (по u16). Остальные ответы — байт 1 при успехе, 0 при отказе.

pub const DEVICE_ID: u64 = 16;
pub const WIDTH: usize = 320;
pub const HEIGHT: usize = 240;
pub const BYTES: usize = WIDTH * HEIGHT * 4;
pub const INFO: u8 = 0;
pub const FILL: u8 = 1;
pub const BLIT: u8 = 2;
pub const PRESENT: u8 = 3;
pub const RELEASE: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}

#[derive(PartialEq, Eq, Debug)]
pub enum Command<'a> {
    Info,
    Fill(Rect, [u8; 4]),
    Blit(Rect, &'a [u8]),
    Present,
    Release,
}

pub fn parse(message: &[u8]) -> Option<Command<'_>> {
    let op = *message.first()?;
    match message {
        [INFO] => return Some(Command::Info),
        [PRESENT] => return Some(Command::Present),
        [RELEASE] => return Some(Command::Release),
        [FILL | BLIT, ..] if message.len() >= 9 && message.len() <= crate::channel::DATA_MAX => {}
        _ => return None,
    }
    let field = |i: usize| usize::from(u16::from_le_bytes([message[i], message[i + 1]]));
    let rect = Rect {
        x: field(1),
        y: field(3),
        width: field(5),
        height: field(7),
    };
    if rect.width == 0
        || rect.height == 0
        || rect.x + rect.width > WIDTH
        || rect.y + rect.height > HEIGHT
    {
        return None;
    }
    let data = &message[9..];
    match op {
        FILL => Some(Command::Fill(rect, data.try_into().ok()?)),
        BLIT if data.len() == 4 * rect.width * rect.height => Some(Command::Blit(rect, data)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;

    #[test]
    fn rejects_rectangle_overflow_and_partial_pixels() {
        let mut b = [FILL, 63, 1, 239, 0, 1, 0, 1, 0, 1, 2, 3, 0];
        assert!(matches!(parse(&b), Some(Command::Fill(_, [1, 2, 3, 0]))));
        b[0] = BLIT;
        assert!(matches!(parse(&b), Some(Command::Blit(_, _))));
        assert!(parse(&b[..12]).is_none());
        for (at, value) in [
            (1, 64),
            (2, 255),
            (3, 240),
            (5, 0),
            (6, 255),
            (7, 0),
            (8, 255),
        ] {
            let mut invalid = b;
            invalid[at] = value;
            assert!(parse(&invalid).is_none());
        }
    }

    #[test]
    fn fuzz_rectangles() {
        let seeds = [
            vec![INFO],
            vec![FILL, 0, 0, 0, 0, 64, 1, 240, 0, 0, 0, 0, 0],
            vec![BLIT, 0, 0, 0, 0, 1, 0, 1, 0, 1, 2, 3, 0],
        ];
        aid_mutfuzz::run("display", &seeds, 2400, aid_mutfuzz::as_is, |b| {
            if let Some(Command::Fill(r, _) | Command::Blit(r, _)) = parse(b) {
                assert!(
                    r.width > 0
                        && r.height > 0
                        && r.x + r.width <= WIDTH
                        && r.y + r.height <= HEIGHT
                );
                if b[0] == BLIT {
                    assert_eq!(9 + r.width * r.height * 4, b.len());
                }
            }
        });
    }
}
