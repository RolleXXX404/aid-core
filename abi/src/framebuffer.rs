// SPDX-License-Identifier: Apache-2.0
//! Э5, ADR 069. Координаты — от левого верхнего угла. Пиксель в регистре
//! или в памяти (little endian) — 0x00RRGGBB, старший байт отбрасывается.
//! Плотные строки, без выравнивания между ними. Шаг и адрес GOP остаются в ядре.

pub const XRGB8888: u64 = 1;
pub const PRESENT_MAX: usize = 1024;
pub const FILL_MAX: usize = 16384;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    /// Проверка полных регистров до сужения. Границы из BootInfo помещаются
    /// в u32. Даже при максимальных u32 площадь помещается в u64.
    pub fn checked(
        [x, y, w, h]: [u64; 4],
        (width, height): (u32, u32),
        fill: bool,
    ) -> Option<Self> {
        let n = if fill { FILL_MAX } else { PRESENT_MAX };
        if w == 0
            || h == 0
            || x.checked_add(w)? > u64::from(width)
            || y.checked_add(h)? > u64::from(height)
            || w * h > n as u64
        {
            return None;
        }
        Some(Self {
            x: x as usize,
            y: y as usize,
            w: w as usize,
            h: h as usize,
        })
    }
}

/// Младший байт у RGBX — красный, у BGRX — синий.
pub const fn pixel(rgb: u32, red_first: bool) -> u32 {
    if red_first {
        rgb.swap_bytes() >> 8
    } else {
        rgb & 0x00ff_ffff
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;
    #[test]
    fn edges_and_pixel_order() {
        let screen = (1920, 1080);
        assert!(Rect::checked([1856, 1064, 64, 16], screen, false).is_some());
        assert!(Rect::checked([1857, 1064, 64, 16], screen, false).is_none());
        assert!(Rect::checked([0, 0, 64, 17], screen, false).is_none());
        assert!(Rect::checked([0, 0, 128, 128], screen, true).is_some());
        assert!(Rect::checked([0, 0, 128, 129], screen, true).is_none());
        assert!(Rect::checked([0, 0, u64::MAX, u64::MAX], screen, true).is_none());
        assert_eq!(pixel(0xff12_3456, true), 0x0056_3412);
        assert_eq!(pixel(0xff12_3456, false), 0x0012_3456);
    }

    #[test]
    fn mutated_frame_coordinates_stay_in_bounds() {
        let seeds: Vec<_> = [
            [0u64, 0, 1, 1],
            [800, 500, 16, 16],
            [1023, 767, 1, 1],
            [0, 0, 64, 16],
            [1024, 0, 1, 1],
            [0, 768, 1, 1],
            [0, 0, 128, 128],
            [0, 0, 129, 129],
            [u64::MAX, 0, 2, 2],
            [0, 0, 1, u64::MAX],
        ]
        .into_iter()
        .map(|r| r.into_iter().flat_map(u64::to_le_bytes).collect())
        .collect();
        aid_mutfuzz::run("fb-rect", &seeds, 8000, aid_mutfuzz::as_is, |b| {
            if b.len() != 32 {
                return;
            }
            let [x, y, w, h] = b
                .as_chunks::<8>()
                .0
                .first_chunk::<4>()
                .unwrap()
                .map(u64::from_le_bytes);
            for (fill, n) in [(true, 16384u128), (false, 1024)] {
                let r = Rect::checked([x, y, w, h], (1024, 768), fill);
                let area = u128::from(w) * u128::from(h);
                assert_eq!(
                    r.is_some(),
                    (1..=n).contains(&area)
                        && u128::from(x) + u128::from(w) <= 1024
                        && u128::from(y) + u128::from(h) <= 768
                );
                if let Some(p) = r {
                    assert_eq!([p.x, p.y, p.w, p.h].map(|v| v as u64), [x, y, w, h]);
                }
            }
        });
    }
}
