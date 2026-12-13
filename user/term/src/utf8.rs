// SPDX-License-Identifier: Apache-2.0
//! Сборщик знаков UTF-8 по байту (таблица 3-7 Unicode: без слишком длинных форм, суррогатов и
//! выше U+10FFFF) — общий для редактора строки, декодера клавиш и фильтра вывода (Э3, ADR 062).

/// Итог байта.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Знак ещё собирается.
    Pending,
    /// Знак собран (в том числе ASCII и управляющие).
    Char(char),
    /// Неверный байт или оборванный знак.
    Invalid,
}

/// Начатый многобайтный знак: его байты, сколько пришло и сколько всего (0 — знака нет).
#[derive(Clone, Copy, Debug, Default)]
pub struct Utf8 {
    held: [u8; 4],
    have: u8,
    need: u8,
}

impl Utf8 {
    pub const fn new() -> Utf8 {
        Utf8 { held: [0; 4], have: 0, need: 0 }
    }

    /// Знак собирается.
    pub const fn pending(&self) -> bool {
        self.need != 0
    }

    /// Бросить начатый знак (конец куска).
    pub fn reset(&mut self) {
        self.need = 0;
    }

    /// Байт `b`: итоги — в `f` (оборванный байтом знак — `Invalid`, затем итог самого байта).
    pub fn feed(&mut self, b: u8, mut f: impl FnMut(Step)) {
        if self.need != 0 {
            if continues(self.held[0], self.have, b) {
                self.held[usize::from(self.have)] = b;
                self.have += 1;
                if self.have < self.need {
                    return f(Step::Pending);
                }
                self.need = 0;
                let s = core::str::from_utf8(&self.held[..usize::from(self.have)]);
                return f(s.ok().and_then(|s| s.chars().next()).map_or(Step::Invalid, Step::Char));
            }
            // Знак оборван: начатое — прочь, этот байт — с начала.
            self.need = 0;
            f(Step::Invalid);
        }
        let need = match b {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            // Продолжающий байт без начала, C0 C1 (слишком длинные формы), F5–FF.
            0x80..=0xff => return f(Step::Invalid),
            _ => return f(Step::Char(b as char)),
        };
        self.held[0] = b;
        self.have = 1;
        self.need = need;
        f(Step::Pending);
    }
}

/// Байт `b` продолжает знак с первым байтом `lead`, у которого уже `have` байт (таблица 3-7
/// Unicode: границы второго байта сужены у E0, ED, F0 и F4).
pub(crate) fn continues(lead: u8, have: u8, b: u8) -> bool {
    let (lo, hi) = match (have, lead) {
        (1, 0xe0) => (0xa0, 0xbf),
        (1, 0xed) => (0x80, 0x9f),
        (1, 0xf0) => (0x90, 0xbf),
        (1, 0xf4) => (0x80, 0x8f),
        _ => (0x80, 0xbf),
    };
    (lo..=hi).contains(&b)
}

/// Управляющий знак: C0, DEL, C1 (U+0080–U+009F).
pub const fn is_control(c: char) -> bool {
    aid_abi::term::is_control(c)
}

/// Ширина знака на экране, столбцов: 0 — комбинирующие и невидимые форматные, 2 — широкие
/// (EastAsianWidth W/F: CJK, полноширинные, эмодзи с представлением по умолчанию), иначе 1.
/// Таблица — Unicode 15 по основным блокам; терминал с другой таблицей рисует иначе — это
/// остаток В-Э3-3 (раздел 23), модель колонки `ansi::Term` верна для терминала с этой таблицей.
pub fn width(c: char) -> u16 {
    let u = c as u32;
    if u < 0x300 {
        return 1;
    }
    match WIDTHS.binary_search_by(|&(lo, hi, _)| {
        if hi < u {
            core::cmp::Ordering::Less
        } else if lo > u {
            core::cmp::Ordering::Greater
        } else {
            core::cmp::Ordering::Equal
        }
    }) {
        Ok(i) => u16::from(WIDTHS[i].2),
        Err(_) => 1,
    }
}

/// Диапазоны с шириной не 1: по возрастанию, без пересечений (тест `width_table_is_sorted`).
const WIDTHS: &[(u32, u32, u8)] = &[
    (0x0300, 0x036f, 0),
    (0x0483, 0x0489, 0),
    (0x0591, 0x05bd, 0),
    (0x05bf, 0x05bf, 0),
    (0x05c1, 0x05c2, 0),
    (0x05c4, 0x05c5, 0),
    (0x05c7, 0x05c7, 0),
    (0x0610, 0x061a, 0),
    (0x064b, 0x065f, 0),
    (0x0670, 0x0670, 0),
    (0x06d6, 0x06dc, 0),
    (0x06df, 0x06e4, 0),
    (0x06e7, 0x06e8, 0),
    (0x06ea, 0x06ed, 0),
    (0x0900, 0x0902, 0),
    (0x093a, 0x093a, 0),
    (0x093c, 0x093c, 0),
    (0x0941, 0x0948, 0),
    (0x094d, 0x094d, 0),
    (0x0951, 0x0957, 0),
    (0x0962, 0x0963, 0),
    (0x0e31, 0x0e31, 0),
    (0x0e34, 0x0e3a, 0),
    (0x0e47, 0x0e4e, 0),
    (0x1100, 0x115f, 2),
    (0x1160, 0x11ff, 0),
    (0x1ab0, 0x1aff, 0),
    (0x1dc0, 0x1dff, 0),
    (0x200b, 0x200f, 0),
    (0x2028, 0x202e, 0),
    (0x2060, 0x2064, 0),
    (0x2066, 0x206f, 0),
    (0x20d0, 0x20ff, 0),
    (0x231a, 0x231b, 2),
    (0x2329, 0x232a, 2),
    (0x23e9, 0x23ec, 2),
    (0x23f0, 0x23f0, 2),
    (0x23f3, 0x23f3, 2),
    (0x25fd, 0x25fe, 2),
    (0x2614, 0x2615, 2),
    (0x2648, 0x2653, 2),
    (0x267f, 0x267f, 2),
    (0x2693, 0x2693, 2),
    (0x26a1, 0x26a1, 2),
    (0x26aa, 0x26ab, 2),
    (0x26bd, 0x26be, 2),
    (0x26c4, 0x26c5, 2),
    (0x26ce, 0x26ce, 2),
    (0x26d4, 0x26d4, 2),
    (0x26ea, 0x26ea, 2),
    (0x26f2, 0x26f3, 2),
    (0x26f5, 0x26f5, 2),
    (0x26fa, 0x26fa, 2),
    (0x26fd, 0x26fd, 2),
    (0x2705, 0x2705, 2),
    (0x270a, 0x270b, 2),
    (0x2728, 0x2728, 2),
    (0x274c, 0x274c, 2),
    (0x274e, 0x274e, 2),
    (0x2753, 0x2755, 2),
    (0x2757, 0x2757, 2),
    (0x2795, 0x2797, 2),
    (0x27b0, 0x27b0, 2),
    (0x27bf, 0x27bf, 2),
    (0x2b1b, 0x2b1c, 2),
    (0x2b50, 0x2b50, 2),
    (0x2b55, 0x2b55, 2),
    (0x2e80, 0x3029, 2),
    (0x302a, 0x302d, 0),
    (0x302e, 0x303e, 2),
    (0x3041, 0x3098, 2),
    (0x3099, 0x309a, 0),
    (0x309b, 0x33ff, 2),
    (0x3400, 0x4dbf, 2),
    (0x4e00, 0x9fff, 2),
    (0xa000, 0xa4cf, 2),
    (0xa960, 0xa97f, 2),
    (0xac00, 0xd7a3, 2),
    (0xf900, 0xfaff, 2),
    (0xfe00, 0xfe0f, 0),
    (0xfe10, 0xfe19, 2),
    (0xfe20, 0xfe2f, 0),
    (0xfe30, 0xfe6f, 2),
    (0xfeff, 0xfeff, 0),
    (0xff00, 0xff60, 2),
    (0xffe0, 0xffe6, 2),
    (0x16fe0, 0x16fe4, 2),
    (0x17000, 0x18cff, 2),
    (0x1b000, 0x1b2ff, 2),
    (0x1f004, 0x1f004, 2),
    (0x1f0cf, 0x1f0cf, 2),
    (0x1f18e, 0x1f18e, 2),
    (0x1f191, 0x1f19a, 2),
    (0x1f200, 0x1f202, 2),
    (0x1f210, 0x1f23b, 2),
    (0x1f240, 0x1f248, 2),
    (0x1f250, 0x1f251, 2),
    (0x1f260, 0x1f265, 2),
    (0x1f300, 0x1f320, 2),
    (0x1f32d, 0x1f335, 2),
    (0x1f337, 0x1f37c, 2),
    (0x1f37e, 0x1f393, 2),
    (0x1f3a0, 0x1f3ca, 2),
    (0x1f3cf, 0x1f3d3, 2),
    (0x1f3e0, 0x1f3f0, 2),
    (0x1f3f4, 0x1f3f4, 2),
    (0x1f3f8, 0x1f43e, 2),
    (0x1f440, 0x1f440, 2),
    (0x1f442, 0x1f4fc, 2),
    (0x1f4ff, 0x1f53d, 2),
    (0x1f54b, 0x1f54e, 2),
    (0x1f550, 0x1f567, 2),
    (0x1f57a, 0x1f57a, 2),
    (0x1f595, 0x1f596, 2),
    (0x1f5a4, 0x1f5a4, 2),
    (0x1f5fb, 0x1f64f, 2),
    (0x1f680, 0x1f6c5, 2),
    (0x1f6cc, 0x1f6cc, 2),
    (0x1f6d0, 0x1f6d2, 2),
    (0x1f6d5, 0x1f6d7, 2),
    (0x1f6dc, 0x1f6df, 2),
    (0x1f6eb, 0x1f6ec, 2),
    (0x1f6f4, 0x1f6fc, 2),
    (0x1f7e0, 0x1f7eb, 2),
    (0x1f7f0, 0x1f7f0, 2),
    (0x1f90c, 0x1f93a, 2),
    (0x1f93c, 0x1f945, 2),
    (0x1f947, 0x1f9ff, 2),
    (0x1fa70, 0x1faff, 2),
    (0x20000, 0x2fffd, 2),
    (0x30000, 0x3fffd, 2),
    (0xe0000, 0xe0fff, 0),
];

#[cfg(test)]
mod tests;
