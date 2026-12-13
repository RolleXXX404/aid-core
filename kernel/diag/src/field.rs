// SPDX-License-Identifier: Apache-2.0
//! Поле записи снимка: где лежит (смещение, размер по виду, little-endian) и как пишется
//! строкой. Запись ядро собирает в [`Rec`] (не больше [`MAX_STRIDE`] байт — на стеке ядра),
//! читатель смотрит на чужие байты через [`View`]: за концом записи — нули (запись старого
//! писателя короче).

/// Вид поля.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Целые без знака, десятичные.
    U8,
    U16,
    U32,
    U64,
    /// Целое со знаком (i64), десятичное.
    I64,
    /// Шестнадцатеричные `0x…`.
    Hex32,
    Hex64,
    /// Число или «нет» — все единицы (`u8::MAX`, …), пишется `-`.
    Opt8,
    Opt16,
    Opt32,
    /// Наносекунды (u64): машине — число, человеку — «12,5 мс».
    Ns,
    /// Байты (u64): человеку — «1,5 МиБ».
    Bytes,
    /// u8 — имя из таблицы; вне таблицы — число.
    Name(&'static [&'static str]),
    /// u8 — набор флагов: имена через запятую, ни одного — `-`.
    Flags(&'static [&'static str]),
    /// Текст фиксированной длины (UTF-8), нули в хвосте.
    Text(u8),
    /// Массивы u16 и u32 заданной длины: числа через запятую.
    List16(u8),
    List32(u8),
}

impl Kind {
    /// Байт в записи.
    pub const fn size(self) -> usize {
        match self {
            Kind::U8 | Kind::Opt8 | Kind::Name(_) | Kind::Flags(_) => 1,
            Kind::U16 | Kind::Opt16 => 2,
            Kind::U32 | Kind::Hex32 | Kind::Opt32 => 4,
            Kind::U64 | Kind::I64 | Kind::Hex64 | Kind::Ns | Kind::Bytes => 8,
            Kind::Text(n) => n as usize,
            Kind::List16(n) => 2 * n as usize,
            Kind::List32(n) => 4 * n as usize,
        }
    }

    /// Размер одного числа: у массивов — элемента, у текста — 0 (не число).
    pub const fn scalar(self) -> usize {
        match self {
            Kind::Text(_) => 0,
            Kind::List16(_) => 2,
            Kind::List32(_) => 4,
            k => k.size(),
        }
    }

    /// Элементов у массива (у прочих — 1, у текста — 0).
    pub const fn items(self) -> usize {
        match self {
            Kind::Text(_) => 0,
            Kind::List16(n) | Kind::List32(n) => n as usize,
            _ => 1,
        }
    }

    /// «Нет значения» у видов `Opt*`.
    pub const fn none(self) -> Option<u64> {
        match self {
            Kind::Opt8 => Some(u8::MAX as u64),
            Kind::Opt16 => Some(u16::MAX as u64),
            Kind::Opt32 => Some(u32::MAX as u64),
            _ => None,
        }
    }
}

/// Поле записи: имя в машинной строке (латиница в нижнем регистре, цифры, `_`), смещение, вид.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: &'static str,
    pub off: u16,
    pub kind: Kind,
}

impl Field {
    pub const fn new(name: &'static str, off: u16, kind: Kind) -> Field {
        Field { name, off, kind }
    }

    /// Первый байт за полем.
    pub const fn end(self) -> usize {
        self.off as usize + self.kind.size()
    }
}

/// Наибольший шаг записи: столько байт ядро держит на стеке на одну запись.
pub const MAX_STRIDE: usize = 128;

/// Число `size` байт LE с `off`; за концом `b` — нули.
fn read_le(b: &[u8], off: usize, size: usize) -> u64 {
    let mut v = 0u64;
    for i in 0..size.min(8) {
        let byte = off.checked_add(i).and_then(|j| b.get(j)).copied().unwrap_or(0);
        v |= u64::from(byte) << (8 * i);
    }
    v
}

/// Чтение полей из байт записи.
pub trait Record {
    /// Байты записи (могут быть короче полей — дальше нули).
    fn raw(&self) -> &[u8];

    /// Числовое поле (у массива — первый элемент; у текста — 0).
    fn get(&self, f: &Field) -> u64 {
        self.item(f, 0)
    }

    /// Поле со знаком (`I64`).
    fn signed(&self, f: &Field) -> i64 {
        self.get(f) as i64
    }

    /// Элемент `i` массива (у скаляра — само значение при `i = 0`); за пределом — 0.
    fn item(&self, f: &Field, i: usize) -> u64 {
        let size = f.kind.scalar();
        if size == 0 || i >= f.kind.items() {
            return 0;
        }
        read_le(self.raw(), f.off as usize + i * size, size)
    }

    /// Текстовое поле без нулей в хвосте (у прочих видов — пусто).
    fn text(&self, f: &Field) -> &[u8] {
        let Kind::Text(n) = f.kind else {
            return &[];
        };
        let raw = self.raw();
        let start = (f.off as usize).min(raw.len());
        let end = (f.off as usize + n as usize).min(raw.len());
        let t = &raw[start..end];
        let len = t.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
        &t[..len]
    }
}

/// Запись, которую собирает писатель: нули, затем поля.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rec {
    bytes: [u8; MAX_STRIDE],
}

impl Default for Rec {
    fn default() -> Rec {
        Rec::new()
    }
}

impl Rec {
    pub const fn new() -> Rec {
        Rec {
            bytes: [0; MAX_STRIDE],
        }
    }

    /// Запись из байт (длиннее `MAX_STRIDE` — хвост отбрасывается).
    pub fn from_bytes(b: &[u8]) -> Rec {
        let mut r = Rec::new();
        let n = b.len().min(MAX_STRIDE);
        r.bytes[..n].copy_from_slice(&b[..n]);
        r
    }

    fn put(&mut self, off: usize, size: usize, v: u64) {
        for i in 0..size.min(8) {
            if let Some(b) = self.bytes.get_mut(off + i) {
                *b = (v >> (8 * i)) as u8;
            }
        }
    }

    /// Числовое поле (лишние старшие биты отбрасываются по размеру поля).
    pub fn set(&mut self, f: &Field, v: u64) {
        self.set_item(f, 0, v);
    }

    pub fn set_signed(&mut self, f: &Field, v: i64) {
        self.set(f, v as u64);
    }

    /// Элемент `i` массива (за пределом — ничего).
    pub fn set_item(&mut self, f: &Field, i: usize, v: u64) {
        let size = f.kind.scalar();
        if size != 0 && i < f.kind.items() {
            self.put(f.off as usize + i * size, size, v);
        }
    }

    /// Текстовое поле: начало `s`, не длиннее поля (обрезка — по границе знака UTF-8), хвост —
    /// нули.
    pub fn set_text(&mut self, f: &Field, s: &[u8]) {
        let Kind::Text(n) = f.kind else {
            return;
        };
        let n = n as usize;
        let mut len = s.len().min(n);
        // Не резать знак UTF-8 посередине: байты продолжения (10xxxxxx) уходят вместе с началом.
        while len < s.len() && len > 0 && s[len] & 0xc0 == 0x80 {
            len -= 1;
        }
        let off = f.off as usize;
        if let Some(dst) = self.bytes.get_mut(off..off + n) {
            dst.fill(0);
            dst[..len].copy_from_slice(&s[..len]);
        }
    }

    /// Первые `stride` байт — то, что уходит в снимок.
    pub fn bytes(&self, stride: usize) -> &[u8] {
        &self.bytes[..stride.min(MAX_STRIDE)]
    }
}

impl Record for Rec {
    fn raw(&self) -> &[u8] {
        &self.bytes
    }
}

/// Запись в чужих байтах (снимок программы, недоверенный ввод).
#[derive(Clone, Copy, Debug)]
pub struct View<'a> {
    bytes: &'a [u8],
}

impl<'a> View<'a> {
    pub const fn new(bytes: &'a [u8]) -> View<'a> {
        View { bytes }
    }
}

impl Record for View<'_> {
    fn raw(&self) -> &[u8] {
        self.bytes
    }
}
