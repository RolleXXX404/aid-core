// SPDX-License-Identifier: Apache-2.0
//! Кодировщик QR (ISO/IEC 18004, модель 2): байтовый режим, версии 1–40, уровни коррекции
//! L/M/Q/H, коды Рида — Соломона над GF(256) (порождающий многочлен 0x11D), чередование
//! блоков, шаблоны поиска, выравнивания и синхронизации, сведения о формате и версии, маска —
//! с наименьшим штрафом (или заданная). Без кучи: буферы — в `Work`, матрица — `Matrix`.

/// Наибольшая сторона (версия 40).
pub const MAX_SIZE: usize = 177;
const MAX_BITS: usize = MAX_SIZE * MAX_SIZE;
/// Наибольшее число кодовых слов (версия 40).
const MAX_CODEWORDS: usize = 3706;
/// Наибольшее число кодовых слов коррекции в блоке.
const MAX_ECC: usize = 30;

/// Уровень коррекции ошибок.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecc {
    /// ~7% слов восстанавливается.
    L,
    /// ~15%.
    M,
    /// ~25%.
    Q,
    /// ~30%.
    H,
}

impl Ecc {
    const fn index(self) -> usize {
        match self {
            Ecc::L => 0,
            Ecc::M => 1,
            Ecc::Q => 2,
            Ecc::H => 3,
        }
    }

    /// Два бита уровня в сведениях о формате.
    const fn format_bits(self) -> u32 {
        match self {
            Ecc::L => 1,
            Ecc::M => 0,
            Ecc::Q => 3,
            Ecc::H => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Версия вне 1..=40 или маска вне 0..=7.
    BadParams,
    /// Данные не помещаются в версию с этим уровнем.
    TooLong,
}

#[rustfmt::skip]
const ECC_PER_BLOCK: [[u8; 41]; 4] = [
    [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    [0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    [0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
];

#[rustfmt::skip]
const NUM_BLOCKS: [[u8; 41]; 4] = [
    [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
    [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
    [0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68],
    [0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81],
];

/// Сторона символа версии `v`.
pub const fn size(v: u8) -> usize {
    v as usize * 4 + 17
}

/// Модулей под данные и коррекцию (без шаблонов и служебных сведений).
fn raw_modules(v: u8) -> usize {
    let v = v as usize;
    let mut r = (16 * v + 128) * v + 64;
    if v >= 2 {
        let n = v / 7 + 2;
        r -= (25 * n - 10) * n - 55;
        if v >= 7 {
            r -= 36;
        }
    }
    r
}

/// Кодовых слов данных (без коррекции).
fn data_codewords(v: u8, ecc: Ecc) -> usize {
    raw_modules(v) / 8
        - usize::from(ECC_PER_BLOCK[ecc.index()][v as usize])
            * usize::from(NUM_BLOCKS[ecc.index()][v as usize])
}

/// Длина поля счётчика байтового режима.
const fn count_bits(v: u8) -> usize {
    if v < 10 { 8 } else { 16 }
}

/// Наибольшая версия до `max` (не меньше `min`), у которой символ с тихой зоной в 4 модуля
/// помещается в квадрат `side` пикселей при модуле не меньше `module` пикселей. `None` — даже
/// версия `min` не помещается.
pub fn pick_version(side: usize, module: usize, min: u8, max: u8) -> Option<u8> {
    (min.max(1)..=max.min(40))
        .rev()
        .find(|&v| side / (size(v) + 8) >= module.max(1))
}

/// Сколько байт помещается в версию `v` с уровнем `ecc` (0 — версия вне 1..=40).
pub fn capacity(v: u8, ecc: Ecc) -> usize {
    if !(1..=40).contains(&v) {
        return 0;
    }
    (data_codewords(v, ecc) * 8 - 4 - count_bits(v)) / 8
}

/// Матрица модулей: `true` — тёмный.
pub struct Matrix {
    size: usize,
    bits: [u8; MAX_BITS.div_ceil(8)],
}

impl Default for Matrix {
    fn default() -> Matrix {
        Matrix::new()
    }
}

impl Matrix {
    pub const fn new() -> Matrix {
        Matrix {
            size: 0,
            bits: [0; MAX_BITS.div_ceil(8)],
        }
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// Модуль столбца `x`, строки `y` (вне символа — светлый).
    pub fn get(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && bit(&self.bits, y * self.size + x)
    }

    fn set(&mut self, x: usize, y: usize, dark: bool) {
        put(&mut self.bits, y * self.size + x, dark);
    }
}

fn bit(bits: &[u8], i: usize) -> bool {
    bits[i / 8] >> (i % 8) & 1 != 0
}

fn put(bits: &mut [u8], i: usize, on: bool) {
    if on {
        bits[i / 8] |= 1 << (i % 8);
    } else {
        bits[i / 8] &= !(1 << (i % 8));
    }
}

/// Рабочая память кодировщика.
pub struct Work {
    data: [u8; MAX_CODEWORDS],
    ecc: [u8; MAX_CODEWORDS],
    out: [u8; MAX_CODEWORDS],
    function: [u8; MAX_BITS.div_ceil(8)],
}

impl Default for Work {
    fn default() -> Work {
        Work::new()
    }
}

impl Work {
    pub const fn new() -> Work {
        Work {
            data: [0; MAX_CODEWORDS],
            ecc: [0; MAX_CODEWORDS],
            out: [0; MAX_CODEWORDS],
            function: [0; MAX_BITS.div_ceil(8)],
        }
    }
}

/// Умножение в GF(256) по модулю x⁸ + x⁴ + x³ + x² + 1.
fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11d);
        z ^= ((u32::from(y) >> i) & 1) * u32::from(x);
    }
    z as u8
}

/// Порождающий многочлен степени `degree` (старший коэффициент 1 опущен).
fn rs_divisor(degree: usize, out: &mut [u8; MAX_ECC]) {
    out.fill(0);
    out[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            out[j] = gf_mul(out[j], root);
            if j + 1 < degree {
                out[j] ^= out[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
}

/// Остаток деления `data` на порождающий многочлен — слова коррекции блока.
fn rs_remainder(data: &[u8], divisor: &[u8], out: &mut [u8]) {
    out.fill(0);
    let n = out.len();
    for &b in data {
        let factor = b ^ out[0];
        out.copy_within(1.., 0);
        out[n - 1] = 0;
        for (o, &d) in out.iter_mut().zip(divisor) {
            *o ^= gf_mul(d, factor);
        }
    }
}

/// Запись битов старшими вперёд.
struct BitBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl BitBuf<'_> {
    fn push(&mut self, value: u32, count: usize) {
        for i in (0..count).rev() {
            put_msb(self.buf, self.len, value >> i & 1 != 0);
            self.len += 1;
        }
    }
}

fn put_msb(buf: &mut [u8], i: usize, on: bool) {
    let mask = 0x80 >> (i % 8);
    if on {
        buf[i / 8] |= mask;
    } else {
        buf[i / 8] &= !mask;
    }
}

/// Закодировать `data` (байтовый режим) в символ версии `version` с уровнем `ecc`; маска —
/// `mask` или (`None`) с наименьшим штрафом. Ответ — выбранная маска.
pub fn encode(
    data: &[u8],
    version: u8,
    ecc: Ecc,
    mask: Option<u8>,
    work: &mut Work,
    out: &mut Matrix,
) -> Result<u8, Error> {
    if !(1..=40).contains(&version) || mask.is_some_and(|m| m > 7) {
        return Err(Error::BadParams);
    }
    if data.len() > capacity(version, ecc) {
        return Err(Error::TooLong);
    }
    let ndata = data_codewords(version, ecc);
    // Поток данных: режим «байты», счётчик, байты, терминатор, добивка до байта и словами
    // 0xEC, 0x11.
    work.data[..ndata].fill(0);
    let mut bb = BitBuf {
        buf: &mut work.data[..ndata],
        len: 0,
    };
    bb.push(0b0100, 4);
    bb.push(data.len() as u32, count_bits(version));
    for &b in data {
        bb.push(u32::from(b), 8);
    }
    let cap = ndata * 8;
    let term = (cap - bb.len).min(4);
    bb.push(0, term);
    let pad = (8 - bb.len % 8) % 8;
    bb.push(0, pad);
    let mut fill = 0xec;
    while bb.len < cap {
        bb.push(fill, 8);
        fill ^= 0xec ^ 0x11;
    }
    interleave(version, ecc, work);
    let size = size(version);
    out.size = size;
    out.bits.fill(0);
    work.function.fill(0);
    draw_function_patterns(version, out, &mut work.function);
    draw_codewords(&work.out[..raw_modules(version) / 8], out, &work.function);
    let chosen = match mask {
        Some(m) => m,
        None => {
            let mut best = (u32::MAX, 0);
            for m in 0..8 {
                apply_mask(m, out, &work.function);
                draw_format(ecc, m, out);
                let p = penalty(out);
                if p < best.0 {
                    best = (p, m);
                }
                apply_mask(m, out, &work.function);
            }
            best.1
        }
    };
    apply_mask(chosen, out, &work.function);
    draw_format(ecc, chosen, out);
    Ok(chosen)
}

/// Слова коррекции по блокам и чередование: `work.data` → `work.out`.
fn interleave(v: u8, ecc: Ecc, work: &mut Work) {
    let nblocks = usize::from(NUM_BLOCKS[ecc.index()][v as usize]);
    let ecc_len = usize::from(ECC_PER_BLOCK[ecc.index()][v as usize]);
    let raw = raw_modules(v) / 8;
    let short = nblocks - raw % nblocks;
    let short_len = raw / nblocks;
    let mut divisor = [0u8; MAX_ECC];
    rs_divisor(ecc_len, &mut divisor);
    // Данные блока i: короткие — `short_len - ecc_len` байт, длинные — на один больше.
    let block_data = |i: usize| short_len - ecc_len + usize::from(i >= short);
    let block_start = |i: usize| i * (short_len - ecc_len) + i.saturating_sub(short);
    for i in 0..nblocks {
        let (s, n) = (block_start(i), block_data(i));
        rs_remainder(
            &work.data[s..s + n],
            &divisor[..ecc_len],
            &mut work.ecc[i * ecc_len..(i + 1) * ecc_len],
        );
    }
    let mut k = 0;
    for col in 0..=short_len - ecc_len {
        for i in 0..nblocks {
            if col < block_data(i) {
                work.out[k] = work.data[block_start(i) + col];
                k += 1;
            }
        }
    }
    for col in 0..ecc_len {
        for i in 0..nblocks {
            work.out[k] = work.ecc[i * ecc_len + col];
            k += 1;
        }
    }
}

fn set_function(m: &mut Matrix, function: &mut [u8], x: usize, y: usize, dark: bool) {
    m.set(x, y, dark);
    put(function, y * m.size + x, true);
}

/// Центры шаблонов выравнивания по одной оси.
fn alignment_positions(v: u8, out: &mut [usize; 7]) -> usize {
    if v == 1 {
        return 0;
    }
    let n = v as usize / 7 + 2;
    let step = if v == 32 {
        26
    } else {
        (v as usize * 4 + n * 2 + 1) / (n * 2 - 2) * 2
    };
    out[0] = 6;
    for (i, slot) in out.iter_mut().enumerate().take(n).skip(1) {
        *slot = size(v) - 7 - (n - 1 - i) * step;
    }
    n
}

fn draw_function_patterns(v: u8, m: &mut Matrix, f: &mut [u8]) {
    let size = m.size;
    for i in 0..size {
        set_function(m, f, 6, i, i % 2 == 0);
        set_function(m, f, i, 6, i % 2 == 0);
    }
    for (cx, cy) in [(3, 3), (size - 4, 3), (3, size - 4)] {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                if (0..size as i32).contains(&x) && (0..size as i32).contains(&y) {
                    let d = dx.abs().max(dy.abs());
                    set_function(m, f, x as usize, y as usize, d != 2 && d != 4);
                }
            }
        }
    }
    let mut pos = [0usize; 7];
    let n = alignment_positions(v, &mut pos);
    for i in 0..n {
        for j in 0..n {
            if (i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0) {
                continue;
            }
            for dy in -2i32..=2 {
                for dx in -2i32..=2 {
                    let d = dx.abs().max(dy.abs());
                    let (x, y) = ((pos[i] as i32 + dx) as usize, (pos[j] as i32 + dy) as usize);
                    set_function(m, f, x, y, d != 1);
                }
            }
        }
    }
    // Места сведений о формате — заняты (биты — позже, `draw_format`); тёмный модуль.
    for i in 0..9 {
        put(f, 8 * size + i, true);
        put(f, i * size + 8, true);
    }
    for i in 0..8 {
        put(f, 8 * size + size - 1 - i, true);
        put(f, (size - 1 - i) * size + 8, true);
    }
    set_function(m, f, 8, size - 8, true);
    if v >= 7 {
        let mut rem = u32::from(v);
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        }
        let bits = u32::from(v) << 12 | rem;
        for i in 0..18 {
            let on = bits >> i & 1 != 0;
            let (a, b) = (size - 11 + i % 3, i / 3);
            set_function(m, f, a, b, on);
            set_function(m, f, b, a, on);
        }
    }
}

/// Сведения о формате (уровень и маска, BCH(15,5)) — обе копии.
fn draw_format(ecc: Ecc, mask: u8, m: &mut Matrix) {
    let data = ecc.format_bits() << 3 | u32::from(mask);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = (data << 10 | rem) ^ 0x5412;
    let b = |i: u32| bits >> i & 1 != 0;
    let size = m.size;
    for i in 0..=5 {
        m.set(8, i, b(i as u32));
    }
    m.set(8, 7, b(6));
    m.set(8, 8, b(7));
    m.set(7, 8, b(8));
    for i in 9..15 {
        m.set(14 - i, 8, b(i as u32));
    }
    for i in 0..8 {
        m.set(size - 1 - i, 8, b(i as u32));
    }
    for i in 8..15 {
        m.set(8, size - 15 + i, b(i as u32));
    }
    m.set(8, size - 8, true);
}

/// Слова — зигзагом парами столбцов справа налево, мимо служебных модулей.
fn draw_codewords(words: &[u8], m: &mut Matrix, f: &[u8]) {
    let size = m.size;
    let total = words.len() * 8;
    let mut i = 0;
    let mut right = size as isize - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        let r = right as usize;
        for vert in 0..size {
            for j in 0..2 {
                let x = r - j;
                let upward = (r + 1) & 2 == 0;
                let y = if upward { size - 1 - vert } else { vert };
                if !bit(f, y * size + x) && i < total {
                    m.set(x, y, words[i / 8] >> (7 - i % 8) & 1 != 0);
                    i += 1;
                }
            }
        }
        right -= 2;
    }
}

fn mask_bit(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (x / 3 + y / 2).is_multiple_of(2),
        5 => x * y % 2 + x * y % 3 == 0,
        6 => (x * y % 2 + x * y % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + x * y % 3).is_multiple_of(2),
    }
}

/// Наложить маску на модули данных (повторно — снять).
fn apply_mask(mask: u8, m: &mut Matrix, f: &[u8]) {
    let size = m.size;
    for y in 0..size {
        for x in 0..size {
            if !bit(f, y * size + x) && mask_bit(mask, x, y) {
                let i = y * size + x;
                let old = bit(&m.bits, i);
                put(&mut m.bits, i, !old);
            }
        }
    }
}

/// История серий для штрафа за подобие шаблона поиска.
struct Runs {
    h: [usize; 7],
    size: usize,
}

impl Runs {
    fn add(&mut self, mut len: usize) {
        if self.h[0] == 0 {
            len += self.size;
        }
        self.h.copy_within(0..6, 1);
        self.h[0] = len;
    }

    fn count(&self) -> u32 {
        let n = self.h[1];
        let core = n > 0 && self.h[2] == n && self.h[3] == n * 3 && self.h[4] == n && self.h[5] == n;
        u32::from(core && self.h[0] >= n * 4 && self.h[6] >= n)
            + u32::from(core && self.h[6] >= n * 4 && self.h[0] >= n)
    }

    fn terminate(&mut self, color: bool, mut len: usize) -> u32 {
        if color {
            self.add(len);
            len = 0;
        }
        len += self.size;
        self.add(len);
        self.count()
    }
}

/// Штраф маски (N1 = 3, N2 = 3, N3 = 40, N4 = 10).
fn penalty(m: &Matrix) -> u32 {
    let size = m.size;
    let mut result = 0u32;
    for pass in 0..2 {
        for a in 0..size {
            let mut color = false;
            let mut run = 0usize;
            let mut runs = Runs { h: [0; 7], size };
            for b in 0..size {
                let dark = if pass == 0 { m.get(b, a) } else { m.get(a, b) };
                if dark == color {
                    run += 1;
                    if run == 5 {
                        result += 3;
                    } else if run > 5 {
                        result += 1;
                    }
                } else {
                    runs.add(run);
                    if !color {
                        result += runs.count() * 40;
                    }
                    color = dark;
                    run = 1;
                }
            }
            result += runs.terminate(color, run) * 40;
        }
    }
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = m.get(x, y);
            if c == m.get(x + 1, y) && c == m.get(x, y + 1) && c == m.get(x + 1, y + 1) {
                result += 3;
            }
        }
    }
    let dark = (0..size * size).filter(|&i| bit(&m.bits, i)).count() as u64;
    let total = (size * size) as u64;
    let k = (dark * 20).abs_diff(total * 10).div_ceil(total).saturating_sub(1);
    result + k as u32 * 10
}
