// SPDX-License-Identifier: Apache-2.0
//! Сжатие deflate (RFC 1951) одним блоком с фиксированными кодами Хаффмана: LZ77 с окном
//! 32 КиБ и хешем трёх байт (одна позиция на хеш). Без кучи: таблица хешей — в `Work`, выход —
//! в срез вызывающего. Распаковывает любой inflate (`zlib.decompress(data, -15)`).

/// Окно LZ77 (наибольшее расстояние deflate).
const WINDOW: usize = 32 * 1024;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const HASH_BITS: u32 = 13;

/// Рабочая память сжатия: последняя позиция (+1) для каждого хеша трёх байт.
pub struct Work {
    head: [u32; 1 << HASH_BITS],
}

impl Default for Work {
    fn default() -> Work {
        Work::new()
    }
}

impl Work {
    pub const fn new() -> Work {
        Work {
            head: [0; 1 << HASH_BITS],
        }
    }
}

/// Базы длин 3..=258 (коды 257..=285) и число доп. битов.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Базы расстояний 1..=32768 (коды 0..=29) и число доп. битов.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Запись битов младшими вперёд (порядок deflate); переполнение выхода — `full`.
struct Bits<'a> {
    out: &'a mut [u8],
    len: usize,
    acc: u32,
    n: u32,
    full: bool,
}

impl Bits<'_> {
    fn put(&mut self, value: u32, count: u32) {
        self.acc |= value << self.n;
        self.n += count;
        while self.n >= 8 {
            match self.out.get_mut(self.len) {
                Some(b) => *b = self.acc as u8,
                None => self.full = true,
            }
            self.len += 1;
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// Код Хаффмана — старшим битом вперёд.
    fn code(&mut self, code: u32, count: u32) {
        let rev = code.reverse_bits() >> (32 - count);
        self.put(rev, count);
    }

    fn finish(mut self) -> Option<usize> {
        if self.n > 0 {
            self.put(0, 8 - self.n);
        }
        (!self.full).then_some(self.len)
    }
}

/// Символ литерала/длины фиксированным кодом (RFC 1951, 3.2.6).
fn lit(bits: &mut Bits<'_>, sym: u32) {
    match sym {
        0..=143 => bits.code(0x30 + sym, 8),
        144..=255 => bits.code(0x190 + sym - 144, 9),
        256..=279 => bits.code(sym - 256, 7),
        _ => bits.code(0xc0 + sym - 280, 8),
    }
}

fn hash(b: &[u8]) -> usize {
    let v = u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16;
    (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
}

/// Сжать `input` в `out`; ответ — длина сжатого, `None` — не поместилось.
pub fn compress(input: &[u8], out: &mut [u8], work: &mut Work) -> Option<usize> {
    work.head.fill(0);
    let mut bits = Bits {
        out,
        len: 0,
        acc: 0,
        n: 0,
        full: false,
    };
    // BFINAL = 1, BTYPE = 01 (фиксированные коды).
    bits.put(1, 1);
    bits.put(1, 2);
    let mut i = 0;
    while i < input.len() {
        let mut best = 0;
        let mut dist = 0;
        if i + MIN_MATCH <= input.len() {
            let h = hash(&input[i..]);
            let cand = work.head[h] as usize;
            work.head[h] = (i + 1) as u32;
            if cand != 0 && i - (cand - 1) <= WINDOW {
                let c = cand - 1;
                let limit = MAX_MATCH.min(input.len() - i);
                let n = input[c..]
                    .iter()
                    .zip(&input[i..i + limit])
                    .take_while(|(a, b)| a == b)
                    .count();
                if n >= MIN_MATCH {
                    best = n;
                    dist = i - c;
                }
            }
        }
        if best == 0 {
            lit(&mut bits, u32::from(input[i]));
            i += 1;
            continue;
        }
        let lc = LEN_BASE.iter().rposition(|&b| usize::from(b) <= best).unwrap_or(0);
        lit(&mut bits, 257 + lc as u32);
        bits.put((best - usize::from(LEN_BASE[lc])) as u32, u32::from(LEN_EXTRA[lc]));
        let dc = DIST_BASE.iter().rposition(|&b| usize::from(b) <= dist).unwrap_or(0);
        bits.code(dc as u32, 5);
        bits.put((dist - usize::from(DIST_BASE[dc])) as u32, u32::from(DIST_EXTRA[dc]));
        // Позиции внутри совпадения — тоже в хеш: следующие совпадения находятся чаще.
        for j in i + 1..(i + best).min(input.len().saturating_sub(MIN_MATCH - 1)) {
            work.head[hash(&input[j..])] = (j + 1) as u32;
        }
        i += best;
    }
    lit(&mut bits, 256);
    bits.finish()
}
