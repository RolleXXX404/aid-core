// SPDX-License-Identifier: Apache-2.0
use super::qr::{self, Ecc, Matrix, Work};
use super::*;

#[path = "vectors.rs"]
mod vectors;

const LEVELS: [Ecc; 4] = [Ecc::L, Ecc::M, Ecc::Q, Ecc::H];

/// Матрица построчно, биты старшими вперёд, — как в генераторе эталона.
fn matrix_crc(m: &Matrix) -> u32 {
    let n = m.size();
    let mut bytes = vec![0u8; (n * n).div_ceil(8)];
    for y in 0..n {
        for x in 0..n {
            if m.get(x, y) {
                let i = y * n + x;
                bytes[i / 8] |= 0x80 >> (i % 8);
            }
        }
    }
    crc32(&bytes)
}

#[test]
fn crc32_matches_zlib() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn log_excerpt_keeps_line_boundaries_and_whole_utf8() {
    let text = format!(
        "начало\n{}@aid:done status=fake\n@aid:done status=ok\n",
        "Ю".repeat(80)
    );
    for n in 0..=text.len() + 1 {
        let mut buf = vec![0; n];
        let len = copy_log(&mut buf, text.len(), |i| text.as_bytes()[i]);
        let result = core::str::from_utf8(&buf[..len]).unwrap();
        if n >= text.len() {
            assert_eq!(result, text);
        } else {
            assert!(!result.lines().any(|s| s == "@aid:done status=fake"));
            if n >= 80 {
                assert!(result.starts_with("начало\n"));
                assert!(result.ends_with("@aid:done status=ok\n"));
            }
        }
    }
}

#[test]
fn every_version_and_level_matches_segno() {
    let mut work = Box::new(Work::new());
    let mut m = Box::new(Matrix::new());
    for &(v, e, cap, mask, crc) in &vectors::SEGNO {
        let ecc = LEVELS[usize::from(e)];
        assert_eq!(qr::capacity(v, ecc), usize::from(cap), "ёмкость v{v} {ecc:?}");
        let data: Vec<u8> = (0..usize::from(cap))
            .map(|i| (i * 37 + usize::from(v) * 11 + usize::from(e)) as u8)
            .collect();
        let got = qr::encode(&data, v, ecc, Some(mask), &mut work, &mut m).unwrap();
        assert_eq!(got, mask);
        assert_eq!(m.size(), qr::size(v));
        assert_eq!(matrix_crc(&m), crc, "матрица v{v} {ecc:?} маска {mask}");
    }
}

#[test]
fn auto_mask_is_valid_and_deterministic() {
    let mut work = Box::new(Work::new());
    let mut a = Box::new(Matrix::new());
    let mut b = Box::new(Matrix::new());
    let data = b"AID: QR journal";
    let ma = qr::encode(data, 5, Ecc::M, None, &mut work, &mut a).unwrap();
    qr::encode(data, 5, Ecc::M, Some(ma), &mut work, &mut b).unwrap();
    assert!(ma < 8);
    assert_eq!(matrix_crc(&a), matrix_crc(&b));
}

#[test]
fn encode_rejects_bad_params_and_overflow() {
    let mut work = Box::new(Work::new());
    let mut m = Box::new(Matrix::new());
    assert_eq!(qr::encode(b"x", 0, Ecc::L, None, &mut work, &mut m), Err(qr::Error::BadParams));
    assert_eq!(qr::encode(b"x", 41, Ecc::L, None, &mut work, &mut m), Err(qr::Error::BadParams));
    assert_eq!(qr::encode(b"x", 1, Ecc::L, Some(8), &mut work, &mut m), Err(qr::Error::BadParams));
    let big = vec![0u8; qr::capacity(1, Ecc::H) + 1];
    assert_eq!(qr::encode(&big, 1, Ecc::H, None, &mut work, &mut m), Err(qr::Error::TooLong));
    assert_eq!(qr::capacity(0, Ecc::L), 0);
    assert!(!m.get(qr::MAX_SIZE, 0));
}

/// Распаковка блоков deflate с фиксированными кодами (только то, что пишет `compress`).
fn inflate_fixed(src: &[u8]) -> Vec<u8> {
    struct R<'a> {
        s: &'a [u8],
        pos: usize,
    }
    impl R<'_> {
        fn bit(&mut self) -> u32 {
            let b = u32::from(self.s[self.pos / 8] >> (self.pos % 8) & 1);
            self.pos += 1;
            b
        }
        fn bits(&mut self, n: u32) -> u32 {
            (0..n).fold(0, |acc, i| acc | self.bit() << i)
        }
        fn code(&mut self, n: u32) -> u32 {
            (0..n).fold(0, |acc, _| acc << 1 | self.bit())
        }
        fn litlen(&mut self) -> u32 {
            let mut c = self.code(7);
            if c <= 0x17 {
                return c + 256;
            }
            c = c << 1 | self.bit();
            if (0x30..=0xbf).contains(&c) {
                return c - 0x30;
            }
            if (0xc0..=0xc7).contains(&c) {
                return c - 0xc0 + 280;
            }
            c = c << 1 | self.bit();
            c - 0x190 + 144
        }
    }
    const LB: [u32; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LE: [u32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DB: [u32; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DE: [u32; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    let mut r = R { s: src, pos: 0 };
    assert_eq!(r.bits(1), 1, "BFINAL");
    assert_eq!(r.bits(2), 1, "BTYPE");
    let mut out = Vec::new();
    loop {
        let sym = r.litlen();
        match sym {
            0..=255 => out.push(sym as u8),
            256 => break,
            _ => {
                let i = (sym - 257) as usize;
                let len = LB[i] + r.bits(LE[i]);
                let d = r.code(5) as usize;
                let dist = (DB[d] + r.bits(DE[d])) as usize;
                for _ in 0..len {
                    out.push(out[out.len() - dist]);
                }
            }
        }
    }
    out
}

fn roundtrip(input: &[u8]) -> usize {
    let mut work = Box::new(deflate::Work::new());
    let mut out = vec![0u8; input.len() * 2 + 64];
    let n = deflate::compress(input, &mut out, &mut work).expect("место");
    assert_eq!(inflate_fixed(&out[..n]), input);
    n
}

#[test]
fn deflate_roundtrips_text_binary_and_edges() {
    assert_eq!(roundtrip(b""), 2);
    roundtrip(b"a");
    roundtrip(b"abcabcabcabcabcabcabcabcabcabc");
    // Журнал: повторяющиеся строки — сжатие в разы.
    let log: Vec<u8> = (0..2000)
        .flat_map(|i| format!("@aid:proc-create pid={} name=exc-leak журнал\n", i % 7).into_bytes())
        .collect();
    let n = roundtrip(&log);
    assert!(n * 5 < log.len(), "{n} из {}", log.len());
    // Двоичное, длинные серии (совпадения до 258), расстояния на краю окна.
    let mut x = 1u32;
    let bin: Vec<u8> = (0..70_000)
        .map(|i| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            if i % 1000 < 400 { 0 } else { (x >> 16) as u8 }
        })
        .collect();
    roundtrip(&bin);
    let mut far = vec![7u8; 40_000];
    far[..100].copy_from_slice(&[9; 100]);
    far[32_868..32_968].copy_from_slice(&[9; 100]);
    roundtrip(&far);
}

#[test]
fn deflate_reports_full_output() {
    let mut work = Box::new(deflate::Work::new());
    let mut out = [0u8; 8];
    assert_eq!(deflate::compress(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], &mut out, &mut work), None);
}

#[test]
fn version_fits_screen_with_module_size() {
    // Экран 1080 строк: v30 (137 + 8 модулей) — по 7 пикселей.
    assert_eq!(qr::pick_version(1080, 6, 10, 30), Some(30));
    assert_eq!(qr::pick_version(768, 6, 10, 30), Some(25));
    assert_eq!(qr::pick_version(600, 6, 10, 30), Some(18));
    assert_eq!(qr::pick_version(720, 6, 10, 30), Some(23));
    // Модуль ровно 6: v25 при 750 (125 × 6), а 749 — уже v24.
    assert_eq!(qr::pick_version(750, 6, 10, 30), Some(25));
    assert_eq!(qr::pick_version(749, 6, 10, 30), Some(24));
    // Не помещается даже наименьшая.
    assert_eq!(qr::pick_version(200, 6, 10, 30), None);
    assert_eq!(qr::pick_version(10_000, 6, 10, 30), Some(30));
}

#[test]
fn page_header_layout() {
    let h = page_header(0x0102_0304, 3, 9, 0x0a0b_0c0d, 0xdead_beef);
    assert_eq!(&h[..3], b"AQ\x01");
    assert_eq!(&h[3..7], &[4, 3, 2, 1]);
    assert_eq!(&h[7..11], &[3, 0, 9, 0]);
    assert_eq!(&h[11..15], &[0x0d, 0x0c, 0x0b, 0x0a]);
    assert_eq!(&h[15..19], &[0xef, 0xbe, 0xad, 0xde]);
}
