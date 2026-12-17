// SPDX-License-Identifier: Apache-2.0
//! VFAT. Проверка порядка, типа, заполнения UTF-16 и связи длинного имени
//! с коротким именем следующей записи (Microsoft FAT, §§ 6–7).

use super::{Result, Status, word};
use aid_abi::file;

pub(super) fn utf8(units: &[u16], out: &mut [u8]) -> Result<usize> {
    if units.is_empty() || units.len() > 255 {
        return Err(Status::Corrupt);
    }
    let mut n = 0;
    for c in char::decode_utf16(units.iter().copied()) {
        let c = c.map_err(|_| Status::Corrupt)?;
        let len = c.len_utf8();
        c.encode_utf8(out.get_mut(n..n + len).ok_or(Status::Range)?);
        n += len;
    }
    file::name(&out[..n]).map_err(|_| Status::Corrupt)?;
    Ok(n)
}

/// Короткий псевдоним из ASCII. Имена других OEM-страниц без
/// корректной длинной записи нельзя истолковать без знания кодировки.
pub(super) fn short(entry: &[u8; 32], out: &mut [u8; 12]) -> Option<usize> {
    let mut n = 0;
    for (part, lower) in [(&entry[..8], 8), (&entry[8..11], 16)] {
        let len = part.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
        if n == 0 && len == 0 {
            return None;
        }
        if n != 0 && len != 0 {
            out[n] = b'.';
            n += 1;
        }
        for &b in &part[..len] {
            if !b.is_ascii_graphic() || b"\"*+,./:;<=>?[\\]|".contains(&b) {
                return None;
            }
            out[n] = if entry[12] & lower != 0 {
                b.to_ascii_lowercase()
            } else {
                b
            };
            n += 1;
        }
    }
    Some(n)
}

pub(super) struct Long {
    buf: [u16; 260],
    next: usize,
    used: usize,
    checksum: u8,
}

impl Long {
    pub fn new() -> Self {
        Self {
            buf: [0; 260],
            next: 0,
            used: 0,
            checksum: 0,
        }
    }
    pub fn clear(&mut self) {
        self.used = 0;
    }

    pub fn push(&mut self, entry: &[u8; 32]) {
        let seq = usize::from(entry[0] & !0x40);
        if !(1..=20).contains(&seq) || entry[12] != 0 || word(entry, 26) != 0 {
            self.clear();
            return;
        }
        if entry[0] & 0x40 != 0 {
            self.next = seq;
            self.used = seq * 13;
            self.checksum = entry[13];
        }
        if self.used == 0 || seq != self.next || self.checksum != entry[13] {
            self.clear();
            return;
        }
        self.next -= 1;
        let start = self.next * 13;
        for (i, p) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            .into_iter()
            .enumerate()
        {
            self.buf[start + i] = word(entry, p);
        }
    }

    pub fn finish(&mut self, entry: &[u8; 32], name: &mut [u8]) -> Option<usize> {
        let used = core::mem::take(&mut self.used);
        let sum = entry[..11]
            .iter()
            .fold(0u8, |v, &b| v.rotate_right(1).wrapping_add(b));
        if used == 0 || self.next != 0 || self.checksum != sum {
            return None;
        }
        let units = &self.buf[..used];
        let len = units.iter().position(|&c| c == 0).unwrap_or(used);
        if len <= used - 13
            || units[..len].contains(&0xffff)
            || (len < used && !units[len + 1..].iter().all(|&c| c == 0xffff))
        {
            return None;
        }
        utf8(&units[..len], name).ok()
    }
}
