// SPDX-License-Identifier: Apache-2.0
//! Наборы VFAT и exFAT. Ссылки хранят номер объекта, не позицию
//! короткой записи. Перемещение внутри каталога сохраняет этот номер.
use super::super::names;
use super::*;

const VFAT_POS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

pub(super) fn legal(name: &str, extended: bool) -> Result<()> {
    file::name(name.as_bytes())?;
    if !extended && (name.ends_with([' ', '.']) || name.contains('\u{ffff}'))
        || name.chars().any(|c| c < ' ' || r#""*/:<>?\|"#.contains(c))
    {
        return Err(Status::Invalid);
    }
    Ok(())
}

pub(super) struct Group {
    pub rows: [Row; 21],
    pub len: usize,
}
impl Group {
    pub const fn empty() -> Self {
        Self {
            rows: [[0; 32]; 21],
            len: 0,
        }
    }
    pub fn push(&mut self, row: Row) -> Result<()> {
        *self.rows.get_mut(self.len).ok_or(Status::Corrupt)? = row;
        self.len += 1;
        Ok(())
    }

    fn checksum(&self) -> u16 {
        let mut sum = 0u16;
        for (i, &byte) in self.rows[..self.len].iter().flatten().enumerate() {
            if i != 2 && i != 3 {
                sum = sum.rotate_right(1).wrapping_add(u16::from(byte));
            }
        }
        sum
    }

    pub fn parse(&self, upper: &[u16], extended: bool) -> Result<Node> {
        if self.len == 0 {
            return Err(Status::Corrupt);
        }
        let mut n = Node {
            span: self.len as u8,
            ..Node::EMPTY
        };
        if extended {
            let primary = &self.rows[0];
            let stream = &self.rows[1];
            let units = usize::from(stream[3]);
            if self.len < 3
                || primary[0] != 0x85
                || usize::from(primary[1]) + 1 != self.len
                || word(primary, 2) != self.checksum()
                || stream[0] != 0xc0
                || !matches!(stream[1], 1 | 3)
                || units == 0
                || self.len != 2 + units.div_ceil(15)
                || word(primary, 4) & !0x37 != 0
            {
                return Err(Status::Corrupt);
            }
            let mut raw = [0u16; 255];
            // Значащие элементы задаёт NameLength. Остаток последней
            // записи входит в SetChecksum, но не в имя и не в NameHash.
            let mut chars = raw[..units].iter_mut();
            for row in &self.rows[2..self.len] {
                if row[0] != 0xc1 || row[1] != 0 {
                    return Err(Status::Corrupt);
                }
                for at in (2..32).step_by(2) {
                    if let Some(unit) = chars.next() {
                        *unit = word(row, at);
                    }
                }
            }
            if word(stream, 4) != hash(&raw[..units], upper) {
                return Err(Status::Corrupt);
            }
            n.len = names::utf8(&raw[..units], &mut n.name)? as u8;
            n.attrs = primary[4];
            n.first = dword(stream, 20);
            n.flat = stream[1] & 2 != 0;
            n.valid = quad(stream, 8);
            n.size = quad(stream, 24);
            if n.valid > n.size || n.dir() && (n.valid != n.size || n.size > (256 << 20)) {
                return Err(Status::Corrupt);
            }
        } else {
            let row = &self.rows[self.len - 1];
            if row[11] & 0xc8 != 0 || matches!(row[0], 0 | 0xe5 | b'.') {
                return Err(Status::Corrupt);
            }
            let short = names::short(row, &mut n.short);
            n.short_len = short.unwrap_or(0) as u8;
            if self.len > 1 {
                let mut long = names::Long::new();
                for (i, entry) in self.rows[..self.len - 1].iter().enumerate() {
                    let order = (self.len - 1 - i) as u8 | if i == 0 { 0x40 } else { 0 };
                    if entry[0] != order || entry[11] != 0x0f {
                        return Err(Status::Corrupt);
                    }
                    long.push(entry);
                }
                n.len = long.finish(row, &mut n.name).ok_or(Status::Corrupt)? as u8;
            } else {
                let len = short.ok_or(Status::Unsupported)?;
                n.name[..len].copy_from_slice(&n.short[..len]);
                n.len = len as u8;
            }
            n.attrs = row[11];
            n.first = (u32::from(word(row, 20)) << 16) | u32::from(word(row, 26));
            n.size = u64::from(dword(row, 28));
            n.valid = n.size;
            if n.dir() && n.size != 0 {
                return Err(Status::Corrupt);
            }
        }
        legal(file::name(n.name())?, extended).map_err(|_| Status::Corrupt)?;
        Ok(n)
    }

    /// Обновляет только местоположение и размер. Незнакомые сдвиги
    /// времени и метки даты существующего объекта не перезаписываем.
    pub fn describe(&mut self, n: &Node, extended: bool) {
        if extended {
            self.rows[0][4] = n.attrs;
            let stream = &mut self.rows[1];
            stream[1] = if n.flat { 3 } else { 1 };
            put64(stream, 8, n.valid);
            put(stream, 20, n.first);
            put64(stream, 24, n.size);
            let sum = self.checksum();
            half(&mut self.rows[0], 2, sum);
        } else {
            let row = &mut self.rows[self.len - 1];
            row[11] = n.attrs;
            half(row, 20, (n.first >> 16) as u16);
            half(row, 26, n.first as u16);
            put(row, 28, if n.dir() { 0 } else { n.size as u32 });
        }
    }

    pub fn base(&self, extended: bool) -> Row {
        self.rows[if extended { 0 } else { self.len - 1 }]
    }
}

fn hash(units: &[u16], upper: &[u16]) -> u16 {
    let mut sum = 0u16;
    for &u in units {
        for b in upper[usize::from(u)].to_le_bytes() {
            sum = sum.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    sum
}

fn alias_char(b: u8) -> bool {
    b.is_ascii_graphic() && !b"\"*+,./:;<=>?[\\]|".contains(&b)
}

fn short_name(name: &str, number: u32) -> Option<[u8; 11]> {
    let mut short = [b' '; 11];
    let (main, suffix) = name.rsplit_once('.').unwrap_or((name, ""));
    if number == 0 {
        if main.is_empty()
            || main.len() > 8
            || suffix.len() > 3
            || !main.bytes().chain(suffix.bytes()).all(alias_char)
        {
            return None;
        }
        short[..main.len()].copy_from_slice(main.as_bytes());
        short[8..8 + suffix.len()].copy_from_slice(suffix.as_bytes());
    } else {
        let mut end = 8;
        let mut val = number;
        while val != 0 {
            end = usize::checked_sub(end, 1)?;
            short[end] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        end = end.checked_sub(1)?;
        if end == 0 {
            return None;
        }
        short[end] = b'~';
        let fold = |s: &str, dst: &mut [u8]| {
            let mut n = 0;
            for c in s
                .chars()
                .filter(|c| !matches!(c, ' ' | '.'))
                .take(dst.len())
            {
                dst[n] = if c.is_ascii() && alias_char(c as u8) {
                    c as u8
                } else {
                    b'_'
                };
                n += 1;
            }
            n
        };
        let mut stem = fold(main, &mut short[..end]);
        if stem == 0 {
            short[0] = b'_';
            stem = 1;
        }
        // Внутренние пробелы в псевдониме 8.3 недопустимы. Номер
        // следует сразу за основой, включая короткие имена Unicode.
        short.copy_within(end..8, stem);
        short[stem + (8 - end)..8].fill(b' ');
        fold(suffix, &mut short[8..]);
    }
    short.make_ascii_uppercase();
    Some(short)
}

impl<D: Disk> Mounted<'_, D> {
    fn short(&self, p: usize, name: &str, skip: u64) -> Result<([u8; 11], [u8; 12], usize)> {
        for serial in 0..=(NODES as u32 * 2 + 1) {
            let Some(alias) = short_name(name, serial) else {
                continue;
            };
            let mut row = [0; 32];
            row[..11].copy_from_slice(&alias);
            let mut text = [0; 12];
            let len = names::short(&row, &mut text).ok_or(Status::Invalid)?;
            let s = core::str::from_utf8(&text[..len]).map_err(|_| Status::Invalid)?;
            if self
                .search(p, s)?
                .is_none_or(|i| self.w.items[i].id == skip)
            {
                return Ok((alias, text, len));
            }
        }
        Err(Status::Limit)
    }

    pub(super) fn encode(&self, name: &str, n: &mut Node, base: Option<Row>) -> Result<Group> {
        legal(name, self.geo.extended())?;
        n.len = name.len() as u8;
        n.name[..name.len()].copy_from_slice(name.as_bytes());
        let mut buf = [0xffff; 260];
        let mut units = 0;
        for unit in name.encode_utf16() {
            buf[units] = unit;
            units += 1;
        }
        let mut out = Group::empty();
        if self.geo.extended() {
            let mut primary = base.unwrap_or([0; 32]);
            primary[0] = 0x85;
            primary[1] = 1 + units.div_ceil(15) as u8;
            if base.is_none() {
                for pos in [8, 12, 16] {
                    put(&mut primary, pos, 0x0021_0000);
                }
            }
            out.push(primary)?;
            let mut stream = [0; 32];
            stream[0] = 0xc0;
            stream[3] = units as u8;
            half(&mut stream, 4, hash(&buf[..units], &self.w.upper));
            out.push(stream)?;
            for chunk in buf[..units].chunks(15) {
                let mut row = [0; 32];
                row[0] = 0xc1;
                for (i, &unit) in chunk.iter().enumerate() {
                    half(&mut row, i * 2 + 2, unit);
                }
                out.push(row)?;
            }
        } else {
            let (alias, text, len) = self.short(n.parent as usize, name, n.id)?;
            n.short = text;
            n.short_len = len as u8;
            if n.alias() != name.as_bytes() {
                let sum = alias
                    .iter()
                    .fold(0u8, |s, b| s.rotate_right(1).wrapping_add(*b));
                let parts = units.div_ceil(13);
                if !units.is_multiple_of(13) {
                    buf[units] = 0;
                }
                for part in (1..=parts).rev() {
                    let mut row = [0; 32];
                    row[0] = part as u8 | if part == parts { 0x40 } else { 0 };
                    row[11] = 0x0f;
                    row[13] = sum;
                    for (i, &at) in VFAT_POS.iter().enumerate() {
                        half(&mut row, at, buf[(part - 1) * 13 + i]);
                    }
                    out.push(row)?;
                }
            }
            let mut row = base.unwrap_or([0; 32]);
            row[..11].copy_from_slice(&alias);
            row[12] = 0;
            if base.is_none() {
                for pos in [16, 18, 24] {
                    half(&mut row, pos, 0x21);
                }
            }
            out.push(row)?;
        }
        n.span = out.len as u8;
        out.describe(n, self.geo.extended());
        Ok(out)
    }
}
