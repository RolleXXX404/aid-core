// SPDX-License-Identifier: Apache-2.0
//! Геометрия, обе загрузочные области exFAT, активная FAT и FSInfo.
use super::*;

pub(super) fn checksum(sum: u32, byte: u8) -> u32 {
    sum.rotate_right(1).wrapping_add(u32::from(byte))
}

fn read(d: &mut impl Disk, at: u64) -> Result<Sector> {
    if at >= d.sectors() {
        return Err(Status::Corrupt);
    }
    let mut b = [0; SECTOR];
    d.read_sector(at, &mut b)?;
    Ok(b)
}

impl Geometry {
    pub(super) fn read(d: &mut impl Disk, format: Format, access: Access) -> Result<Self> {
        let b = read(d, 0)?;
        if format == Format::ExFat {
            return Self::exfat(d, &b, access);
        }
        let layout = Layout::parse(&b, d.sectors())?;
        let ratio = u64::from(word(&b, 11)) / SECTOR as u64;
        let flags = word(&b, 40);
        let mirror = (flags & 0x80 == 0 && b[16] == 2)
            .then_some(layout.table + ratio * u64::from(dword(&b, 36)));
        let mut info = [0; 2];
        if access == Access::ReadWrite {
            let reserved = u64::from(word(&b, 14));
            let backup = u64::from(word(&b, 50));
            let fsinfo = u64::from(word(&b, 48));
            let has_backup = !matches!(backup, 0 | 65535);
            if has_backup && (backup >= reserved || read(d, backup * ratio)?[11..52] != b[11..52]) {
                return Err(Status::Corrupt);
            }
            if !matches!(fsinfo, 0 | 65535) {
                if fsinfo >= reserved || (has_backup && fsinfo == backup) {
                    return Err(Status::Corrupt);
                }
                for (i, copy) in [0, backup].into_iter().enumerate() {
                    if i != 0 && (!has_backup || copy + fsinfo >= reserved) {
                        break;
                    }
                    let at = (copy + fsinfo) * ratio;
                    let f = read(d, at)?;
                    if dword(&f, 0) == 0x4161_5252
                        && dword(&f, 484) == 0x6141_7272
                        && dword(&f, 508) == 0xaa55_0000
                    {
                        info[i] = at;
                    } else if i == 0 {
                        return Err(Status::Corrupt);
                    }
                }
            }
        }
        Ok(Self {
            layout,
            format,
            mirror,
            info,
        })
    }

    fn exfat(d: &mut impl Disk, b: &Sector, access: Access) -> Result<Self> {
        let shift = b[108];
        let cs = b[109];
        let fats = b[110];
        let bits = word(b, 106);
        let active = bits & 1;
        if b[..3] != [0xeb, 0x76, 0x90]
            || &b[3..11] != b"EXFAT   "
            || b[11..64] != [0; 53]
            || word(b, 510) != 0xaa55
            || word(b, 104) != 0x100
            || !(9..=12).contains(&shift)
            || cs > 25 - shift
            || !matches!(fats, 1 | 2)
            || active >= u16::from(fats)
            || (b[112] > 100 && b[112] != 255)
        {
            return Err(Status::Corrupt);
        }
        if access == Access::ReadWrite {
            if fats != 1 {
                return Err(Status::Unsupported);
            }
            if bits & 0xe != 0 {
                return Err(Status::Corrupt);
            }
        }
        let ratio = 1u64 << (shift - 9);
        let len = quad(b, 72);
        let table = u64::from(dword(b, 80));
        let sectors = u64::from(dword(b, 84));
        let heap = u64::from(dword(b, 88));
        let count = u64::from(dword(b, 92));
        if len < (1 << 20) >> shift
            || len > d.sectors() / ratio
            || table < 24
            || table + sectors * u64::from(fats) > heap
            || sectors * ratio * (SECTOR as u64) < (count + 2) * 4
            || heap >= len
            || count == 0
            || count != ((len - heap) >> cs).min(0xffff_fff5)
        {
            return Err(Status::Corrupt);
        }
        let layout = Layout {
            total: len * ratio,
            table: (table + u64::from(active) * sectors) * ratio,
            data: heap * ratio,
            stride: ratio << cs,
            count,
            root: dword(b, 96),
        };
        layout.first(layout.root)?;
        // Сверяем контрольную сумму каждого региона по его данным.
        // Изменяемые поля VolumeFlags и PercentInUse в неё не входят.
        for start in [0, 12 * ratio] {
            let mut sum = 0u32;
            for i in 0..11 * ratio {
                let buf = read(d, start + i)?;
                if i == 0
                    && (b[..106] != buf[..106]
                        || b[108..112] != buf[108..112]
                        || word(&buf, 510) != 0xaa55)
                {
                    return Err(Status::Corrupt);
                }
                if i >= ratio
                    && i < 9 * ratio
                    && (i + 1).is_multiple_of(ratio)
                    && dword(&buf, 508) != 0xaa55_0000
                {
                    return Err(Status::Corrupt);
                }
                for (off, &byte) in buf.iter().enumerate() {
                    if i != 0 || !matches!(off, 106 | 107 | 112) {
                        sum = checksum(sum, byte);
                    }
                }
            }
            for i in 11 * ratio..12 * ratio {
                if read(d, start + i)?
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .any(|b| u32::from_le_bytes(*b) != sum)
                {
                    return Err(Status::Corrupt);
                }
            }
        }
        Ok(Self {
            layout,
            format: Format::ExFat,
            mirror: None,
            info: [u64::from(active), u64::from(fats)],
        })
    }
}

impl<D: Disk> Mounted<'_, D> {
    pub(super) fn load_tables(&mut self) -> Result<()> {
        let g = self.geo;
        let count = g.layout.count as usize;
        let mut b = [0; SECTOR];
        let sectors = (count + 2).div_ceil(SECTOR / 4);
        for i in 0..sectors {
            self.sector(g.layout.table + i as u64, &mut b)?;
            if i == 0 {
                let media = dword(&b, 0);
                let last = dword(&b, 4);
                if g.extended() {
                    if media != 0xffff_fff8 || last != EOC {
                        return Err(Status::Corrupt);
                    }
                } else if media & 0x0fff_ff00 != 0x0fff_ff00
                    || (last & 0x03ff_ffff) < 0x03ff_fff8
                    || (self.access == Access::ReadWrite && last & 0x0c00_0000 != 0x0c00_0000)
                {
                    return Err(Status::Corrupt);
                }
            }
            for (j, word) in b.as_chunks::<4>().0.iter().enumerate() {
                let c = i * (SECTOR / 4) + j;
                if !(2..count + 2).contains(&c) {
                    continue;
                }
                let raw = u32::from_le_bytes(*word);
                let v = if g.extended() { raw } else { raw & 0x0fff_ffff };
                self.w.links[c - 2] = v;
                if !g.extended() {
                    set(&mut self.w.used, c - 2, v != 0);
                }
            }
        }
        // Сравниваем только значимые 28 бит. Старшие биты каждой
        // копии сохранятся независимо при записи.
        if self.access == Access::ReadWrite
            && let Some(mirror) = g.mirror
        {
            let first = read(&mut self.io, g.layout.table)?;
            for i in 0..sectors {
                self.sector(mirror + i as u64, &mut b)?;
                for (j, word) in b.as_chunks::<4>().0.iter().enumerate() {
                    let c = i * (SECTOR / 4) + j;
                    if c >= count + 2 {
                        break;
                    }
                    let prev = if c < 2 {
                        dword(&first, c * 4) & 0x0fff_ffff
                    } else {
                        self.w.links[c - 2]
                    };
                    if u32::from_le_bytes(*word) & 0x0fff_ffff != prev {
                        return Err(Status::Corrupt);
                    }
                }
            }
        }
        Ok(())
    }
}
