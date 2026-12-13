// SPDX-License-Identifier: Apache-2.0
//! Минимальный разбор ELF64 (LE): сегменты, секции, RELA — чтобы собрать плоский
//! образ arm64 Image и проверить ядро без внешних утилит.

pub const ET_DYN: u16 = 3;
pub const EM_AARCH64: u16 = 183;
pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const R_AARCH64_RELATIVE: u32 = 1027;

#[derive(Clone, Debug)]
pub struct Segment {
    pub kind: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub kind: u32,
    pub offset: u64,
    pub size: u64,
    pub entsize: u64,
}

pub struct Elf<'a> {
    data: &'a [u8],
    pub kind: u16,
    pub machine: u16,
    pub segments: Vec<Segment>,
    pub sections: Vec<Section>,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(off..off + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(off..off + 8)?.try_into().ok()?))
}

impl<'a> Elf<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Elf<'a>, String> {
        if data.get(..4) != Some(b"\x7fELF".as_slice()) {
            return Err("нет сигнатуры ELF".into());
        }
        if data.get(4) != Some(&2) || data.get(5) != Some(&1) {
            return Err("ожидается ELF64 little-endian".into());
        }
        let bad = || "ELF обрезан".to_string();
        let kind = u16_at(data, 16).ok_or_else(bad)?;
        let machine = u16_at(data, 18).ok_or_else(bad)?;
        let phoff = u64_at(data, 32).ok_or_else(bad)? as usize;
        let shoff = u64_at(data, 40).ok_or_else(bad)? as usize;
        let phentsize = u16_at(data, 54).ok_or_else(bad)? as usize;
        let phnum = u16_at(data, 56).ok_or_else(bad)? as usize;
        let shentsize = u16_at(data, 58).ok_or_else(bad)? as usize;
        let shnum = u16_at(data, 60).ok_or_else(bad)? as usize;
        let shstrndx = u16_at(data, 62).ok_or_else(bad)? as usize;

        let mut segments = Vec::with_capacity(phnum);
        for i in 0..phnum {
            let b = phoff + i * phentsize;
            segments.push(Segment {
                kind: u32_at(data, b).ok_or_else(bad)?,
                offset: u64_at(data, b + 8).ok_or_else(bad)?,
                vaddr: u64_at(data, b + 16).ok_or_else(bad)?,
                filesz: u64_at(data, b + 32).ok_or_else(bad)?,
                memsz: u64_at(data, b + 40).ok_or_else(bad)?,
            });
        }

        let mut raw = Vec::with_capacity(shnum);
        for i in 0..shnum {
            let b = shoff + i * shentsize;
            raw.push((
                u32_at(data, b).ok_or_else(bad)?,
                u32_at(data, b + 4).ok_or_else(bad)?,
                u64_at(data, b + 24).ok_or_else(bad)?,
                u64_at(data, b + 32).ok_or_else(bad)?,
                u64_at(data, b + 56).ok_or_else(bad)?,
            ));
        }
        let strtab = raw.get(shstrndx).map(|s| (s.2 as usize, s.3 as usize));
        let name_of = |off: u32| -> String {
            let Some((base, size)) = strtab else {
                return String::new();
            };
            let bytes = data.get(base..base + size).unwrap_or(&[]);
            let rest = bytes.get(off as usize..).unwrap_or(&[]);
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).into_owned()
        };
        let sections = raw
            .iter()
            .map(|&(name, kind, offset, size, entsize)| Section {
                name: name_of(name),
                kind,
                offset,
                size,
                entsize,
            })
            .collect();
        Ok(Elf {
            data,
            kind,
            machine,
            segments,
            sections,
        })
    }

    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn loads(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().filter(|s| s.kind == PT_LOAD)
    }

    /// Адрес связывания образа: начало первого загружаемого сегмента.
    pub fn origin(&self) -> Option<u64> {
        self.loads().map(|s| s.vaddr).min()
    }

    /// Размер образа в памяти вместе с .bss — его должен покрывать image_size.
    pub fn mem_size(&self) -> u64 {
        let origin = self.origin().unwrap_or(0);
        self.loads()
            .map(|s| s.vaddr + s.memsz - origin)
            .max()
            .unwrap_or(0)
    }

    /// Плоский образ: байты PT_LOAD по их адресам от начала образа (без .bss).
    pub fn flatten(&self) -> Result<Vec<u8>, String> {
        let origin = self.origin().ok_or("нет загружаемых сегментов")?;
        let end = self
            .loads()
            .map(|s| s.vaddr + s.filesz - origin)
            .max()
            .unwrap_or(0) as usize;
        if end > 64 << 20 {
            return Err(format!("образ подозрительно велик: {end} байт"));
        }
        let mut out = vec![0u8; end];
        for s in self.loads() {
            let src = self
                .data
                .get(s.offset as usize..(s.offset + s.filesz) as usize)
                .ok_or("сегмент выходит за пределы файла")?;
            let at = (s.vaddr - origin) as usize;
            out[at..at + s.filesz as usize].copy_from_slice(src);
        }
        Ok(out)
    }

    /// Типы динамических релокаций и их число.
    pub fn rela_types(&self) -> Vec<(u32, usize)> {
        let mut counts: Vec<(u32, usize)> = Vec::new();
        for s in self
            .sections
            .iter()
            .filter(|s| s.kind == SHT_RELA && s.entsize == 24)
        {
            let bytes = self
                .data
                .get(s.offset as usize..(s.offset + s.size) as usize)
                .unwrap_or(&[]);
            for entry in bytes.as_chunks::<24>().0 {
                let info = u64::from_le_bytes(entry[8..16].try_into().expect("8 байт"));
                let kind = info as u32;
                match counts.iter_mut().find(|(k, _)| *k == kind) {
                    Some((_, n)) => *n += 1,
                    None => counts.push((kind, 1)),
                }
            }
        }
        counts
    }
}

/// Поля заголовка arm64 Image в плоском образе.
#[derive(Debug, PartialEq, Eq)]
pub struct ImageHeader {
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
}

pub fn image_header(img: &[u8]) -> Result<ImageHeader, String> {
    if u32_at(img, 0x38) != Some(0x644d_5241) {
        return Err("нет магии ARM\\x64 по смещению 0x38".into());
    }
    let header = ImageHeader {
        text_offset: u64_at(img, 8).ok_or("обрезан")?,
        image_size: u64_at(img, 16).ok_or("обрезан")?,
        flags: u64_at(img, 24).ok_or("обрезан")?,
    };
    if header.image_size < img.len() as u64 {
        return Err(format!(
            "image_size {:#x} меньше файла {:#x}",
            header.image_size,
            img.len()
        ));
    }
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ELF с двумя PT_LOAD (0 и 0x100) и секцией RELA из двух записей.
    fn sample() -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        d[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        d[32..40].copy_from_slice(&0x40u64.to_le_bytes()); // phoff
        d[40..48].copy_from_slice(&0x200u64.to_le_bytes()); // shoff
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        d[56..58].copy_from_slice(&2u16.to_le_bytes());
        d[58..60].copy_from_slice(&64u16.to_le_bytes());
        d[60..62].copy_from_slice(&3u16.to_le_bytes());
        d[62..64].copy_from_slice(&2u16.to_le_bytes()); // shstrndx
        for (i, (off, vaddr, size)) in [(0x300u64, 0u64, 8u64), (0x308, 0x100, 4)]
            .iter()
            .enumerate()
        {
            let b = 0x40 + i * 56;
            d[b..b + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            d[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
            d[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
            d[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
            d[b + 40..b + 48].copy_from_slice(&(size + 16).to_le_bytes());
        }
        d[0x300..0x308].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        d[0x308..0x30c].copy_from_slice(&[9, 9, 9, 9]);
        // Секция 1: .rela.dyn (2 записи), секция 2: .shstrtab.
        let names = b"\0.rela.dyn\0.shstrtab\0";
        d[0x380..0x380 + names.len()].copy_from_slice(names);
        let rela = 0x200 + 64;
        d[rela..rela + 4].copy_from_slice(&1u32.to_le_bytes());
        d[rela + 4..rela + 8].copy_from_slice(&SHT_RELA.to_le_bytes());
        d[rela + 24..rela + 32].copy_from_slice(&0x3a0u64.to_le_bytes());
        d[rela + 32..rela + 40].copy_from_slice(&48u64.to_le_bytes());
        d[rela + 56..rela + 64].copy_from_slice(&24u64.to_le_bytes());
        let strs = 0x200 + 128;
        d[strs..strs + 4].copy_from_slice(&11u32.to_le_bytes());
        d[strs + 4..strs + 8].copy_from_slice(&3u32.to_le_bytes());
        d[strs + 24..strs + 32].copy_from_slice(&0x380u64.to_le_bytes());
        d[strs + 32..strs + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        d[0x3a8..0x3ac].copy_from_slice(&R_AARCH64_RELATIVE.to_le_bytes());
        d[0x3c0..0x3c4].copy_from_slice(&257u32.to_le_bytes()); // R_AARCH64_ABS64
        d
    }

    #[test]
    fn parse_flatten_rela() {
        let data = sample();
        let elf = Elf::parse(&data).unwrap();
        assert_eq!((elf.kind, elf.machine), (ET_DYN, EM_AARCH64));
        assert!(elf.section(".rela.dyn").is_some());
        let flat = elf.flatten().unwrap();
        assert_eq!(flat.len(), 0x104);
        assert_eq!(&flat[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&flat[0x100..], &[9, 9, 9, 9]);
        assert_eq!(elf.rela_types(), [(R_AARCH64_RELATIVE, 1), (257, 1)]);
        assert_eq!((elf.origin(), elf.mem_size()), (Some(0), 0x114));

        let mut shifted = data.clone();
        for i in 0..2 {
            let b = 0x40 + i * 56 + 16;
            let v = u64::from_le_bytes(shifted[b..b + 8].try_into().unwrap()) + 0x1000_0000;
            shifted[b..b + 8].copy_from_slice(&v.to_le_bytes());
        }
        let elf = Elf::parse(&shifted).unwrap();
        assert_eq!(elf.origin(), Some(0x1000_0000));
        assert_eq!(elf.flatten().unwrap(), flat);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Elf::parse(b"not an elf").is_err());
        let mut img = vec![0u8; 64];
        assert!(image_header(&img).is_err());
        img[0x38..0x3c].copy_from_slice(&0x644d_5241u32.to_le_bytes());
        img[16..24].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(image_header(&img).unwrap().image_size, 0x1000);
    }
}
