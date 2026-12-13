// SPDX-License-Identifier: Apache-2.0
//! Разбор и проверка исполняемых файлов пользователя (раздел 8.3) без unsafe.
//! Файл — недоверенный ввод: заголовок, сегменты и релокации проверяются целиком
//! до того, как ядро выделит хоть один кадр. Принимаются ELF64 AArch64 PIE
//! (ET_DYN) без сегментов W+X, с неисполняемым стеком и только с релокациями
//! R_AARCH64_RELATIVE.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const ET_DYN: u16 = 3;
const EM_AARCH64: u16 = 183;
const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const R_AARCH64_RELATIVE: u32 = 1027;
const MAX_SEGMENTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    BadMagic,
    NotAarch64Pie,
    Truncated,
    BadSegment,
    Overlap,
    WriteExec,
    ExecStack,
    Interpreter,
    TooManySegments,
    BadRelocation,
    BadEntry,
}

impl ElfError {
    pub const fn describe(self) -> &'static str {
        match self {
            ElfError::BadMagic => "не ELF64 little-endian",
            ElfError::NotAarch64Pie => "нужен AArch64 PIE (ET_DYN)",
            ElfError::Truncated => "файл обрезан",
            ElfError::BadSegment => "сегмент вне файла или filesz > memsz",
            ElfError::Overlap => "сегменты перекрываются",
            ElfError::WriteExec => "сегмент W+X запрещён (W^X)",
            ElfError::ExecStack => "исполняемый стек запрещён",
            ElfError::Interpreter => "PT_INTERP: динамического загрузчика нет",
            ElfError::TooManySegments => "слишком много сегментов",
            ElfError::BadRelocation => "релокация не R_AARCH64_RELATIVE или вне образа",
            ElfError::BadEntry => "точка входа вне исполняемого сегмента",
        }
    }
}

/// Загружаемый сегмент.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub flags: u32,
}

impl Segment {
    pub const fn end(&self) -> u64 {
        self.vaddr + self.memsz
    }
}

/// Проверенная программа.
pub struct Program<'a> {
    data: &'a [u8],
    pub entry: u64,
    segments: [Segment; MAX_SEGMENTS],
    count: usize,
    /// Таблица RELA: (смещение в файле, байт).
    rela: Option<(usize, usize)>,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
}

impl<'a> Program<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Program<'a>, ElfError> {
        if data.get(..4) != Some(b"\x7fELF".as_slice())
            || data.get(4) != Some(&2)
            || data.get(5) != Some(&1)
        {
            return Err(ElfError::BadMagic);
        }
        let t = ElfError::Truncated;
        if u16_at(data, 16).ok_or(t)? != ET_DYN || u16_at(data, 18).ok_or(t)? != EM_AARCH64 {
            return Err(ElfError::NotAarch64Pie);
        }
        let entry = u64_at(data, 24).ok_or(t)?;
        let phoff = u64_at(data, 32).ok_or(t)? as usize;
        let phentsize = u16_at(data, 54).ok_or(t)? as usize;
        let phnum = u16_at(data, 56).ok_or(t)? as usize;
        if phentsize != 56 {
            return Err(ElfError::Truncated);
        }
        let mut p = Program {
            data,
            entry,
            segments: [Segment {
                vaddr: 0,
                memsz: 0,
                offset: 0,
                filesz: 0,
                flags: 0,
            }; MAX_SEGMENTS],
            count: 0,
            rela: None,
        };
        let mut dynamic = None;
        for i in 0..phnum {
            let b = phoff.checked_add(i.checked_mul(56).ok_or(t)?).ok_or(t)?;
            let kind = u32_at(data, b).ok_or(t)?;
            let flags = u32_at(data, b + 4).ok_or(t)?;
            let seg = Segment {
                offset: u64_at(data, b + 8).ok_or(t)?,
                vaddr: u64_at(data, b + 16).ok_or(t)?,
                filesz: u64_at(data, b + 32).ok_or(t)?,
                memsz: u64_at(data, b + 40).ok_or(t)?,
                flags,
            };
            match kind {
                PT_LOAD => {
                    let in_file = seg
                        .offset
                        .checked_add(seg.filesz)
                        .is_some_and(|e| e <= data.len() as u64);
                    if !in_file
                        || seg.filesz > seg.memsz
                        || seg.vaddr.checked_add(seg.memsz).is_none()
                    {
                        return Err(ElfError::BadSegment);
                    }
                    if flags & PF_W != 0 && flags & PF_X != 0 {
                        return Err(ElfError::WriteExec);
                    }
                    *p.segments
                        .get_mut(p.count)
                        .ok_or(ElfError::TooManySegments)? = seg;
                    p.count += 1;
                }
                // Таблица DT_* читается из файла — тоже в его пределах (MDI-08).
                PT_DYNAMIC => {
                    let in_file = seg
                        .offset
                        .checked_add(seg.filesz)
                        .is_some_and(|e| e <= data.len() as u64);
                    if !in_file {
                        return Err(ElfError::BadSegment);
                    }
                    dynamic = Some(seg);
                }
                PT_INTERP => return Err(ElfError::Interpreter),
                PT_GNU_STACK if flags & PF_X != 0 => return Err(ElfError::ExecStack),
                _ => {}
            }
        }
        let segs = &p.segments[..p.count];
        for (i, a) in segs.iter().enumerate() {
            if segs[i + 1..]
                .iter()
                .any(|b| a.vaddr < b.end() && b.vaddr < a.end())
            {
                return Err(ElfError::Overlap);
            }
        }
        // Точка входа — внутри исполняемого сегмента: тогда и `IMAGE_BASE + entry` у загрузчика
        // в пределах образа (MDI-08).
        if !p
            .segments()
            .any(|s| s.flags & PF_X != 0 && s.vaddr <= entry && entry < s.end())
        {
            return Err(ElfError::BadEntry);
        }
        if let Some(d) = dynamic {
            p.rela = p.find_rela(d)?;
        }
        Ok(p)
    }

    /// Таблица RELA из PT_DYNAMIC (DT_RELA — адрес в образе, переводим в смещение файла).
    fn find_rela(&self, dynamic: Segment) -> Result<Option<(usize, usize)>, ElfError> {
        let t = ElfError::Truncated;
        let (mut rela, mut size, mut ent) = (None, 0u64, 24u64);
        // Сегмент в пределах файла (проверено при разборе): сложения не переполняются.
        let start = dynamic.offset as usize;
        let end = start + dynamic.filesz as usize;
        let mut off = start;
        while off + 16 <= end {
            let tag = u64_at(self.data, off).ok_or(t)?;
            let val = u64_at(self.data, off + 8).ok_or(t)?;
            match tag {
                DT_NULL => break,
                DT_RELA => rela = Some(val),
                DT_RELASZ => size = val,
                DT_RELAENT => ent = val,
                _ => {}
            }
            off += 16;
        }
        let Some(addr) = rela else { return Ok(None) };
        if ent != 24 {
            return Err(ElfError::BadRelocation);
        }
        let end = addr.checked_add(size).ok_or(ElfError::BadRelocation)?;
        let seg = self
            .segments()
            .find(|s| s.vaddr <= addr && end <= s.vaddr + s.filesz)
            .ok_or(ElfError::BadRelocation)?;
        let file_off = (addr - seg.vaddr + seg.offset) as usize;
        // Все релокации — RELATIVE и указывают внутрь образа.
        let (lo, hi) = self.span();
        for i in 0..(size / 24) as usize {
            let e = file_off + i * 24;
            let r_offset = u64_at(self.data, e).ok_or(t)?;
            let info = u64_at(self.data, e + 8).ok_or(t)?;
            let inside = r_offset >= lo && r_offset.checked_add(8).is_some_and(|e| e <= hi);
            if info as u32 != R_AARCH64_RELATIVE || !inside {
                return Err(ElfError::BadRelocation);
            }
        }
        Ok(Some((file_off, size as usize)))
    }

    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments[..self.count].iter()
    }

    /// Диапазон адресов образа: от начала первого до конца последнего сегмента.
    pub fn span(&self) -> (u64, u64) {
        let lo = self.segments().map(|s| s.vaddr).min().unwrap_or(0);
        let hi = self.segments().map(|s| s.end()).max().unwrap_or(0);
        (lo, hi)
    }

    /// Байты сегмента из файла (остаток до memsz — нули, .bss).
    pub fn file_bytes(&self, seg: &Segment) -> &'a [u8] {
        let start = seg.offset as usize;
        self.data
            .get(start..start + seg.filesz as usize)
            .unwrap_or(&[])
    }

    /// Релокации R_AARCH64_RELATIVE: (смещение в образе, слагаемое) — уже проверены.
    pub fn relocations(&self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let data = self.data;
        let (start, size) = self.rela.unwrap_or((0, 0));
        (0..size / 24).filter_map(move |i| {
            let e = start + i * 24;
            Some((u64_at(data, e)?, u64_at(data, e + 16)?))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Минимальный ELF: [text RX @0, data RW @0x10000] + PT_DYNAMIC с RELA из `relocs`.
    fn build(text_flags: u32, relocs: &[(u64, u32, u64)], extra: &[(u32, u32)]) -> Vec<u8> {
        let mut d = vec![0u8; 0x2000];
        d[..4].copy_from_slice(b"\x7fELF");
        d[4] = 2;
        d[5] = 1;
        d[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        d[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        d[24..32].copy_from_slice(&0x40u64.to_le_bytes());
        d[32..40].copy_from_slice(&0x40u64.to_le_bytes());
        d[54..56].copy_from_slice(&56u16.to_le_bytes());
        let mut phs: Vec<(u32, u32, u64, u64, u64, u64)> = vec![
            (PT_LOAD, text_flags, 0x1000, 0x0, 0x100, 0x100),
            (PT_LOAD, PF_R | PF_W, 0x1100, 0x1_0000, 0x200, 0x1000),
            (PT_DYNAMIC, PF_R | PF_W, 0x1100, 0x1_0000, 0x40, 0x40),
        ];
        for &(kind, flags) in extra {
            phs.push((kind, flags, 0, 0, 0, 0));
        }
        d[56..58].copy_from_slice(&(phs.len() as u16).to_le_bytes());
        for (i, (kind, flags, off, vaddr, filesz, memsz)) in phs.iter().enumerate() {
            let b = 0x40 + i * 56;
            d[b..b + 4].copy_from_slice(&kind.to_le_bytes());
            d[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
            d[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
            d[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
            d[b + 32..b + 40].copy_from_slice(&filesz.to_le_bytes());
            d[b + 40..b + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        // .dynamic по смещению 0x1100 (vaddr 0x10000): RELA @ vaddr 0x10100.
        let dynamic = [
            (DT_RELA, 0x1_0100u64),
            (DT_RELASZ, 24 * relocs.len() as u64),
            (DT_RELAENT, 24),
            (DT_NULL, 0),
        ];
        for (i, (tag, val)) in dynamic.iter().enumerate() {
            let b = 0x1100 + i * 16;
            d[b..b + 8].copy_from_slice(&tag.to_le_bytes());
            d[b + 8..b + 16].copy_from_slice(&val.to_le_bytes());
        }
        for (i, (off, kind, addend)) in relocs.iter().enumerate() {
            let b = 0x1200 + i * 24;
            d[b..b + 8].copy_from_slice(&off.to_le_bytes());
            d[b + 8..b + 16].copy_from_slice(&u64::from(*kind).to_le_bytes());
            d[b + 16..b + 24].copy_from_slice(&addend.to_le_bytes());
        }
        d
    }

    #[test]
    fn valid_program() {
        let data = build(PF_R | PF_X, &[(0x1_0008, R_AARCH64_RELATIVE, 0x40)], &[]);
        let p = Program::parse(&data).unwrap();
        assert_eq!(p.entry, 0x40);
        assert_eq!(p.segments().count(), 2);
        assert_eq!(p.span(), (0, 0x1_1000));
        assert_eq!(p.relocations().collect::<Vec<_>>(), [(0x1_0008, 0x40)]);
        let text = p.segments().next().unwrap();
        assert_eq!(p.file_bytes(text).len(), 0x100);
    }

    #[test]
    fn rejects_unsafe_programs() {
        assert_eq!(Program::parse(b"nope").err(), Some(ElfError::BadMagic));
        let wx = build(PF_R | PF_W | PF_X, &[], &[]);
        assert_eq!(Program::parse(&wx).err(), Some(ElfError::WriteExec));
        let stack = build(PF_R | PF_X, &[], &[(PT_GNU_STACK, PF_R | PF_W | PF_X)]);
        assert_eq!(Program::parse(&stack).err(), Some(ElfError::ExecStack));
        let interp = build(PF_R | PF_X, &[], &[(PT_INTERP, PF_R)]);
        assert_eq!(Program::parse(&interp).err(), Some(ElfError::Interpreter));
        let abs = build(PF_R | PF_X, &[(0x1_0008, 257, 0)], &[]);
        assert_eq!(
            Program::parse(&abs).err(),
            Some(ElfError::BadRelocation),
            "R_AARCH64_ABS64"
        );
        let outside = build(PF_R | PF_X, &[(0x9_0000, R_AARCH64_RELATIVE, 0)], &[]);
        assert_eq!(
            Program::parse(&outside).err(),
            Some(ElfError::BadRelocation)
        );
    }

    /// Значения, у которых сложение переполнилось бы (MDI-08): отказ, а не паника.
    #[test]
    fn overflowing_fields_are_refused() {
        let base = build(PF_R | PF_X, &[(0x1_0008, R_AARCH64_RELATIVE, 0x40)], &[]);
        // DT_RELASZ огромный: addr + size переполнил бы u64.
        let mut big = base.clone();
        big[0x1100 + 16 + 8..0x1100 + 16 + 16].copy_from_slice(&(u64::MAX - 0x100).to_le_bytes());
        assert_eq!(Program::parse(&big).err(), Some(ElfError::BadRelocation));
        // r_offset у конца адресов: r_offset + 8 переполнил бы u64.
        let edge = build(PF_R | PF_X, &[(u64::MAX - 4, R_AARCH64_RELATIVE, 0)], &[]);
        assert_eq!(Program::parse(&edge).err(), Some(ElfError::BadRelocation));
        // Точка входа вне исполняемого сегмента (в данных) — отказ.
        let mut data_entry = base.clone();
        data_entry[24..32].copy_from_slice(&0x1_0010u64.to_le_bytes());
        assert_eq!(Program::parse(&data_entry).err(), Some(ElfError::BadEntry));
        // PT_DYNAMIC вне файла (смещение у конца usize).
        let mut far = base.clone();
        let ph_dyn = 0x40 + 2 * 56;
        far[ph_dyn + 8..ph_dyn + 16].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        assert_eq!(Program::parse(&far).err(), Some(ElfError::BadSegment));
    }

    #[test]
    fn garbage_never_panics() {
        let data = build(PF_R | PF_X, &[(0x1_0008, R_AARCH64_RELATIVE, 0x40)], &[]);
        for i in 0..0x1300 {
            let mut bad = data.clone();
            bad[i] ^= 0x5a;
            if let Ok(p) = Program::parse(&bad) {
                for s in p.segments() {
                    let _ = p.file_bytes(s);
                }
                let _ = p.relocations().count();
            }
        }
        let mut short = data.clone();
        short.truncate(100);
        assert!(Program::parse(&short).is_err());
    }

    /// Мутационный фаззер (S6): ELF из пакета — недоверенный ввод.
    #[test]
    fn mutational_fuzz_never_panics() {
        let seeds = vec![
            build(PF_R | PF_X, &[(0x1_0008, R_AARCH64_RELATIVE, 0x40)], &[]),
            build(PF_R | PF_X, &[(0x1_0008, R_AARCH64_RELATIVE, 0x40), (0x1_0010, R_AARCH64_RELATIVE, 0x80)], &[]),
            build(PF_R | PF_W, &[], &[]),
        ];
        aid_mutfuzz::run("elf", &seeds, 3000, aid_mutfuzz::as_is, |b| {
            if let Ok(p) = Program::parse(b) {
                for s in p.segments() {
                    let _ = p.file_bytes(s);
                }
                let _ = p.relocations().count();
            }
        });
    }
}
