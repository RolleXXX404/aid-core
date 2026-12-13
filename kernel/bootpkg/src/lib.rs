// SPDX-License-Identifier: Apache-2.0
//! Загрузочный пакет AID (разделы 5.3, 5.4) без unsafe: ELF корневой задачи и прочих
//! программ, позже — манифест и драйверы. Пакет приносит загрузчик (в QEMU — `-initrd`),
//! ядро находит его по `/chosen/linux,initrd-*` и разбирает здесь — как недоверенный
//! ввод: каждое поле проверяется, паник нет.
//!
//! Формат (little-endian): заголовок 32 байта — `magic: [u8; 8]`, `size: u32`,
//! `count: u32`, 16 байт резерва (нули); затем `count` записей по 64 байта — `name:
//! [u8; 40]` (UTF-8, добит нулями), `kind: u32`, `flags: u32` (0), `offset: u64`,
//! `size: u64`; затем данные, каждый блок выровнен на 16 и не пересекается с другими.
#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]

pub const MAGIC: [u8; 8] = *b"AIDPKG\0\x01";
pub const HEADER_BYTES: usize = 32;
pub const ENTRY_BYTES: usize = 64;
pub const NAME_BYTES: usize = 40;
pub const MAX_ENTRIES: usize = 64;
/// Выравнивание блоков данных.
pub const ALIGN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Kind {
    /// Программа: ELF64 AArch64 static-PIE.
    Program = 1,
    /// Системный манифест (Приложение A).
    Manifest = 2,
    Data = 3,
}

impl Kind {
    const fn from_u32(v: u32) -> Option<Kind> {
        match v {
            1 => Some(Kind::Program),
            2 => Some(Kind::Manifest),
            3 => Some(Kind::Data),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgError {
    TooShort,
    BadMagic,
    BadSize,
    TooManyEntries,
    BadName,
    DuplicateName,
    BadKind,
    /// Ненулевые резервные поля или флаги.
    Reserved,
    OutOfBounds,
    Misaligned,
    Overlap,
}

impl PkgError {
    pub const fn describe(self) -> &'static str {
        match self {
            PkgError::TooShort => "короче заголовка",
            PkgError::BadMagic => "не загрузочный пакет AID (магия)",
            PkgError::BadSize => "размер в заголовке не совпадает",
            PkgError::TooManyEntries => "записей больше 64",
            PkgError::BadName => "имя пустое или не UTF-8",
            PkgError::DuplicateName => "повторяющееся имя",
            PkgError::BadKind => "неизвестный вид записи",
            PkgError::Reserved => "ненулевые резервные поля",
            PkgError::OutOfBounds => "данные за границей пакета",
            PkgError::Misaligned => "данные не выровнены на 16",
            PkgError::Overlap => "блоки данных пересекаются",
        }
    }
}

/// Запись пакета.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: Kind,
    pub data: &'a [u8],
}

/// Проверенный пакет.
#[derive(Clone, Copy, Debug)]
pub struct Package<'a> {
    data: &'a [u8],
    count: usize,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from(u32_at(b, off)) | (u64::from(u32_at(b, off + 4)) << 32)
}

/// Имя из поля: UTF-8 до первого нуля, дальше — только нули.
fn name_of(field: &[u8]) -> Result<&str, PkgError> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if len == 0 || field[len..].iter().any(|&b| b != 0) {
        return Err(PkgError::BadName);
    }
    core::str::from_utf8(&field[..len]).map_err(|_| PkgError::BadName)
}

impl<'a> Package<'a> {
    /// Разобрать и проверить пакет целиком; дальше доступ к записям не падает.
    pub fn parse(data: &'a [u8]) -> Result<Package<'a>, PkgError> {
        if data.len() < HEADER_BYTES {
            return Err(PkgError::TooShort);
        }
        if data[..8] != MAGIC {
            return Err(PkgError::BadMagic);
        }
        let size = u32_at(data, 8) as usize;
        if size < HEADER_BYTES || size > data.len() {
            return Err(PkgError::BadSize);
        }
        let data = &data[..size];
        if data[16..32].iter().any(|&b| b != 0) {
            return Err(PkgError::Reserved);
        }
        let count = u32_at(data, 12) as usize;
        if count > MAX_ENTRIES {
            return Err(PkgError::TooManyEntries);
        }
        let table_end = HEADER_BYTES + count * ENTRY_BYTES;
        if table_end > size {
            return Err(PkgError::OutOfBounds);
        }
        let pkg = Package { data, count };
        for i in 0..count {
            let rec = pkg.record(i);
            let name = name_of(&rec[..NAME_BYTES])?;
            Kind::from_u32(u32_at(rec, 40)).ok_or(PkgError::BadKind)?;
            if u32_at(rec, 44) != 0 {
                return Err(PkgError::Reserved);
            }
            let (off, len) = (u64_at(rec, 48), u64_at(rec, 56));
            let end = off.checked_add(len).ok_or(PkgError::OutOfBounds)?;
            if off < table_end as u64 || end > size as u64 {
                return Err(PkgError::OutOfBounds);
            }
            if off % ALIGN as u64 != 0 {
                return Err(PkgError::Misaligned);
            }
            for j in 0..i {
                let other = pkg.record(j);
                if name_of(&other[..NAME_BYTES]) == Ok(name) {
                    return Err(PkgError::DuplicateName);
                }
                let (o_off, o_len) = (u64_at(other, 48), u64_at(other, 56));
                if len != 0 && o_len != 0 && off < o_off + o_len && o_off < end {
                    return Err(PkgError::Overlap);
                }
            }
        }
        Ok(pkg)
    }

    fn record(&self, i: usize) -> &'a [u8] {
        let start = HEADER_BYTES + i * ENTRY_BYTES;
        &self.data[start..start + ENTRY_BYTES]
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Запись `i` (проверена в `parse`).
    pub fn get(&self, i: usize) -> Option<Entry<'a>> {
        if i >= self.count {
            return None;
        }
        let rec = self.record(i);
        let (off, len) = (u64_at(rec, 48) as usize, u64_at(rec, 56) as usize);
        Some(Entry {
            name: name_of(&rec[..NAME_BYTES]).ok()?,
            kind: Kind::from_u32(u32_at(rec, 40))?,
            data: self.data.get(off..off + len)?,
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + '_ {
        (0..self.count).filter_map(|i| self.get(i))
    }

    pub fn find(&self, name: &str) -> Option<Entry<'a>> {
        self.entries().find(|e| e.name == name)
    }
}

/// Собрать пакет (aidctl на хосте).
#[cfg(any(test, feature = "std"))]
pub fn build(entries: &[(&str, Kind, &[u8])]) -> Result<Vec<u8>, PkgError> {
    if entries.len() > MAX_ENTRIES {
        return Err(PkgError::TooManyEntries);
    }
    let align = |v: usize| v.div_ceil(ALIGN) * ALIGN;
    let mut out = vec![0u8; align(HEADER_BYTES + entries.len() * ENTRY_BYTES)];
    let mut records = Vec::new();
    for (name, kind, data) in entries {
        if name.is_empty() || name.len() > NAME_BYTES || name.as_bytes().contains(&0) {
            return Err(PkgError::BadName);
        }
        let off = out.len();
        out.extend_from_slice(data);
        out.resize(align(out.len()), 0);
        records.push((*name, *kind, off as u64, data.len() as u64));
    }
    let size = u32::try_from(out.len()).map_err(|_| PkgError::BadSize)?;
    out[..8].copy_from_slice(&MAGIC);
    out[8..12].copy_from_slice(&size.to_le_bytes());
    out[12..16].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for (i, (name, kind, off, len)) in records.iter().enumerate() {
        let rec = &mut out[HEADER_BYTES + i * ENTRY_BYTES..HEADER_BYTES + (i + 1) * ENTRY_BYTES];
        rec[..name.len()].copy_from_slice(name.as_bytes());
        rec[40..44].copy_from_slice(&(*kind as u32).to_le_bytes());
        rec[48..56].copy_from_slice(&off.to_le_bytes());
        rec[56..64].copy_from_slice(&len.to_le_bytes());
    }
    // Проверка своим же разбором: собранное обязано читаться.
    Package::parse(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        build(&[
            ("init", Kind::Program, b"\x7fELF-init"),
            ("echo", Kind::Program, b"\x7fELF-echo-longer"),
            ("manifest", Kind::Manifest, b""),
        ])
        .unwrap()
    }

    #[test]
    fn roundtrip_and_find() {
        let bytes = sample();
        let p = Package::parse(&bytes).unwrap();
        assert_eq!(p.len(), 3);
        let echo = p.find("echo").unwrap();
        assert_eq!(
            (echo.kind, echo.data),
            (Kind::Program, &b"\x7fELF-echo-longer"[..])
        );
        assert_eq!(p.find("manifest").unwrap().data.len(), 0);
        assert!(p.find("nope").is_none());
        assert!(p.get(3).is_none());
        let names: Vec<&str> = p.entries().map(|e| e.name).collect();
        assert_eq!(names, ["init", "echo", "manifest"]);
    }

    #[test]
    fn rejects_corruption() {
        let good = sample();
        let check = |f: &dyn Fn(&mut Vec<u8>), want: PkgError| {
            let mut b = good.clone();
            f(&mut b);
            assert_eq!(Package::parse(&b).map(|_| ()), Err(want));
        };
        check(&|b| b.truncate(10), PkgError::TooShort);
        check(&|b| b[0] = b'X', PkgError::BadMagic);
        check(
            &|b| b[8..12].copy_from_slice(&u32::MAX.to_le_bytes()),
            PkgError::BadSize,
        );
        check(&|b| b[20] = 1, PkgError::Reserved);
        check(
            &|b| b[12..16].copy_from_slice(&65u32.to_le_bytes()),
            PkgError::TooManyEntries,
        );
        let rec = |i: usize| HEADER_BYTES + i * ENTRY_BYTES;
        check(&|b| b[rec(0)] = 0, PkgError::BadName);
        check(
            &|b| b[rec(0)..rec(0) + 4].copy_from_slice(b"echo"),
            PkgError::DuplicateName,
        );
        check(&|b| b[rec(1) + 40] = 9, PkgError::BadKind);
        check(&|b| b[rec(1) + 44] = 1, PkgError::Reserved);
        check(
            &|b| b[rec(1) + 56..rec(1) + 64].copy_from_slice(&u64::MAX.to_le_bytes()),
            PkgError::OutOfBounds,
        );
        // У init 9 байт данных в блоке на 16: сдвиг на байт остаётся в границах.
        check(&|b| b[rec(0) + 48] += 1, PkgError::Misaligned);
        check(
            &|b| {
                let first = b[rec(0) + 48..rec(0) + 56].to_vec();
                b[rec(1) + 48..rec(1) + 56].copy_from_slice(&first);
            },
            PkgError::Overlap,
        );
        check(
            &|b| b[rec(0) + 48..rec(0) + 56].copy_from_slice(&0u64.to_le_bytes()),
            PkgError::OutOfBounds,
        );
    }

    #[test]
    fn build_checks_names() {
        assert_eq!(build(&[("", Kind::Data, b"x")]), Err(PkgError::BadName));
        let long = "x".repeat(41);
        assert_eq!(
            build(&[(long.as_str(), Kind::Data, b"x")]),
            Err(PkgError::BadName)
        );
        assert_eq!(
            build(&[("a", Kind::Data, b"1"), ("a", Kind::Data, b"2")]),
            Err(PkgError::DuplicateName)
        );
    }

    /// Мутационный фаззер (S6): пакет с тома или из `-initrd` — недоверенный ввод.
    #[test]
    fn mutational_fuzz_never_panics() {
        let seeds = vec![sample(), build(&[("a", Kind::Data, b"")]).unwrap()];
        aid_mutfuzz::run("bootpkg", &seeds, 3000, aid_mutfuzz::as_is, |b| {
            if let Ok(p) = Package::parse(b) {
                for i in 0..=p.len() {
                    let _ = p.get(i);
                }
                for e in p.entries() {
                    let _ = p.find(e.name);
                }
                let _ = p.find("init");
            }
        });
    }
}
