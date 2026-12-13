// SPDX-License-Identifier: Apache-2.0
//! Свойства узлов и разбор их значений.

use crate::{CellSizes, be32};

/// Свойство: имя и сырое значение.
#[derive(Clone, Copy, Debug)]
pub struct Prop<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
}

impl<'a> Prop<'a> {
    pub fn as_u32(&self) -> Option<u32> {
        if self.value.len() == 4 {
            be32(self.value, 0)
        } else {
            None
        }
    }

    /// Одна или две ячейки.
    pub fn as_u64(&self) -> Option<u64> {
        match self.value.len() {
            4 => be32(self.value, 0).map(u64::from),
            8 => Some(read_cells(self.value, 2)),
            _ => None,
        }
    }

    /// Первая строка значения.
    pub fn as_str(&self) -> Option<&'a str> {
        self.strings().next()
    }

    /// Список строк, разделённых NUL.
    pub fn strings(&self) -> StrList<'a> {
        StrList { rest: self.value }
    }

    /// Значение как последовательность 32-битных ячеек.
    pub fn cells(&self) -> Cells<'a> {
        Cells { data: self.value }
    }
}

/// Строки свойства. Невалидный UTF-8 пропускается.
#[derive(Clone, Copy, Default)]
pub struct StrList<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for StrList<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        while !self.rest.is_empty() {
            let len = self
                .rest
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(self.rest.len());
            let (s, tail) = self.rest.split_at(len);
            self.rest = tail.get(1..).unwrap_or(&[]);
            if let Ok(s) = core::str::from_utf8(s) {
                return Some(s);
            }
        }
        None
    }
}

/// 32-битные ячейки.
pub struct Cells<'a> {
    data: &'a [u8],
}

impl Iterator for Cells<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let v = be32(self.data, 0)?;
        self.data = &self.data[4..];
        Some(v)
    }
}

/// Записи `reg`: (адрес, размер). Поддерживаются 1–2 ячейки адреса и 0–2 размера.
pub struct RegIter<'a> {
    data: &'a [u8],
    cells: CellSizes,
}

impl<'a> RegIter<'a> {
    pub(crate) fn new(data: &'a [u8], cells: CellSizes) -> Self {
        RegIter { data, cells }
    }
}

impl Iterator for RegIter<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let (a, s) = (self.cells.address as usize, self.cells.size as usize);
        if !(1..=2).contains(&a) || s > 2 {
            return None;
        }
        let n = (a + s) * 4;
        let chunk = self.data.get(..n)?;
        self.data = &self.data[n..];
        Some((read_cells(chunk, a), read_cells(&chunk[a * 4..], s)))
    }
}

/// Окно моста PCI из `ranges`: флаги (ячейка `phys.hi`), адрес PCI, адрес ЦП, размер.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciRange {
    pub flags: u32,
    pub pci: u64,
    pub cpu: u64,
    pub size: u64,
}

/// Записи `ranges` моста PCI (адрес PCI — 3 ячейки): `parent` — `#address-cells` родителя,
/// `size` — `#size-cells` моста. Ячеек вне 1..=2 (недоверенный DT) — ни одной записи; окна
/// нулевого размера и с переполнением конца (адрес PCI или ЦП + размер) пропускаются.
pub fn pci_ranges(value: &[u8], parent: u32, size: u32) -> impl Iterator<Item = PciRange> + '_ {
    let ok = (1..=2).contains(&parent) && (1..=2).contains(&size);
    let (pa, sz) = (parent as usize, size as usize);
    let entry = (3 + pa + sz) * 4;
    value
        .chunks_exact(entry)
        .take_while(move |_| ok)
        .map(move |c| PciRange {
            flags: be32(c, 0).unwrap_or(0),
            pci: read_cells(&c[4..12], 2),
            cpu: read_cells(&c[12..12 + pa * 4], pa),
            size: read_cells(&c[12 + pa * 4..], sz),
        })
        .filter(|r| r.size != 0 && r.pci.checked_add(r.size).is_some() && r.cpu.checked_add(r.size).is_some())
}

/// Число из `n` ячеек (старшая — первой).
pub fn read_cells(bytes: &[u8], n: usize) -> u64 {
    (0..n).fold(0u64, |acc, i| {
        (acc << 32) | u64::from(be32(bytes, 4 * i).unwrap_or(0))
    })
}
