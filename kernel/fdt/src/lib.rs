// SPDX-License-Identifier: Apache-2.0
//! Безопасный разбор Devicetree Blob (DTB) без выделения памяти.
//!
//! Таблицы прошивки — недоверенный ввод (раздел 5.4, этап S6): [`Fdt::new`]
//! целиком проверяет структуру блоба один раз, а все обходы дальше работают
//! только со срезами и никогда не паникуют.
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

mod node;
mod prop;
pub mod v2m;

#[cfg(test)]
mod builder;
#[cfg(test)]
mod tests;

pub use node::{Children, Entry, Node, Nodes, Props};
pub use prop::{Cells, PciRange, Prop, RegIter, StrList, pci_ranges, read_cells};

const MAGIC: u32 = 0xd00d_feed;
const HEADER_LEN: usize = 40;
/// Верхняя граница размера блоба — защита от мусора в заголовке.
pub const MAX_SIZE: usize = 16 << 20;

const TOKEN_BEGIN_NODE: u32 = 1;
const TOKEN_END_NODE: u32 = 2;
const TOKEN_PROP: u32 = 3;
const TOKEN_NOP: u32 = 4;
const TOKEN_END: u32 = 9;

/// Ошибка разбора DTB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadMagic,
    Truncated,
    BadVersion(u32),
    BadLayout,
    BadToken(u32),
    BadString,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::BadMagic => f.write_str("нет сигнатуры 0xd00dfeed"),
            Error::Truncated => f.write_str("блоб обрезан"),
            Error::BadVersion(v) => write!(f, "неподдерживаемая версия {v}"),
            Error::BadLayout => f.write_str("неверная раскладка блоков"),
            Error::BadToken(t) => write!(f, "неизвестный токен {t:#x}"),
            Error::BadString => f.write_str("испорченная строка"),
        }
    }
}

/// Значения `#address-cells` и `#size-cells` родителя узла.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellSizes {
    pub address: u32,
    pub size: u32,
}

impl CellSizes {
    /// Значения по умолчанию из спецификации Devicetree.
    pub const DEFAULT: CellSizes = CellSizes {
        address: 2,
        size: 1,
    };
}

/// Проверенный DTB.
#[derive(Clone, Copy)]
pub struct Fdt<'a> {
    blob: &'a [u8],
    rsvmap: &'a [u8],
    structs: &'a [u8],
    strings: &'a [u8],
    boot_cpuid: u32,
}

pub(crate) fn be32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

pub(crate) enum Token<'a> {
    Begin(&'a str),
    End,
    Prop(Prop<'a>),
    Finish,
}

impl<'a> Fdt<'a> {
    /// Проверяет заголовок и всю структуру узлов.
    pub fn new(blob: &'a [u8]) -> Result<Self, Error> {
        if be32(blob, 0) != Some(MAGIC) {
            return Err(Error::BadMagic);
        }
        let total = be32(blob, 4).ok_or(Error::Truncated)? as usize;
        if !(HEADER_LEN..=MAX_SIZE).contains(&total) {
            return Err(Error::BadLayout);
        }
        let blob = blob.get(..total).ok_or(Error::Truncated)?;
        let field = |i: usize| be32(blob, 4 * i).ok_or(Error::Truncated);
        let (off_struct, off_strings) = (field(2)? as usize, field(3)? as usize);
        let (version, last_comp) = (field(5)?, field(6)?);
        let boot_cpuid = field(7)?;
        let (size_strings, size_struct) = (field(8)? as usize, field(9)? as usize);
        if version < 17 || last_comp > 17 {
            return Err(Error::BadVersion(version));
        }
        let slice = |off: usize, len: usize| blob.get(off..off.checked_add(len)?);
        if !off_struct.is_multiple_of(4) {
            return Err(Error::BadLayout);
        }
        let structs = slice(off_struct, size_struct).ok_or(Error::BadLayout)?;
        let strings = slice(off_strings, size_strings).ok_or(Error::BadLayout)?;
        let off_rsvmap = field(4)? as usize;
        if !off_rsvmap.is_multiple_of(8) || off_rsvmap < HEADER_LEN {
            return Err(Error::BadLayout);
        }
        let rsvmap = blob.get(off_rsvmap..).ok_or(Error::BadLayout)?;
        let fdt = Fdt {
            blob,
            rsvmap,
            structs,
            strings,
            boot_cpuid,
        };
        fdt.validate()?;
        Ok(fdt)
    }

    /// Создаёт [`Fdt`] по адресу в памяти.
    ///
    /// # Safety
    /// По `ptr` должно быть доступно для чтения не меньше `totalsize` байт
    /// (из заголовка, но не больше [`MAX_SIZE`]), и память не должна меняться,
    /// пока живёт результат.
    pub unsafe fn from_raw(ptr: *const u8) -> Result<Fdt<'static>, Error> {
        if ptr.is_null() || !(ptr as usize).is_multiple_of(4) {
            return Err(Error::BadLayout);
        }
        // SAFETY: вызывающий гарантирует доступность заголовка (8 байт).
        let head = unsafe { core::slice::from_raw_parts(ptr, 8) };
        if be32(head, 0) != Some(MAGIC) {
            return Err(Error::BadMagic);
        }
        let total = be32(head, 4).ok_or(Error::Truncated)? as usize;
        if !(HEADER_LEN..=MAX_SIZE).contains(&total) {
            return Err(Error::BadLayout);
        }
        // SAFETY: длина взята из проверенного заголовка; доступность гарантирует
        // вызывающий.
        let blob = unsafe { core::slice::from_raw_parts(ptr, total) };
        Fdt::new(blob)
    }

    pub fn total_size(&self) -> usize {
        self.blob.len()
    }

    /// Физический номер загрузочного ЦП-ядра из заголовка.
    pub fn boot_cpuid(&self) -> u32 {
        self.boot_cpuid
    }

    /// Блок резервирования памяти из заголовка: пары (адрес, размер) до (0, 0).
    pub fn mem_reservations(&self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let rsvmap = self.rsvmap;
        (0..).map_while(move |i: usize| {
            let at = i.checked_mul(16)?;
            let addr = prop::read_cells(rsvmap.get(at..at + 8)?, 2);
            let size = prop::read_cells(rsvmap.get(at + 8..at + 16)?, 2);
            (addr != 0 || size != 0).then_some((addr, size))
        })
    }

    /// Корневой узел.
    pub fn root(&self) -> Node<'a> {
        // validate() гарантирует, что структура начинается с корня.
        match self.token(0) {
            Ok((Token::Begin(name), body)) => Node::new(*self, name, body, CellSizes::DEFAULT),
            _ => Node::new(*self, "", 0, CellSizes::DEFAULT),
        }
    }

    /// Узел по полному пути: `/cpus/cpu@0`. Адрес узла можно опустить: `/memory`.
    pub fn find_node(&self, path: &str) -> Option<Node<'a>> {
        let mut node = self.root();
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            node = node.child(comp)?;
        }
        Some(node)
    }

    /// Узел по пути или псевдониму из `/aliases`. Хвост после `:` (параметры
    /// консоли в `stdout-path`, например `serial0:115200n8`) отбрасывается.
    pub fn resolve(&self, path_or_alias: &str) -> Option<Node<'a>> {
        let path = path_or_alias.split(':').next()?;
        if path.starts_with('/') {
            return self.find_node(path);
        }
        let target = self.find_node("/aliases")?.property(path)?.as_str()?;
        if target.starts_with('/') {
            self.find_node(target)
        } else {
            None
        }
    }

    /// Все узлы в порядке обхода в глубину.
    pub fn nodes(&self) -> Nodes<'a> {
        Nodes::new(*self)
    }

    /// Первый узел, совместимый с `compat`.
    pub fn find_compatible(&self, compat: &str) -> Option<Node<'a>> {
        self.nodes()
            .map(|e| e.node)
            .find(|n| n.is_compatible(compat))
    }

    /// Узел по `phandle`.
    pub fn node_by_phandle(&self, phandle: u32) -> Option<Node<'a>> {
        self.nodes()
            .map(|e| e.node)
            .find(|n| n.phandle() == Some(phandle))
    }

    pub(crate) fn token(&self, pos: usize) -> Result<(Token<'a>, usize), Error> {
        let mut pos = pos;
        loop {
            let tag = be32(self.structs, pos).ok_or(Error::Truncated)?;
            pos += 4;
            match tag {
                TOKEN_BEGIN_NODE => {
                    let rest = self.structs.get(pos..).ok_or(Error::Truncated)?;
                    let len = rest.iter().position(|&b| b == 0).ok_or(Error::BadString)?;
                    let name = core::str::from_utf8(&rest[..len]).map_err(|_| Error::BadString)?;
                    return Ok((Token::Begin(name), align4(pos + len + 1)));
                }
                TOKEN_END_NODE => return Ok((Token::End, pos)),
                TOKEN_PROP => {
                    let len = be32(self.structs, pos).ok_or(Error::Truncated)? as usize;
                    let name_off = be32(self.structs, pos + 4).ok_or(Error::Truncated)? as usize;
                    let start = pos + 8;
                    let end = start.checked_add(len).ok_or(Error::Truncated)?;
                    let value = self.structs.get(start..end).ok_or(Error::Truncated)?;
                    let name = self.string_at(name_off)?;
                    return Ok((Token::Prop(Prop { name, value }), align4(end)));
                }
                TOKEN_NOP => continue,
                TOKEN_END => return Ok((Token::Finish, pos)),
                other => return Err(Error::BadToken(other)),
            }
        }
    }

    fn string_at(&self, off: usize) -> Result<&'a str, Error> {
        let rest = self.strings.get(off..).ok_or(Error::BadString)?;
        let len = rest.iter().position(|&b| b == 0).ok_or(Error::BadString)?;
        core::str::from_utf8(&rest[..len]).map_err(|_| Error::BadString)
    }

    /// Один проход по всей структуре: корень с пустым именем, сбалансированные
    /// узлы, свойства только до дочерних узлов, финальный FDT_END.
    fn validate(&self) -> Result<(), Error> {
        let (first, mut pos) = self.token(0)?;
        if !matches!(first, Token::Begin("")) {
            return Err(Error::BadLayout);
        }
        let mut depth = 1usize;
        let mut props_allowed = true;
        loop {
            let (tok, next) = self.token(pos)?;
            pos = next;
            match tok {
                Token::Begin(_) if depth == 0 => return Err(Error::BadLayout),
                Token::Begin(_) => {
                    depth += 1;
                    props_allowed = true;
                }
                Token::Prop(_) if !props_allowed => return Err(Error::BadLayout),
                Token::Prop(_) => {}
                Token::End => {
                    depth = depth.checked_sub(1).ok_or(Error::BadLayout)?;
                    props_allowed = false;
                }
                Token::Finish if depth == 0 => return Ok(()),
                Token::Finish => return Err(Error::BadLayout),
            }
        }
    }
}
