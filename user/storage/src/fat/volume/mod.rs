// SPDX-License-Identifier: Apache-2.0
//! FAT32 и exFAT на явно выданном разделе. У сервиса один исполнитель.
//! До выдачи корня проверяем достижимые цепочки и пересечения. Номера
//! объектов не зависят от положения записей на носителе. Изменения
//! каталога в ОЗУ публикуются только после записи и FLUSH.
#![forbid(unsafe_code)]

mod boot;
mod chain;
mod directory;
mod records;
mod transaction;
mod update;

use super::{Disk, END, Layout, MAX_ENTRIES, MAX_HOPS, SECTOR, dword, word};
use crate::fs::{Entry, Info, Result, Volume};
use aid_abi::file::{self, Kind, Status};
use transaction::Journal;

type Sector = [u8; SECTOR];
type Row = [u8; 32];
const CLUSTERS: usize = 1 << 20;
const BITMAP: usize = CLUSTERS / 8;
const BITMAP_SECTORS: usize = BITMAP / SECTOR;
/// Узлы индексируемого тома, включая корень.
pub const NODES: usize = 2048;
const DIR: u8 = 0x10;
const ARCHIVE: u8 = 0x20;
const READONLY: u8 = 1;
const EOC: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Fat32,
    ExFat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Copy)]
struct Geometry {
    layout: Layout,
    format: Format,
    mirror: Option<u64>,
    info: [u64; 2],
}

impl Geometry {
    fn bytes(self) -> u64 {
        self.layout.stride * SECTOR as u64
    }
    fn mapsize(self) -> usize {
        (self.layout.count as usize).div_ceil(8)
    }
    fn extended(self) -> bool {
        self.format == Format::ExFat
    }
    fn cell(self, cluster: u32) -> Result<usize> {
        self.layout.first(cluster)?;
        Ok((cluster - 2) as usize)
    }
}

#[derive(Clone, Copy)]
struct Node {
    id: u64,
    parent: u16,
    refs: u16,
    attrs: u8,
    flat: bool,
    first: u32,
    clusters: u32,
    size: u64,
    valid: u64,
    // Первое место набора и число 32-байтных записей в каталоге.
    pos: u32,
    span: u8,
    len: u8,
    name: [u8; file::NAME],
    short_len: u8,
    short: [u8; 12],
}

impl Node {
    const EMPTY: Self = Self {
        id: 0,
        parent: 0,
        refs: 0,
        attrs: 0,
        flat: false,
        first: 0,
        clusters: 0,
        size: 0,
        valid: 0,
        pos: 0,
        span: 0,
        len: 0,
        name: [0; file::NAME],
        short_len: 0,
        short: [0; 12],
    };
    fn dir(&self) -> bool {
        self.attrs & DIR != 0
    }
    fn name(&self) -> &[u8] {
        &self.name[..self.len as usize]
    }
    fn alias(&self) -> &[u8] {
        &self.short[..self.short_len as usize]
    }
    fn can_change(&self) -> Result<()> {
        if self.attrs & READONLY == 0 {
            Ok(())
        } else {
            Err(Status::Denied)
        }
    }
}

/// Служебные таблицы принадлежат конкретному тому. Их размер не зависит
/// от чисел на диске. Размещать в памяти сервиса, не на стеке EL0.
/// Нулевое представление допустимо для всех полей, включая Phase::Data.
/// На это полагается отображение нового MemObj в fs::platform.
pub struct Workspace {
    links: [u32; CLUSTERS],
    used: [u8; BITMAP],
    // До публикации корня — проверка связности, затем рабочая копия
    // карты занятости для изменения одного объекта.
    work: [u8; BITMAP],
    chain: [u32; MAX_HOPS as usize],
    bitmap: [u64; BITMAP_SECTORS],
    upper: [u16; 65536],
    items: [Node; NODES],
    journal: Journal,
}

impl Workspace {
    pub const EMPTY: Self = Self {
        links: [0; CLUSTERS],
        used: [0; BITMAP],
        work: [0; BITMAP],
        chain: [0; MAX_HOPS as usize],
        bitmap: [0; BITMAP_SECTORS],
        upper: [0; 65536],
        items: [Node::EMPTY; NODES],
        journal: Journal::EMPTY,
    };
}

pub struct Mounted<'a, D> {
    io: D,
    w: &'a mut Workspace,
    geo: Geometry,
    access: Access,
    poisoned: bool,
    next_id: u64,
    hint: u32,
    free: u32,
}

fn bit(map: &[u8], i: usize) -> bool {
    map[i / 8] & (1 << (i % 8)) != 0
}
fn set(map: &mut [u8], i: usize, taken: bool) {
    let mask = 1u8 << (i % 8);
    if taken {
        map[i / 8] |= mask;
    } else {
        map[i / 8] &= !mask;
    }
}
fn half(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn put(b: &mut [u8], at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn quad(b: &[u8], at: usize) -> u64 {
    u64::from(dword(b, at)) | (u64::from(dword(b, at + 4)) << 32)
}
fn put64(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

impl<'a, D: Disk> Mounted<'a, D> {
    pub fn mount(mut io: D, format: Format, access: Access, w: &'a mut Workspace) -> Result<Self> {
        let geo = Geometry::read(&mut io, format, access)?;
        if geo.layout.count > CLUSTERS as u64 {
            return Err(Status::Limit);
        }
        w.items.fill(Node::EMPTY);
        w.used[..geo.mapsize()].fill(0);
        w.work[..geo.mapsize()].fill(0);
        w.journal.reset();
        let mut fs = Self {
            io,
            w,
            geo,
            access,
            poisoned: false,
            next_id: 1,
            hint: 2,
            free: 0,
        };
        fs.load_tables()?;
        fs.index()?;
        Ok(fs)
    }
    pub fn into_disk(self) -> D {
        self.io
    }

    fn valid(&self) -> Result<()> {
        if self.poisoned {
            Err(Status::Io)
        } else {
            Ok(())
        }
    }
    fn writable(&self) -> Result<()> {
        self.valid()?;
        if self.access != Access::ReadWrite {
            return Err(Status::Denied);
        }
        Ok(())
    }
    fn node(&self, id: u64) -> Result<(usize, Node)> {
        self.valid()?;
        let slot = usize::from(id as u16)
            .checked_sub(1)
            .ok_or(Status::Missing)?;
        let item = self
            .w
            .items
            .get(slot)
            .filter(|n| n.id == id)
            .ok_or(Status::Missing)?;
        Ok((slot, *item))
    }
    fn parent(&self, id: u64) -> Result<(usize, Node)> {
        let (slot, node) = self.node(id)?;
        if !node.dir() {
            return Err(Status::NotDirectory);
        }
        Ok((slot, node))
    }
    fn reservation(&self) -> Result<(usize, u64)> {
        let slot = self
            .w
            .items
            .iter()
            .position(|n| n.id == 0)
            .ok_or(Status::Limit)?;
        if self.next_id > u64::MAX >> 16 {
            return Err(Status::Limit);
        }
        Ok((slot, (self.next_id << 16) | (slot as u64 + 1)))
    }
    fn sector(&mut self, at: u64, out: &mut Sector) -> Result<()> {
        if at >= self.geo.layout.total {
            return Err(Status::Corrupt);
        }
        self.io.read_sector(at, out)
    }
}

impl<D: Disk> Volume for Mounted<'_, D> {
    fn info(&mut self, node: u64) -> Result<Info> {
        let (_, n) = self.node(node)?;
        Ok(Info {
            kind: if n.dir() { Kind::Directory } else { Kind::File },
            size: if n.dir() { 0 } else { n.size },
        })
    }
    fn retain(&mut self, node: u64) -> Result<()> {
        let (i, n) = self.node(node)?;
        self.w.items[i].refs = n.refs.checked_add(1).ok_or(Status::Limit)?;
        Ok(())
    }
    fn release(&mut self, node: u64) {
        if let Ok((i, n)) = self.node(node) {
            self.w.items[i].refs = n.refs.saturating_sub(1);
        }
    }
    fn lookup(&mut self, dir: u64, name: &str) -> Result<u64> {
        let (p, _) = self.parent(dir)?;
        let i = self.search(p, name)?.ok_or(Status::Missing)?;
        Ok(self.w.items[i].id)
    }
    fn enumerate(&mut self, dir: u64, after: u64, name: &mut [u8]) -> Result<Option<Entry>> {
        let (p, _) = self.parent(dir)?;
        let Some(n) = self.w.items[1..]
            .iter()
            .filter(|n| n.id > after && usize::from(n.parent) == p)
            .min_by_key(|n| n.id)
        else {
            return Ok(None);
        };
        let len = n.name().len();
        name.get_mut(..len)
            .ok_or(Status::Range)?
            .copy_from_slice(n.name());
        Ok(Some(Entry {
            cursor: n.id,
            kind: if n.dir() { Kind::Directory } else { Kind::File },
            len,
        }))
    }
    fn read(&mut self, id: u64, at: u64, dst: &mut [u8]) -> Result<usize> {
        let (_, n) = self.node(id)?;
        if n.dir() {
            return Err(Status::IsDirectory);
        }
        let len = n.size.saturating_sub(at).min(dst.len() as u64) as usize;
        let copy = n.valid.saturating_sub(at).min(len as u64) as usize;
        dst[copy..len].fill(0);
        if copy != 0 {
            self.expand(n)?;
            let mut off = at;
            let mut index = 0;
            let mut buf = [0; SECTOR];
            while index < copy {
                let b = off as usize % SECTOR;
                let step = (SECTOR - b).min(copy - index);
                let sector = self.offset(n.clusters, off)?;
                self.sector(sector, &mut buf)?;
                dst[index..index + step].copy_from_slice(&buf[b..b + step]);
                index += step;
                off += step as u64;
            }
        }
        Ok(len)
    }
    fn create(&mut self, dir: u64, name: &str, kind: Kind) -> Result<u64> {
        self.add(dir, name, kind)
    }
    fn remove(&mut self, dir: u64, name: &str) -> Result<u64> {
        self.unlink(dir, name)
    }
    fn rename(&mut self, dir: u64, old: &str, new: &str) -> Result<()> {
        self.move_name(dir, old, new)
    }
    fn resize(&mut self, id: u64, size: u64) -> Result<()> {
        self.edit_file(id, size, None)
    }
    fn write(&mut self, id: u64, at: u64, data: &[u8]) -> Result<()> {
        self.writable()?;
        let (_, n) = self.node(id)?;
        if n.dir() {
            return Err(Status::IsDirectory);
        }
        n.can_change()?;
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > file::WINDOW {
            return Err(Status::Limit);
        }
        let end = at.checked_add(data.len() as u64).ok_or(Status::Range)?;
        self.edit_file(id, n.size.max(end), Some((at, data)))
    }
    fn sync(&mut self, id: u64) -> Result<()> {
        self.writable()?;
        self.node(id)?;
        self.io.flush()
    }
}

#[cfg(test)]
mod tests;
