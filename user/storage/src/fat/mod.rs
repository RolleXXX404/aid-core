// SPDX-License-Identifier: Apache-2.0
//! Чтение FAT32 поверх сектора 512 Б. Все адреса отсчитываются от начала
//! выданного раздела. BPB_HiddSec не добавляется к смещению второй раз.
//! Microsoft FAT Specification, BPB, FAT type determination, directory structure.
//! https://www.pcjs.org/documents/papers/microsoft/MS_FAT_OVERVIEW_103-2000-12-06.pdf

mod names;
pub mod volume;

use super::fs::{Entry, Info, Result, Volume};
use aid_abi::file::{self, Kind, Status};

pub const SECTOR: usize = 512;
const ENTRIES: usize = SECTOR / 32;
const MAX_HOPS: u64 = 131_072;
const MAX_ENTRIES: u64 = 65_536;
const END: u32 = 0x0fff_fff8;
const RESERVED: u32 = 0x0fff_fff0;

pub trait Disk {
    fn sectors(&self) -> u64;
    fn read_sector(&mut self, sector: u64, out: &mut [u8; SECTOR]) -> Result<()>;
    fn write_sector(&mut self, _sector: u64, _data: &[u8; SECTOR]) -> Result<()> {
        Err(Status::Denied)
    }
    fn flush(&mut self) -> Result<()> {
        Err(Status::Denied)
    }
}

fn word(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn dword(b: &[u8], at: usize) -> u32 {
    u32::from(word(b, at)) | (u32::from(word(b, at + 2)) << 16)
}

#[derive(Clone, Copy)]
struct Layout {
    total: u64,
    table: u64,
    data: u64,
    stride: u64,
    count: u64,
    root: u32,
}

impl Layout {
    fn parse(b: &[u8; SECTOR], available: u64) -> Result<Self> {
        let bytes = u64::from(word(b, 11));
        let sectors = u64::from(b[13]);
        let reserved = u64::from(word(b, 14));
        let fats = u64::from(b[16]);
        let fat_len = u64::from(dword(b, 36));
        let flags = word(b, 40);
        let active = if flags & 0x80 == 0 {
            0
        } else {
            u64::from(flags & 15)
        };
        let total = u64::from(dword(b, 32));
        if word(b, 510) != 0xaa55
            || !matches!(bytes, 512 | 1024 | 2048 | 4096)
            || !sectors.is_power_of_two()
            || sectors > 128
            || reserved == 0
            || !matches!(fats, 1 | 2)
            || active >= fats
            || fat_len == 0
            || word(b, 17) != 0
            || word(b, 19) != 0
            || word(b, 22) != 0
            || word(b, 42) != 0
        {
            return Err(Status::Corrupt);
        }
        // Множители не шире полей BPB. Все промежуточные величины в u64.
        let ratio = bytes / SECTOR as u64;
        let data = reserved + fat_len * fats;
        let count = total.checked_sub(data).ok_or(Status::Corrupt)? / sectors;
        if total * ratio > available
            || count < 65_525
            || count + 1 >= u64::from(RESERVED)
            || (count + 2) * 4 > fat_len * bytes
        {
            return Err(Status::Corrupt);
        }
        let layout = Self {
            total: total * ratio,
            table: (reserved + active * fat_len) * ratio,
            data: data * ratio,
            stride: sectors * ratio,
            count,
            root: dword(b, 44),
        };
        layout.first(layout.root)?;
        Ok(layout)
    }

    fn first(self, cluster: u32) -> Result<u64> {
        let index = u64::from(cluster).checked_sub(2).ok_or(Status::Corrupt)?;
        if index >= self.count {
            return Err(Status::Corrupt);
        }
        Ok(self.data + index * self.stride)
    }
}

#[derive(Clone, Copy)]
struct Object {
    first: u32,
    kind: Kind,
    size: u64,
}

pub struct Fat<D> {
    io: D,
    layout: Layout,
    // Повторный обход одной цепочки обычно требует соседних записей таблицы.
    cached: Option<u64>,
    table: [u8; SECTOR],
}

impl<D: Disk> Fat<D> {
    pub fn mount(mut io: D) -> Result<Self> {
        let mut sector = [0; SECTOR];
        if io.sectors() == 0 {
            return Err(Status::Corrupt);
        }
        io.read_sector(0, &mut sector)?;
        let layout = Layout::parse(&sector, io.sectors())?;
        let mut fs = Self {
            layout,
            io,
            cached: None,
            table: [0; SECTOR],
        };
        fs.next(layout.root)?;
        Ok(fs)
    }

    fn sector(&mut self, at: u64, buf: &mut [u8; SECTOR]) -> Result<()> {
        if at >= self.layout.total {
            return Err(Status::Corrupt);
        }
        self.io.read_sector(at, buf)
    }

    fn next(&mut self, cluster: u32) -> Result<Option<u32>> {
        self.layout.first(cluster)?;
        let off = u64::from(cluster) * 4;
        let at = self.layout.table + off / SECTOR as u64;
        if at >= self.layout.data {
            return Err(Status::Corrupt);
        }
        if self.cached != Some(at) {
            self.cached = None;
            self.io.read_sector(at, &mut self.table)?;
            self.cached = Some(at);
        }
        let next = dword(&self.table, (off % SECTOR as u64) as usize) & 0x0fff_ffff;
        if next >= END {
            return Ok(None);
        }
        self.layout.first(next)?;
        if next == cluster {
            return Err(Status::Corrupt);
        }
        Ok(Some(next))
    }

    fn object(&mut self, id: u64) -> Result<Object> {
        if id == file::ROOT {
            return Ok(Object {
                first: self.layout.root,
                kind: Kind::Directory,
                size: 0,
            });
        }
        // Номер записи — внутренний ключ таблицы псевдонимов. Его никогда
        // не берём из запроса клиента.
        let at = id / ENTRIES as u64;
        if at < self.layout.data {
            return Err(Status::Missing);
        }
        let mut b = [0; SECTOR];
        self.sector(at, &mut b)?;
        let row = &b.as_chunks::<32>().0[(id % ENTRIES as u64) as usize];
        if matches!(row[0], 0 | 0xe5) || row[11] & 0xc8 != 0 {
            return Err(Status::Corrupt);
        }
        let kind = if row[11] & 16 == 0 {
            Kind::File
        } else {
            Kind::Directory
        };
        let first = (u32::from(word(row, 20)) << 16) | u32::from(word(row, 26));
        let size = u64::from(dword(row, 28));
        if kind == Kind::Directory && size != 0 {
            return Err(Status::Corrupt);
        }
        if first != 0 || kind != Kind::File || size != 0 {
            self.layout.first(first)?;
        }
        if size > self.layout.count * self.layout.stride * SECTOR as u64 {
            return Err(Status::Corrupt);
        }
        Ok(Object { first, kind, size })
    }

    fn find(
        &mut self,
        dir: u64,
        after: u64,
        needle: Option<&str>,
        dst: &mut [u8],
    ) -> Result<Option<(u64, Entry)>> {
        let folder = self.object(dir)?;
        if folder.kind != Kind::Directory {
            return Err(Status::NotDirectory);
        }
        let mut chain = Chain::new(folder.first);
        let mut long = names::Long::new();
        let mut b = [0; SECTOR];
        let mut name = [0; file::NAME];
        let mut cursor = 0;
        loop {
            let start = self.layout.first(chain.cluster)?;
            // Даже если каталог заканчивается в первом секторе, свободный
            // кластер не должен выдавать записи от удалённого каталога.
            self.next(chain.cluster)?;
            for at in start..start + self.layout.stride {
                self.sector(at, &mut b)?;
                for (pos, row) in b.as_chunks::<32>().0.iter().enumerate() {
                    if row[0] == 0 {
                        return Ok(None);
                    }
                    cursor += 1;
                    if cursor > MAX_ENTRIES {
                        return Err(Status::Limit);
                    }
                    if row[0] == 0xe5 {
                        long.clear();
                        continue;
                    }
                    if row[11] == 0x0f {
                        long.push(row);
                        continue;
                    }
                    let long_len = long.finish(row, &mut name);
                    if cursor <= after || row[11] & 0xc8 != 0 || row[0] == b'.' {
                        continue;
                    }
                    let mut alias = [0; 12];
                    let short = names::short(row, &mut alias).map(|n| &alias[..n]);
                    let bytes = if let Some(n) = long_len {
                        &name[..n]
                    } else if let Some(s) = short {
                        s
                    } else {
                        continue;
                    };
                    if let Some(s) = needle
                        && !bytes.eq_ignore_ascii_case(s.as_bytes())
                        && !short.is_some_and(|b| b.eq_ignore_ascii_case(s.as_bytes()))
                    {
                        continue;
                    }
                    dst.get_mut(..bytes.len())
                        .ok_or(Status::Range)?
                        .copy_from_slice(bytes);
                    let id = at * ENTRIES as u64 + pos as u64;
                    let kind = self.object(id)?.kind;
                    return Ok(Some((
                        id,
                        Entry {
                            cursor,
                            kind,
                            len: bytes.len(),
                        },
                    )));
                }
            }
            if !chain.advance(self)? {
                return Ok(None);
            }
        }
    }
}

/// Обнаружение циклов в цепочке по алгоритму Брента, без памяти на
/// устройство. Дополнительно ограничиваем число переходов на одну операцию.
struct Chain {
    cluster: u32,
    anchor: u32,
    power: u64,
    steps: u64,
    hops: u64,
}

impl Chain {
    fn new(cluster: u32) -> Self {
        Self {
            cluster,
            anchor: cluster,
            power: 1,
            steps: 0,
            hops: 0,
        }
    }

    fn advance<D: Disk>(&mut self, fs: &mut Fat<D>) -> Result<bool> {
        let Some(next) = fs.next(self.cluster)? else {
            return Ok(false);
        };
        self.hops += 1;
        self.steps += 1;
        if next == self.anchor || self.hops >= fs.layout.count {
            return Err(Status::Corrupt);
        }
        if self.hops >= MAX_HOPS {
            return Err(Status::Limit);
        }
        if self.steps == self.power {
            self.anchor = next;
            self.steps = 0;
            self.power *= 2;
        }
        self.cluster = next;
        Ok(true)
    }
}

impl<D: Disk> Volume for Fat<D> {
    fn info(&mut self, node: u64) -> Result<Info> {
        let n = self.object(node)?;
        Ok(Info {
            kind: n.kind,
            size: n.size,
        })
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<u64> {
        file::name(name.as_bytes())?;
        self.find(dir, 0, Some(name), &mut [0; file::NAME])?
            .map(|(id, _)| id)
            .ok_or(Status::Missing)
    }

    fn enumerate(&mut self, dir: u64, after: u64, name: &mut [u8]) -> Result<Option<Entry>> {
        self.find(dir, after, None, name).map(|e| e.map(|(_, v)| v))
    }

    fn read(&mut self, node: u64, at: u64, dst: &mut [u8]) -> Result<usize> {
        let n = self.object(node)?;
        if n.kind != Kind::File {
            return Err(Status::IsDirectory);
        }
        let len = n.size.saturating_sub(at).min(dst.len() as u64) as usize;
        if len == 0 {
            return Ok(0);
        }
        let bytes = self.layout.stride * SECTOR as u64;
        if at / bytes >= MAX_HOPS {
            return Err(Status::Limit);
        }
        let mut chain = Chain::new(n.first);
        for _ in 0..at / bytes {
            if !chain.advance(self)? {
                return Err(Status::Corrupt);
            }
        }
        let mut b = [0; SECTOR];
        let mut done = 0;
        let mut within = at % bytes;
        loop {
            let start = self.layout.first(chain.cluster)?;
            // Кластер данных должен быть выделен даже при чтении одного байта.
            let next = self.next(chain.cluster)?;
            if (chain.hops + 1) * bytes < n.size && next.is_none() {
                return Err(Status::Corrupt);
            }
            while within < bytes && done < len {
                self.sector(start + within / SECTOR as u64, &mut b)?;
                let p = (within % SECTOR as u64) as usize;
                let bytes = (len - done).min(SECTOR - p);
                dst[done..done + bytes].copy_from_slice(&b[p..p + bytes]);
                within += bytes as u64;
                done += bytes;
            }
            if done == len {
                if at + len as u64 == n.size && next.is_some() {
                    return Err(Status::Corrupt);
                }
                return Ok(done);
            }
            if !chain.advance(self)? {
                return Err(Status::Corrupt);
            }
            within = 0;
        }
    }
}

#[cfg(test)]
mod tests;
