// SPDX-License-Identifier: Apache-2.0
//! Изменение каталогов и данных. Свободное место ищется до записи
//! на устройство. Заголовок объекта меняется после подготовки данных.
use super::{directory::Rows, records::Group, transaction::Phase, *};

impl<D: Disk> Mounted<'_, D> {
    fn group(&mut self, n: Node) -> Result<Group> {
        let dir = self.w.items[usize::from(n.parent)];
        self.expand(dir)?;
        let mut rows = Rows::new();
        let mut g = Group::empty();
        for pos in n.pos..n.pos + u32::from(n.span) {
            g.push(rows.get(self, dir, pos)?)?;
        }
        let old = g.parse(&self.w.upper, self.geo.extended())?;
        if old.name() != n.name()
            || old.alias() != n.alias()
            || old.attrs != n.attrs
            || old.first != n.first
            || old.flat != n.flat
            || ((!n.dir() || self.geo.extended()) && (old.size, old.valid) != (n.size, n.valid))
        {
            return Err(Status::Corrupt);
        }
        Ok(g)
    }

    fn set_row(&mut self, dir: Node, pos: u32, row: &Row) -> Result<()> {
        if pos >= dir.capacity() {
            return Err(Status::Limit);
        }
        let at = self.offset(dir.clusters, u64::from(pos) * 32)?;
        let b = self.edit(at, Phase::Publish)?;
        b.as_chunks_mut::<32>().0[pos as usize % 16] = *row;
        Ok(())
    }

    fn save(&mut self, dir: Node, index: u32, g: &Group) -> Result<()> {
        for (i, row) in g.rows[..g.len].iter().enumerate() {
            self.set_row(dir, index + i as u32, row)?;
        }
        Ok(())
    }

    fn describe(&mut self, n: Node) -> Result<()> {
        if n.id == file::ROOT {
            return Ok(());
        }
        let (_, old) = self.node(n.id)?;
        let mut g = self.group(old)?;
        g.describe(&n, self.geo.extended());
        self.save(self.w.items[usize::from(n.parent)], n.pos, &g)
    }

    fn erase(&mut self, old: Node, first: u8) -> Result<()> {
        let dir = self.w.items[old.parent as usize];
        self.expand(dir)?;
        let extended = self.geo.extended();
        for n in first..old.span {
            let pos = old.pos + u32::from(n);
            let at = self.offset(dir.clusters, u64::from(pos) * 32)?;
            let b = self.edit(at, Phase::Publish)?;
            let byte = &mut b[pos as usize % 16 * 32];
            if extended {
                *byte &= 0x7f;
            } else {
                *byte = 0xe5;
            }
        }
        Ok(())
    }

    fn insert(&mut self, dir: &mut Node, n: &mut Node, group: &Group) -> Result<()> {
        self.expand(*dir)?;
        let mut start = 0;
        let mut rows = Rows::new();
        let mut at_end = true;
        let span = u32::from(n.span);
        for pos in 0..dir.capacity() {
            let byte = rows.get(self, *dir, pos)?[0];
            if byte == 0 {
                break;
            }
            let used = if self.geo.extended() {
                byte & 0x80 != 0
            } else {
                byte != 0xe5
            };
            if used {
                start = pos + 1;
            }
            if pos + 1 - start >= span {
                at_end = false;
                break;
            }
        }
        let end = start + span;
        if u64::from(end) > MAX_ENTRIES {
            return Err(Status::Limit);
        }
        let grow = end > dir.capacity();
        if grow {
            let total = (u64::from(end) * 32).div_ceil(self.geo.bytes());
            self.resize_chain(dir, total as u32)?;
            dir.size = total * self.geo.bytes();
            dir.valid = dir.size;
        }
        n.pos = start;
        self.save(*dir, start, group)?;
        if at_end && end < dir.capacity() {
            self.set_row(*dir, end, &[0; 32])?;
        }
        if grow && self.geo.extended() {
            self.describe(*dir)?;
        }
        Ok(())
    }

    fn dots(&mut self, n: Node, parent: Node) -> Result<()> {
        let at = self.geo.layout.first(n.first)?;
        let b = self.edit(at, Phase::Data)?;
        for (i, v) in [
            n.first,
            if parent.id == file::ROOT {
                0
            } else {
                parent.first
            },
        ]
        .into_iter()
        .enumerate()
        {
            let row = &mut b.as_chunks_mut::<32>().0[i];
            row[..11].fill(b' ');
            row[..=i].fill(b'.');
            row[11] = DIR;
            for k in [16, 18, 24] {
                half(row, k, 0x21);
            }
            half(row, 20, (v >> 16) as u16);
            half(row, 26, v as u16);
        }
        Ok(())
    }

    pub(super) fn add(&mut self, id: u64, name: &str, kind: Kind) -> Result<u64> {
        self.writable()?;
        let (p, mut dir) = self.parent(id)?;
        dir.can_change()?;
        records::legal(name, self.geo.extended())?;
        if self.search(p, name)?.is_some() {
            return Err(Status::Exists);
        }
        let (index, node) = self.reservation()?;
        let mut n = Node {
            id: node,
            parent: p as u16,
            attrs: if kind == Kind::Directory {
                DIR
            } else {
                ARCHIVE
            },
            ..Node::EMPTY
        };
        self.update(|this| {
            if n.dir() {
                this.resize_chain(&mut n, 1)?;
                n.size = this.geo.bytes();
                n.valid = n.size;
                if !this.geo.extended() {
                    this.dots(n, dir)?;
                }
            }
            let group = this.encode(name, &mut n, None)?;
            this.insert(&mut dir, &mut n, &group)
        })?;
        self.next_id += 1;
        self.w.items[p] = dir;
        self.w.items[index] = n;
        Ok(node)
    }

    pub(super) fn unlink(&mut self, id: u64, name: &str) -> Result<u64> {
        self.writable()?;
        let (p, dir) = self.parent(id)?;
        dir.can_change()?;
        let i = self.search(p, name)?.ok_or(Status::Missing)?;
        let mut n = self.w.items[i];
        n.can_change()?;
        if n.refs != 0 {
            return Err(Status::Busy);
        }
        if n.dir()
            && self
                .w
                .items
                .iter()
                .any(|e| e.id != 0 && usize::from(e.parent) == i)
        {
            return Err(Status::NotEmpty);
        }
        self.update(|this| {
            this.group(n)?;
            this.erase(n, 0)?;
            this.resize_chain(&mut n, 0)
        })?;
        self.w.items[i] = Node::EMPTY;
        Ok(n.id)
    }

    pub(super) fn move_name(&mut self, id: u64, from: &str, to: &str) -> Result<()> {
        self.writable()?;
        let (p, mut dir) = self.parent(id)?;
        dir.can_change()?;
        records::legal(to, self.geo.extended())?;
        let index = self.search(p, from)?.ok_or(Status::Missing)?;
        if self.search(p, to)?.is_some_and(|i| i != index) {
            return Err(Status::Exists);
        }
        let old = self.w.items[index];
        old.can_change()?;
        if old.name() == to.as_bytes() {
            return Ok(());
        }
        let mut n = old;
        self.update(|this| {
            let base = this.group(old)?.base(this.geo.extended());
            let g = this.encode(to, &mut n, Some(base))?;
            if n.span <= old.span {
                this.erase(old, n.span)?;
                this.save(dir, n.pos, &g)
            } else {
                this.insert(&mut dir, &mut n, &g)?;
                this.erase(old, 0)
            }
        })?;
        self.w.items[p] = dir;
        self.w.items[index] = n;
        Ok(())
    }

    fn clear_gap(&mut self, n: Node, mut start: u64, end: u64) -> Result<()> {
        // Новые кластеры уже обнуляются целиком до появления ссылки.
        while start < end {
            let at = self.offset(n.clusters, start)?;
            let left = start as usize % SECTOR;
            let take = (end - start).min((SECTOR - left) as u64) as usize;
            if !self.w.journal.fresh(at) {
                if take == SECTOR {
                    self.w.journal.zero(at, 1)?;
                } else {
                    self.edit(at, Phase::Data)?[left..left + take].fill(0);
                }
            }
            start += take as u64;
        }
        Ok(())
    }

    pub(super) fn edit_file(
        &mut self,
        id: u64,
        size: u64,
        write: Option<(u64, &[u8])>,
    ) -> Result<()> {
        self.writable()?;
        let (index, mut n) = self.node(id)?;
        if n.dir() {
            return Err(Status::IsDirectory);
        }
        n.can_change()?;
        if write.is_none() && size == n.size {
            return Ok(());
        }
        if !self.geo.extended() && size > u32::MAX as u64 {
            return Err(Status::Range);
        }
        let count = u32::try_from(size.div_ceil(self.geo.bytes())).map_err(|_| Status::Range)?;
        self.update(|this| {
            let old_capacity = u64::from(n.clusters) * this.geo.bytes();
            this.resize_chain(&mut n, count)?;
            let start = write.map_or(size, |w| w.0);
            if start > n.valid && (write.is_some() || size > n.size) {
                this.clear_gap(n, n.valid, start.min(old_capacity))?;
            }
            if let Some((mut at, data)) = write {
                let mut src = data;
                while !src.is_empty() {
                    let offset = at as usize % SECTOR;
                    let len = (SECTOR - offset).min(src.len());
                    let sector = this.offset(n.clusters, at)?;
                    this.edit(sector, Phase::Data)?[offset..offset + len]
                        .copy_from_slice(&src[..len]);
                    at += len as u64;
                    src = &src[len..];
                }
                n.valid = n.valid.max(at);
            } else {
                n.valid = if size > n.size {
                    size
                } else {
                    n.valid.min(size)
                };
            }
            n.size = size;
            n.attrs |= ARCHIVE;
            this.describe(n)
        })?;
        self.w.items[index] = n;
        Ok(())
    }
}
