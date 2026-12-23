// SPDX-License-Identifier: Apache-2.0
//! Индекс тома строится в ширину, без рекурсии по недоверенным каталогам.
use super::*;
use records::Group;

pub(super) struct Rows {
    at: u64,
    sector: Sector,
}

impl Rows {
    pub fn new() -> Self {
        Self {
            at: u64::MAX,
            sector: [0; SECTOR],
        }
    }
    pub fn get<D: Disk>(&mut self, vol: &mut Mounted<'_, D>, dir: Node, index: u32) -> Result<Row> {
        let at = vol.offset(dir.clusters, u64::from(index) * 32)?;
        if self.at != at {
            vol.sector(at, &mut self.sector)?;
            self.at = at;
        }
        Ok(self.sector.as_chunks::<32>().0[index as usize % 16])
    }
}

impl Node {
    pub(super) fn capacity(&self) -> u32 {
        (self.size / 32).min(MAX_ENTRIES) as u32
    }
}

impl<D: Disk> Mounted<'_, D> {
    fn same(&self, left: &[u8], right: &str) -> bool {
        let Ok(a) = core::str::from_utf8(left) else {
            return false;
        };
        if self.geo.extended() {
            let fold = |u: u16| self.w.upper[usize::from(u)];
            a.encode_utf16()
                .map(fold)
                .eq(right.encode_utf16().map(fold))
        } else if a.is_ascii() && right.is_ascii() {
            a.eq_ignore_ascii_case(right)
        } else {
            a.chars()
                .flat_map(char::to_uppercase)
                .eq(right.chars().flat_map(char::to_uppercase))
        }
    }

    pub(super) fn search(&self, parent: usize, name: &str) -> Result<Option<usize>> {
        file::name(name.as_bytes())?;
        Ok(self.w.items.iter().position(|n| {
            n.id > file::ROOT
                && n.parent as usize == parent
                && (self.same(n.name(), name) || n.alias().eq_ignore_ascii_case(name.as_bytes()))
        }))
    }

    pub(super) fn index(&mut self) -> Result<()> {
        let mut root = Node {
            id: file::ROOT,
            attrs: DIR,
            first: self.geo.layout.root,
            ..Node::EMPTY
        };
        self.register(&mut root, true)?;
        self.w.items[0] = root;
        if self.geo.extended() {
            self.system(root)?;
        }
        let mut end = 1;
        let mut at = 0;
        while at < end {
            if self.w.items[at].dir() {
                self.folder(at, &mut end)?;
            }
            at += 1;
        }
        // Ссылки на свободные кластеры запрещены, включая собственную
        // карту занятости и таблицу перевода регистра exFAT.
        let bytes = self.geo.mapsize();
        let used = &self.w.used[..bytes];
        if used
            .iter()
            .zip(&self.w.work)
            .any(|(&u, &seen)| seen & !u != 0)
        {
            return Err(Status::Corrupt);
        }
        let count = self.geo.layout.count as usize;
        self.free = (0..count).filter(|&i| !bit(used, i)).count() as u32;
        self.hint = (0..count)
            .find(|&i| !bit(used, i))
            .map_or(2, |i| i as u32 + 2);
        Ok(())
    }

    fn folder(&mut self, parent: usize, end: &mut usize) -> Result<()> {
        let dir = self.w.items[parent];
        self.expand(dir)?;
        let ex = self.geo.extended();
        let mut rows = Rows::new();
        let mut group = Group::empty();
        let mut pos = 0;
        let mut dots = 0;
        let mut label = false;
        while pos < dir.capacity() {
            let row = rows.get(self, dir, pos)?;
            pos += 1;
            if row[0] == 0 {
                break;
            }
            if ex {
                match row[0] {
                    0..=0x7f => continue,
                    0x81 | 0x82 if parent == 0 => continue,
                    0x83 if parent == 0 && !label && row[1] <= 11 => {
                        label = true;
                        continue;
                    }
                    0x85 => {
                        if !(2..=18).contains(&row[1]) || pos + u32::from(row[1]) > dir.capacity() {
                            return Err(Status::Corrupt);
                        }
                        group.push(row)?;
                        for _ in 0..row[1] {
                            group.push(rows.get(self, dir, pos)?)?;
                            pos += 1;
                        }
                    }
                    _ => return Err(Status::Unsupported),
                }
            } else {
                if row[0] == 0xe5 {
                    if group.len != 0 {
                        return Err(Status::Corrupt);
                    }
                    continue;
                }
                if row[11] == 0xf {
                    group.push(row)?;
                    continue;
                }
                if row[11] & 8 != 0 {
                    if parent != 0 || label || row[11] & DIR != 0 || group.len != 0 {
                        return Err(Status::Corrupt);
                    }
                    label = true;
                    continue;
                }
                if row[0] == b'.' {
                    let head = (u32::from(word(&row, 20)) << 16) | u32::from(word(&row, 26));
                    let expected = if dots == 0 {
                        dir.first
                    } else if dir.parent == 0 {
                        0
                    } else {
                        self.w.items[dir.parent as usize].first
                    };
                    let name = if dots == 0 {
                        b".          "
                    } else {
                        b"..         "
                    };
                    if parent == 0
                        || dots >= 2
                        || pos != dots + 1
                        || head != expected
                        || &row[..11] != name
                        || row[11] & DIR == 0
                        || group.len != 0
                    {
                        return Err(Status::Corrupt);
                    }
                    dots += 1;
                    continue;
                }
                group.push(row)?;
            }
            let mut item = group.parse(&self.w.upper, ex)?;
            if self.search(parent, file::name(item.name())?)?.is_some()
                || (!item.alias().is_empty()
                    && self.search(parent, file::name(item.alias())?)?.is_some())
            {
                return Err(Status::Corrupt);
            }
            let unknown = !ex && item.dir();
            self.register(&mut item, unknown)?;
            item.parent = parent as u16;
            item.id = (self.next_id << 16) | (*end as u64 + 1);
            item.pos = pos - group.len as u32;
            self.next_id += 1;
            *self.w.items.get_mut(*end).ok_or(Status::Limit)? = item;
            *end += 1;
            group.len = 0;
        }
        if group.len != 0 || (!ex && parent != 0 && dots != 2) {
            return Err(Status::Corrupt);
        }
        if u64::from(pos) == MAX_ENTRIES && dir.size / 32 > MAX_ENTRIES {
            return Err(Status::Limit);
        }
        Ok(())
    }

    fn system(&mut self, root: Node) -> Result<()> {
        self.expand(root)?;
        let mut rows = Rows::new();
        let mut bitmap = None;
        let mut upper = None;
        let mut flags = 0;
        for i in 0..root.capacity() {
            let row = rows.get(self, root, i)?;
            let len = quad(&row, 24);
            let meta = Node {
                first: dword(&row, 20),
                size: len,
                valid: len,
                ..Node::EMPTY
            };
            match row[0] {
                0 => break,
                0x81 => {
                    if row[1] > 1 || flags & (1 << row[1]) != 0 || len != self.geo.mapsize() as u64
                    {
                        return Err(Status::Corrupt);
                    }
                    flags |= 1 << row[1];
                    if u64::from(row[1]) == self.geo.info[0] {
                        bitmap = Some(meta);
                    }
                }
                0x82 => {
                    if upper.is_some() || len == 0 || len > 131072 || !len.is_multiple_of(2) {
                        return Err(Status::Corrupt);
                    }
                    upper = Some((meta, dword(&row, 4)));
                }
                _ => {}
            }
        }
        if flags != (1 << self.geo.info[1]) - 1 {
            return Err(Status::Corrupt);
        }
        let mut bitmap = bitmap.ok_or(Status::Corrupt)?;
        let (mut upper, sum) = upper.ok_or(Status::Corrupt)?;
        self.register(&mut bitmap, false)?;
        self.register(&mut upper, false)?;
        self.expand(bitmap)?;
        let mut buf = [0; SECTOR];
        for i in (0..bitmap.size as usize).step_by(SECTOR) {
            let sector = self.offset(bitmap.clusters, i as u64)?;
            self.w.bitmap[i / SECTOR] = sector;
            self.sector(sector, &mut buf)?;
            let n = (bitmap.size as usize - i).min(SECTOR);
            self.w.used[i..i + n].copy_from_slice(&buf[..n]);
        }
        self.expand(upper)?;
        let mut check = 0;
        let mut skip = false;
        let mut index = 0usize;
        for i in (0..upper.size as usize).step_by(SECTOR) {
            let sector = self.offset(upper.clusters, i as u64)?;
            self.sector(sector, &mut buf)?;
            for pair in buf[..(upper.size as usize - i).min(SECTOR)]
                .as_chunks::<2>()
                .0
            {
                let v = u16::from_le_bytes(*pair);
                check = boot::checksum(boot::checksum(check, pair[0]), pair[1]);
                if skip {
                    let stop = index + usize::from(v);
                    if v == 0 || stop > 65536 {
                        return Err(Status::Corrupt);
                    }
                    while index < stop {
                        self.w.upper[index] = index as u16;
                        index += 1;
                    }
                    skip = false;
                } else if v == 0xffff && index < 65535 {
                    skip = true;
                } else {
                    *self.w.upper.get_mut(index).ok_or(Status::Corrupt)? = v;
                    index += 1;
                }
            }
        }
        if skip
            || index != 65536
            || check != sum
            || (0..128u8).any(|i| self.w.upper[usize::from(i)] != u16::from(i.to_ascii_uppercase()))
        {
            return Err(Status::Corrupt);
        }
        Ok(())
    }
}
