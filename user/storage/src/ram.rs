// SPDX-License-Identifier: Apache-2.0
//! RAM-ФС. Разреженные файлы в конечном пуле страниц. Буферы и метаданные
//! хранятся в самом экземпляре тома. Узлы и страницы принадлежат одному
//! обработчику. Номера узлов возрастают и после удаления не повторяются.

use super::fs::{Entry, Info, Result, Volume};
use aid_abi::file::{self, Kind, Status};

const PAGE: usize = 4096;
const MAX_SIZE: u64 = 1 << 40;
/// Узлы RAM-ФС, включая корень.
pub const NODES: usize = 64;

#[derive(Clone, Copy)]
struct Node {
    id: u64,
    parent: u64,
    kind: Kind,
    len: usize,
    name: [u8; file::NAME],
    size: u64,
    leases: u32,
}

impl Node {
    const EMPTY: Self = Self {
        id: 0,
        parent: 0,
        kind: Kind::File,
        name: [0; file::NAME],
        len: 0,
        size: 0,
        leases: 0,
    };
    fn set_name(&mut self, s: &str) {
        self.len = s.len();
        self.name[..self.len].copy_from_slice(s.as_bytes());
    }
}

#[derive(Clone, Copy)]
struct Page {
    owner: u64,
    index: u64,
    bytes: [u8; PAGE],
}

impl Page {
    const FREE: Self = Self {
        owner: 0,
        index: 0,
        bytes: [0; PAGE],
    };

    fn matches(&self, id: u64, index: u64) -> bool {
        self.owner == id && self.index == index
    }
}

pub struct Ram<const PAGES: usize> {
    nodes: [Node; NODES],
    pages: [Page; PAGES],
    last: u64,
}

impl<const P: usize> Default for Ram<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const P: usize> Ram<P> {
    pub const fn new() -> Self {
        let mut nodes = [Node::EMPTY; NODES];
        nodes[0].id = file::ROOT;
        nodes[0].kind = Kind::Directory;
        Self {
            nodes,
            pages: [Page::FREE; P],
            last: file::ROOT,
        }
    }

    fn pos(&self, id: u64) -> Result<usize> {
        self.nodes
            .iter()
            .position(|n| n.id == id && id != 0)
            .ok_or(Status::Missing)
    }

    fn directory(&self, id: u64) -> Result<()> {
        let node = &self.nodes[self.pos(id)?];
        if node.kind == Kind::Directory {
            Ok(())
        } else {
            Err(Status::NotDirectory)
        }
    }

    fn file(&self, id: u64) -> Result<usize> {
        let i = self.pos(id)?;
        if self.nodes[i].kind == Kind::File {
            Ok(i)
        } else {
            Err(Status::IsDirectory)
        }
    }

    fn named(&self, dir: u64, name: &str) -> Result<Option<usize>> {
        self.directory(dir)?;
        file::name(name.as_bytes())?;
        Ok(self
            .nodes
            .iter()
            .position(|n| n.parent == dir && &n.name[..n.len] == name.as_bytes()))
    }

    fn free(&mut self, i: usize) {
        let id = self.nodes[i].id;
        self.nodes[i] = Node::EMPTY;
        for page in &mut self.pages {
            if page.owner == id {
                page.owner = 0;
            }
        }
    }

    fn page(&self, id: u64, index: u64) -> Option<usize> {
        self.pages.iter().position(|p| p.matches(id, index))
    }
}

impl<const P: usize> Volume for Ram<P> {
    fn info(&mut self, id: u64) -> Result<Info> {
        let n = &self.nodes[self.pos(id)?];
        Ok(Info {
            kind: n.kind,
            size: n.size,
        })
    }

    fn retain(&mut self, id: u64) -> Result<()> {
        let i = self.pos(id)?;
        let n = &mut self.nodes[i];
        n.leases = n.leases.checked_add(1).ok_or(Status::Limit)?;
        Ok(())
    }

    fn release(&mut self, id: u64) {
        if let Ok(i) = self.pos(id) {
            let n = &mut self.nodes[i];
            n.leases = n.leases.saturating_sub(1);
            if n.leases == 0 && n.parent == 0 && id != file::ROOT {
                self.free(i);
            }
        }
    }

    fn create(&mut self, dir: u64, name: &str, kind: Kind) -> Result<u64> {
        if self.named(dir, name)?.is_some() {
            return Err(Status::Exists);
        }
        let n = self
            .nodes
            .iter_mut()
            .find(|n| n.id == 0)
            .ok_or(Status::Limit)?;
        self.last = self.last.checked_add(1).ok_or(Status::Limit)?;
        n.id = self.last;
        n.parent = dir;
        n.kind = kind;
        n.set_name(name);
        Ok(n.id)
    }

    fn lookup(&mut self, dir: u64, name: &str) -> Result<u64> {
        let i = self.named(dir, name)?.ok_or(Status::Missing)?;
        Ok(self.nodes[i].id)
    }

    fn enumerate(&mut self, dir: u64, after: u64, name: &mut [u8]) -> Result<Option<Entry>> {
        self.directory(dir)?;
        let next = self
            .nodes
            .iter()
            .filter(|n| n.parent == dir && n.id > after)
            .min_by_key(|n| n.id);
        let Some(n) = next else {
            return Ok(None);
        };
        name.get_mut(..n.len)
            .ok_or(Status::Range)?
            .copy_from_slice(&n.name[..n.len]);
        Ok(Some(Entry {
            cursor: n.id,
            kind: n.kind,
            len: n.len,
        }))
    }

    fn remove(&mut self, dir: u64, name: &str) -> Result<u64> {
        let i = self.named(dir, name)?.ok_or(Status::Missing)?;
        let id = self.nodes[i].id;
        if self.nodes[i].kind == Kind::Directory {
            if self.nodes.iter().any(|n| n.parent == id) {
                return Err(Status::NotEmpty);
            }
            if self.nodes[i].leases != 0 {
                return Err(Status::Busy);
            }
        }
        // Открытый файл остаётся доступен по каналу до последнего release.
        self.nodes[i].parent = 0;
        if self.nodes[i].leases == 0 {
            self.free(i);
        }
        Ok(id)
    }

    fn rename(&mut self, dir: u64, old: &str, new: &str) -> Result<()> {
        let i = self.named(dir, old)?.ok_or(Status::Missing)?;
        if old != new && self.named(dir, new)?.is_some() {
            return Err(Status::Exists);
        }
        self.nodes[i].set_name(new);
        Ok(())
    }

    fn resize(&mut self, id: u64, size: u64) -> Result<()> {
        let i = self.file(id)?;
        if size > MAX_SIZE {
            return Err(Status::Range);
        }
        if size < self.nodes[i].size {
            for p in &mut self.pages {
                if p.owner != id {
                    continue;
                }
                let base = p.index * PAGE as u64;
                if base >= size {
                    p.owner = 0;
                } else if size - base < PAGE as u64 {
                    p.bytes[(size - base) as usize..].fill(0);
                }
            }
        }
        self.nodes[i].size = size;
        Ok(())
    }

    fn read(&mut self, id: u64, at: u64, dst: &mut [u8]) -> Result<usize> {
        let size = self.nodes[self.file(id)?].size;
        let len = (dst.len() as u64).min(size.saturating_sub(at)) as usize;
        let mut done = 0;
        while done < len {
            let offset = at + done as u64;
            let within = (offset % PAGE as u64) as usize;
            let n = (PAGE - within).min(len - done);
            let out = &mut dst[done..done + n];
            if let Some(i) = self.page(id, offset / PAGE as u64) {
                out.copy_from_slice(&self.pages[i].bytes[within..within + n]);
            } else {
                out.fill(0);
            }
            done += n;
        }
        Ok(done)
    }

    fn write(&mut self, id: u64, at: u64, src: &[u8]) -> Result<()> {
        let i = self.file(id)?;
        let end = at
            .checked_add(src.len() as u64)
            .filter(|&v| v <= MAX_SIZE)
            .ok_or(Status::Range)?;
        if src.is_empty() {
            return Ok(());
        }
        // Нехватка страниц не оставляет частичной записи и не меняет размер.
        let first = at / PAGE as u64;
        let last = (end - 1) / PAGE as u64;
        if last - first >= P as u64 {
            return Err(Status::Limit);
        }
        let needed = (first..=last)
            .filter(|&j| self.page(id, j).is_none())
            .count();
        if needed > self.pages.iter().filter(|p| p.owner == 0).count() {
            return Err(Status::Limit);
        }
        let mut done = 0;
        for index in first..=last {
            let pos = if let Some(pos) = self.page(id, index) {
                pos
            } else {
                let pos = self
                    .pages
                    .iter()
                    .position(|p| p.owner == 0)
                    .ok_or(Status::Limit)?;
                let p = &mut self.pages[pos];
                p.bytes.fill(0);
                p.owner = id;
                p.index = index;
                pos
            };
            let within = ((at + done as u64) % PAGE as u64) as usize;
            let n = (PAGE - within).min(src.len() - done);
            self.pages[pos].bytes[within..within + n].copy_from_slice(&src[done..done + n]);
            done += n;
        }
        self.nodes[i].size = self.nodes[i].size.max(end);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use file::ROOT;

    #[test]
    fn unlinked_data_lives_for_exactly_the_lease() {
        let mut r = Ram::<1>::new();
        let d = r.create(ROOT, "данные", Kind::Directory).unwrap();
        let f = r.create(d, "запись", Kind::File).unwrap();
        assert_eq!(r.create(d, "запись", Kind::File), Err(Status::Exists));
        assert_eq!(r.create(f, "x", Kind::File), Err(Status::NotDirectory));
        assert_eq!(r.remove(ROOT, "данные"), Err(Status::NotEmpty));
        assert_eq!(r.write(d, 0, &[1]), Err(Status::IsDirectory));
        r.write(f, 0, b"abc").unwrap();
        r.rename(d, "запись", "архив").unwrap();
        assert_eq!(r.lookup(d, "запись"), Err(Status::Missing));
        assert_eq!(r.lookup(d, "архив"), Ok(f));
        let mut name = [0; file::NAME];
        let e = r.enumerate(d, 0, &mut name).unwrap().unwrap();
        assert_eq!(&name[..e.len], "архив".as_bytes());
        assert!(r.enumerate(d, e.cursor, &mut name).unwrap().is_none());
        r.retain(f).unwrap();
        r.retain(f).unwrap();
        assert_eq!(r.remove(d, "архив"), Ok(f));
        r.release(f);
        let fresh = r.create(d, "архив", Kind::File).unwrap();
        assert_ne!(fresh, f);
        assert_eq!(r.write(fresh, 0, b"x"), Err(Status::Limit));
        let mut buf = [0; 4];
        assert_eq!(r.read(f, 0, &mut buf), Ok(3));
        assert_eq!(&buf[..3], b"abc");
        r.release(f);
        assert_eq!(r.info(f), Err(Status::Missing));
        r.write(fresh, 3, b"y").unwrap();
        assert_eq!(r.read(fresh, 0, &mut buf), Ok(4));
        assert_eq!(buf, [0, 0, 0, b'y']);
    }

    #[test]
    fn write_reserves_all_pages_and_truncation_zeroes_the_tail() {
        let mut r = Ram::<2>::new();
        let f = r.create(ROOT, "a", Kind::File).unwrap();
        let at = PAGE as u64 - 2;
        r.write(f, at, b"abcd").unwrap();
        assert_eq!(r.write(f, at + 3, &[0; PAGE]), Err(Status::Limit));
        assert_eq!(r.write(f, u64::MAX, &[0]), Err(Status::Range));
        let mut bytes = [42; 4];
        assert_eq!(r.read(f, at, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"abcd");
        r.resize(f, at + 1).unwrap();
        r.resize(f, MAX_SIZE).unwrap();
        assert_eq!(r.read(f, at, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"a\0\0\0");
        assert_eq!(r.read(f, u64::MAX, &mut bytes), Ok(0));
        assert_eq!(r.write(f, MAX_SIZE - 1, b"x"), Ok(()));
        assert_eq!(r.read(f, MAX_SIZE - 4, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"\0\0\0x");
    }

    #[test]
    fn model_sparse_file() {
        let seed = vec![
            0, 255, 1, 7, 0, 8, 2, 9, 1, 25, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
        ];
        aid_mutfuzz::run("ram-file", &[seed], 1200, aid_mutfuzz::as_is, |b| {
            let mut r = Ram::<3>::new();
            let id = r.create(ROOT, "t", Kind::File).unwrap();
            let mut expected = Vec::new();
            for &[op, low, high, value] in b.as_chunks::<4>().0.iter().take(64) {
                let at = usize::from(high % 3) * PAGE + usize::from(low) * 15;
                if op & 1 == 0 {
                    r.write(id, at as u64, &[value; 3]).unwrap();
                    expected.resize(expected.len().max(at + 3), 0);
                    expected[at..at + 3].fill(value);
                } else {
                    r.resize(id, at as u64).unwrap();
                    expected.resize(at, 0);
                }
            }
            let mut got = vec![0xff; 3 * PAGE];
            let n = r.read(id, 0, &mut got).unwrap();
            assert_eq!(n, expected.len());
            assert_eq!(&got[..n], expected);
            assert!(got[n..].iter().all(|&b| b == 0xff));
        });
    }
}
