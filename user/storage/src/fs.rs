// SPDX-License-Identifier: Apache-2.0
//! Общая семантика ссылок и открытых объектов. Дескриптор клиента
//! не содержит номера файла или прав на данные. Их задаёт запись, которую
//! сервис находит по бэджу IPC. При исчерпании счётчик не оборачивается.

use aid_abi::file::{self, Kind, Status};

pub type Result<T> = core::result::Result<T, Status>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub kind: Kind,
    pub size: u64,
}

pub struct Entry {
    pub cursor: u64,
    pub kind: Kind,
    pub len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grant {
    pub node: u64,
    pub rights: u32,
}

impl Grant {
    pub fn require(self, mask: u32) -> Result<()> {
        if mask & !self.rights != 0 {
            Err(Status::Denied)
        } else {
            Ok(())
        }
    }

    pub fn restrict(self, rights: u32) -> Result<Self> {
        self.require(rights)?;
        Ok(Self {
            node: self.node,
            rights,
        })
    }
}

#[derive(Clone, Copy)]
struct Alias {
    badge: u64,
    grant: Grant,
}

pub struct Aliases<const N: usize> {
    entries: [Option<Alias>; N],
    last: u64,
}

impl<const N: usize> Default for Aliases<N> {
    fn default() -> Self {
        Self {
            entries: [None; N],
            last: 0,
        }
    }
}

impl<const N: usize> Aliases<N> {
    pub fn find(&self, badge: u64) -> Result<Grant> {
        self.entries
            .iter()
            .flatten()
            .find(|r| r.badge == badge)
            .map(|r| r.grant)
            .ok_or(Status::Missing)
    }

    pub fn insert(&mut self, grant: Grant) -> Result<u64> {
        if grant.node == 0 || grant.rights & !file::ALL != 0 {
            return Err(Status::Invalid);
        }
        if let Some(r) = self.entries.iter().flatten().find(|r| r.grant == grant) {
            return Ok(r.badge);
        }
        let r = self
            .entries
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Status::Limit)?;
        self.last = self.last.checked_add(1).ok_or(Status::Limit)?;
        *r = Some(Alias {
            badge: self.last,
            grant,
        });
        Ok(self.last)
    }

    /// Бэджи из уже поставленных в очередь сообщений тоже устаревают.
    /// Счётчик остаётся монотонным.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub fn forget(&mut self, node: u64) {
        for r in &mut self.entries {
            if r.is_some_and(|a| a.grant.node == node) {
                *r = None;
            }
        }
    }
}

/// Идентификаторы узлов — только у сервиса. Сервер вызывает retain перед
/// выдачей канала и release после закрытия, включая отказ передачи.
pub trait Volume {
    fn info(&mut self, node: u64) -> Result<Info>;
    fn lookup(&mut self, dir: u64, name: &str) -> Result<u64>;
    fn enumerate(&mut self, dir: u64, after: u64, name: &mut [u8]) -> Result<Option<Entry>>;
    fn read(&mut self, node: u64, at: u64, dst: &mut [u8]) -> Result<usize>;
    fn retain(&mut self, node: u64) -> Result<()> {
        self.info(node).map(|_| ())
    }
    fn release(&mut self, _node: u64) {}
    fn create(&mut self, _dir: u64, _name: &str, _kind: Kind) -> Result<u64> {
        Err(Status::Denied)
    }
    fn remove(&mut self, _dir: u64, _name: &str) -> Result<u64> {
        Err(Status::Denied)
    }
    fn rename(&mut self, _dir: u64, _old: &str, _new: &str) -> Result<()> {
        Err(Status::Denied)
    }
    fn resize(&mut self, _node: u64, _size: u64) -> Result<()> {
        Err(Status::Denied)
    }
    fn write(&mut self, _node: u64, _at: u64, _src: &[u8]) -> Result<()> {
        Err(Status::Denied)
    }
    fn sync(&mut self, _node: u64) -> Result<()> {
        Err(Status::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_are_monotonic_and_never_raise_rights() {
        let mut a = Aliases::<2>::default();
        let g = Grant {
            node: 1,
            rights: file::READ_ONLY,
        };
        let narrow = g.restrict(file::READ).unwrap();
        assert_eq!(narrow.restrict(file::WRITE), Err(Status::Denied));
        let badge = a.insert(g).unwrap();
        assert_eq!(a.insert(g), Ok(badge));
        assert_eq!(a.find(badge), Ok(g));
        assert_eq!(a.find(0), Err(Status::Missing));
        let child = a.insert(narrow).unwrap();
        assert_eq!(a.insert(Grant { node: 2, ..g }), Err(Status::Limit));
        a.forget(1);
        assert!(a.insert(g).unwrap() > child);
        assert_eq!(a.find(child), Err(Status::Missing));
        assert_eq!(a.find(badge), Err(Status::Missing));
        a.last = u64::MAX;
        assert_eq!(a.insert(narrow), Err(Status::Limit));
    }
}
