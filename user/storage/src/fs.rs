// SPDX-License-Identifier: Apache-2.0
//! Общая семантика ссылок и открытых объектов. Дескриптор клиента
//! ссылается на объект через бэдж IPC. Таблица хранит соответствие бэджей
//! узлам и выданным правам. Номера удалённых серий не используются повторно.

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

// В каждой серии бэджей зарезервировано по одному значению на
// каждую маску прав. Запоминаем только выданные маски. Открытия
// одного файла для чтения и записи занимают один слот, даже если
// клиент затем получил много разных ограничений той же ссылки.
const RIGHTS_BITS: u32 = file::ALL.count_ones();
const SLOT_BITS: u32 = 11;
const SLOTS: usize = 1 << SLOT_BITS;
const MASK_WORDS: usize = (file::ALL as usize + 1).div_ceil(64);
const _: () = assert!(file::ALL == 0x3ff);

#[derive(Clone, Copy)]
struct Alias {
    node: u64,
    prefix: u64,
    issued: [u64; MASK_WORDS],
}
impl Alias {
    const EMPTY: Self = Self {
        node: 0,
        prefix: 0,
        issued: [0; MASK_WORDS],
    };

    // Вызывается после проверки маски, бит существует и для нулевых прав.
    fn bit(mask: u32) -> (usize, u64) {
        (mask as usize / 64, 1 << (mask % 64))
    }
}

/// Таблица на N различных объектов. Нулевое представление допустимо
/// и совпадает с пустым состоянием при первом монтировании.
pub struct Aliases<const N: usize> {
    entries: [Alias; N],
    last: u64,
}

impl<const N: usize> Default for Aliases<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Aliases<N> {
    /// Номера серий общие для всех слотов данного тома.
    pub const fn new() -> Self {
        const { assert!(N <= SLOTS) };
        Self {
            entries: [Alias::EMPTY; N],
            last: 0,
        }
    }

    /// Полученный от ядра бэдж должен совпадать и с действующей
    /// серией, и с одной из действительно выданных масок.
    pub fn find(&self, badge: u64) -> Result<Grant> {
        let index = (badge >> RIGHTS_BITS) as usize & (SLOTS - 1);
        let entry = self.entries.get(index).ok_or(Status::Missing)?;
        let rights = badge as u32 & file::ALL;
        let (word, bit) = Alias::bit(rights);
        if entry.node == 0
            || entry.prefix != badge & !u64::from(file::ALL)
            || entry.issued[word] & bit == 0
        {
            return Err(Status::Missing);
        }
        Ok(Grant {
            node: entry.node,
            rights,
        })
    }

    /// Новую серию выдаём только при первом обращении к узлу.
    pub fn insert(&mut self, grant: Grant) -> Result<u64> {
        if grant.node == 0 || grant.rights & !file::ALL != 0 {
            return Err(Status::Invalid);
        }
        let index = match self.entries.iter().position(|a| a.node == grant.node) {
            Some(i) => i,
            None => {
                let i = self
                    .entries
                    .iter()
                    .position(|a| a.node == 0)
                    .ok_or(Status::Limit)?;
                let serial = self
                    .last
                    .checked_add(1)
                    .filter(|&v| v <= u64::MAX >> (SLOT_BITS + RIGHTS_BITS))
                    .ok_or(Status::Limit)?;
                let prefix = ((serial << SLOT_BITS) | i as u64) << RIGHTS_BITS;
                self.entries[i] = Alias {
                    node: grant.node,
                    prefix,
                    ..Alias::EMPTY
                };
                self.last = serial;
                i
            }
        };
        let entry = &mut self.entries[index];
        let (word, bit) = Alias::bit(grant.rights);
        entry.issued[word] |= bit;
        Ok(entry.prefix | u64::from(grant.rights))
    }

    /// После отзыва устаревают и бэджи в очереди. Номера серий не повторяются.
    pub fn clear(&mut self) {
        self.entries.fill(Alias::EMPTY);
    }

    /// Удаление объекта прекращает действие всех его ссылок.
    pub fn forget(&mut self, node: u64) {
        if let Some(entry) = self.entries.iter_mut().find(|a| a.node == node) {
            *entry = Alias::EMPTY;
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
    fn each_node_keeps_all_rights_combinations_without_consuming_other_slots() {
        let mut a = Aliases::<64>::new();
        for node in 1..=64 {
            for rights in 0..=file::ALL {
                let grant = Grant { node, rights };
                let id = a.insert(grant).unwrap();
                assert_eq!(a.find(id), Ok(grant));
                assert_eq!(a.insert(grant), Ok(id));
            }
        }
        assert_eq!(
            a.insert(Grant {
                node: 65,
                rights: file::READ
            }),
            Err(Status::Limit)
        );
        let grant = Grant {
            node: 15,
            rights: file::READ,
        };
        let stale = a.insert(grant).unwrap();
        a.forget(15);
        let current = a.insert(Grant { node: 65, ..grant }).unwrap();
        assert_ne!(current, stale);
        assert_eq!(a.find(stale), Err(Status::Missing));
        assert_eq!(a.find(current).unwrap().node, 65);
        a.clear();
        assert_eq!(a.find(current), Err(Status::Missing));
        let fresh = a.insert(grant).unwrap();
        assert_ne!(fresh, stale);
        assert_eq!(a.find(stale), Err(Status::Missing));
    }

    #[test]
    fn every_indexed_node_can_receive_a_reference() {
        const N: usize = crate::fat::volume::NODES;
        let mut table = Aliases::<N>::new();
        let mut ids = [0; N];
        for (i, id) in ids.iter_mut().enumerate() {
            *id = table
                .insert(Grant {
                    node: u64::MAX - i as u64,
                    rights: file::ALL,
                })
                .unwrap();
        }
        for (i, id) in ids.into_iter().enumerate().rev() {
            assert_eq!(table.find(id).unwrap().node, u64::MAX - i as u64);
        }
        let prev = ids[N - 1];
        table.forget(u64::MAX - (N - 1) as u64);
        let id = table.insert(Grant { node: 1, rights: 0 }).unwrap();
        assert_eq!(table.find(prev), Err(Status::Missing));
        assert_eq!(table.find(id), Ok(Grant { node: 1, rights: 0 }));
    }

    #[test]
    fn aliases_require_an_issued_mask_and_never_wrap_the_generation() {
        let mut a = Aliases::<2>::new();
        let g = Grant {
            node: 1,
            rights: file::READ,
        };
        assert_eq!(a.insert(Grant { node: 0, ..g }), Err(Status::Invalid));
        assert_eq!(
            a.insert(Grant {
                rights: file::ALL + 1,
                ..g
            }),
            Err(Status::Invalid)
        );
        a.last = (u64::MAX >> (SLOT_BITS + RIGHTS_BITS)) - 1;
        let badge = a.insert(g).unwrap();
        assert_eq!(a.find(badge | u64::from(file::WRITE)), Err(Status::Missing));
        assert_eq!(a.find(u64::MAX), Err(Status::Missing));
        assert_eq!(a.find(badge), Ok(g));
        assert_eq!(a.insert(Grant { node: 2, ..g }), Err(Status::Limit));
        assert_eq!(a.insert(g), Ok(badge));
        a.clear();
        assert_eq!(a.insert(g), Err(Status::Limit));
        assert_eq!(a.find(badge), Err(Status::Missing));
    }

    #[test]
    fn alias_series_are_monotonic_and_never_raise_rights() {
        let mut a = Aliases::<1>::default();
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
        a.forget(1);
        a.last = u64::MAX;
        assert_eq!(a.insert(narrow), Err(Status::Limit));
    }
}
