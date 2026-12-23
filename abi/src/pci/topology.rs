// SPDX-License-Identifier: Apache-2.0
//! Диапазоны шин PCI Express. Для каждой вторичной шины существует ровно
//! один путь к корню. Тот же расчёт выполняют pcid и ядро независимо.
#![forbid(unsafe_code)]

use super::bridge::Buses;
use crate::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Диапазон занят прошивкой. Пересылка под управлением AID запрещена.
    Reserved,
    Root,
    Upstream,
    Downstream,
}

impl Kind {
    /// За корневым или нисходящим портом может быть конечное устройство
    /// либо единственный восходящий порт следующего коммутатора.
    pub const fn point_to_point(self) -> bool {
        matches!(self, Self::Root | Self::Downstream)
    }
}

/// Ключом служит номер вторичной шины. Родительская шина закодирована в RID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    pub rid: u16,
    pub kind: Kind,
    pub end: u8,
    pub fixed: bool,
}

impl Link {
    pub const fn primary(self) -> u8 {
        (self.rid >> 8) as u8
    }
}

pub struct Tree {
    first: u8,
    last: u8,
    via: [Option<Link>; 256],
}

impl Tree {
    pub const fn new(first: u8, last: u8) -> Self {
        Self {
            first,
            last,
            via: [None; 256],
        }
    }

    pub fn parent(&self, bus: u8) -> Option<Link> {
        self.via[usize::from(bus)]
    }

    pub fn buses(&self, rid: u16) -> Option<Buses> {
        self.via.iter().enumerate().find_map(|(bus, entry)| {
            let link = (*entry)?;
            (link.rid == rid).then_some(Buses {
                secondary: bus as u8,
                subordinate: link.end,
            })
        })
    }

    pub fn links(&self) -> impl Iterator<Item = (u8, Link)> + '_ {
        self.via
            .iter()
            .enumerate()
            .filter_map(|(bus, link)| Some((bus as u8, (*link)?)))
    }

    /// Обход от конечной функции к корню. На каждом шаге номер шины
    /// строго уменьшается. Маршрут в стеке ядра не собирается.
    pub fn ancestors(&self, bus: u8) -> impl Iterator<Item = (u8, Link)> + '_ {
        core::iter::successors(self.parent(bus).map(|p| (bus, p)), |(_, p)| {
            let up = p.primary();
            self.parent(up).map(|link| (up, link))
        })
    }

    pub fn root_port(&self, bus: u8) -> Option<u16> {
        let (_, root) = self.ancestors(bus).last()?;
        (root.primary() == self.first && root.kind == Kind::Root).then_some(root.rid)
    }

    pub fn bound(&self, bus: u8) -> Option<u8> {
        if bus == self.first {
            Some(self.last)
        } else {
            self.parent(bus).map(|x| x.end)
        }
    }

    /// Самый большой непрерывный интервал, при равенстве — первый по номеру.
    /// На время обхода дочерних портов Subordinate покрывает весь интервал.
    pub fn space(&self, primary: u8) -> Option<Buses> {
        let limit = self.bound(primary)?;
        let mut next = primary.checked_add(1)?;
        let mut best = None;
        let mut offer = |lo: u8, hi: u8| {
            if best.is_none_or(|b: Buses| hi - lo > b.subordinate - b.secondary) {
                best = Some(Buses {
                    secondary: lo,
                    subordinate: hi,
                });
            }
        };
        for (bus, link) in self.links().filter(|(_, l)| l.primary() == primary) {
            if next < bus {
                offer(next, bus - 1)
            }
            if link.end == u8::MAX {
                return best;
            }
            next = link.end + 1;
        }
        if next <= limit {
            offer(next, limit)
        }
        best
    }

    /// Минимальная граница для занятого поддерева, с учётом резервов прошивки.
    pub fn required_end(&self, bus: u8) -> u8 {
        self.via
            .iter()
            .flatten()
            .filter(|p| p.primary() == bus)
            .map(|p| p.end)
            .max()
            .unwrap_or(bus)
    }

    /// Изменение проверяется до записи в ECAM. При неподтверждённой
    /// записи вызывающий восстанавливает регистр, дерево остаётся прежним.
    pub fn program(
        &mut self,
        rid: u16,
        kind: Kind,
        range: Buses,
        fixed: bool,
        commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let primary = (rid >> 8) as u8;
        let permitted = if primary == self.first {
            matches!(kind, Kind::Root | Kind::Reserved)
        } else {
            match self.parent(primary).map(|p| p.kind) {
                Some(Kind::Root | Kind::Downstream) => kind == Kind::Upstream && rid & 255 == 0,
                Some(Kind::Upstream) => kind == Kind::Downstream && rid & 7 == 0,
                _ => false,
            }
        };
        if !permitted {
            return Err(Error::NotSupported);
        }
        let old = self.buses(rid);
        let Buses {
            secondary,
            subordinate,
        } = range;
        if let Some(b) = old {
            let link = self.parent(b.secondary).ok_or(Error::BadState)?;
            if link.fixed || fixed || link.kind != kind {
                return Err(Error::AccessDenied);
            }
            if secondary != 0 && secondary != b.secondary {
                return Err(Error::Busy);
            }
            let needed = self.required_end(b.secondary);
            if needed > b.secondary && subordinate < needed {
                return Err(Error::Busy);
            }
        }
        if secondary == 0 {
            if subordinate != 0 || fixed || old.is_none() {
                return Err(Error::InvalidArgs);
            }
        } else {
            if primary >= secondary
                || secondary > subordinate
                || subordinate > self.bound(primary).ok_or(Error::OutOfRange)?
            {
                return Err(Error::OutOfRange);
            }
            if self.links().any(|(bus, link)| {
                link.rid != rid
                    && link.primary() == primary
                    && bus <= subordinate
                    && secondary <= link.end
            }) {
                return Err(Error::Busy);
            }
        }
        commit()?;
        if let Some(b) = old {
            self.via[usize::from(b.secondary)] = None;
        }
        if secondary != 0 {
            self.via[usize::from(secondary)] = Some(Link {
                rid,
                kind,
                end: subordinate,
                fixed,
            });
        }
        Ok(())
    }

    pub fn reserve(
        &mut self,
        rid: u16,
        kind: Kind,
        range: Buses,
        fixed: bool,
    ) -> Result<(), Error> {
        self.program(rid, kind, range, fixed, || Ok(()))
    }
}

/// Транзитивные группы изоляции. Биты — номера DEVICE_INFO.
/// При росте топологии нельзя задним числом объединить занятые группы.
pub struct Groups {
    members: [u64; 64],
    busy: u64,
}

impl Groups {
    pub const EMPTY: Self = Self {
        members: [0; 64],
        busy: 0,
    };

    pub fn members(&self, i: usize) -> Option<u64> {
        self.members.get(i).copied().filter(|&m| m != 0)
    }

    /// Прямая связь означает общую ветвь, многофункциональный слот,
    /// StreamID либо DeviceID. Сначала объединяем все их классы.
    pub fn insert(
        &mut self,
        i: usize,
        mut adjacent: u64,
        commit: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if i >= 64 || self.members[i] != 0 {
            return Err(Error::BadState);
        }
        let mut class = 1u64 << i;
        while adjacent != 0 {
            let j = adjacent.trailing_zeros() as usize;
            adjacent &= adjacent - 1;
            class |= self.members(j).ok_or(Error::NotFound)?;
        }
        if class & self.busy != 0 {
            return Err(Error::Busy);
        }
        commit()?;
        let mut pending = class;
        while pending != 0 {
            let j = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            self.members[j] = class;
        }
        Ok(())
    }

    pub fn take(&mut self, i: usize) -> Result<(), Error> {
        let class = self.members(i).ok_or(Error::NotFound)?;
        if self.busy & class != 0 {
            return Err(Error::Busy);
        }
        self.busy |= 1u64 << i;
        Ok(())
    }

    pub fn release(&mut self, i: usize) {
        if i < 64 {
            self.busy &= !(1u64 << i);
        }
    }
}

#[cfg(test)]
mod tests;
