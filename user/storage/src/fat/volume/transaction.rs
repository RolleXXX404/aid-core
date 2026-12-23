// SPDX-License-Identifier: Apache-2.0
//! Изменение одного объекта. Сначала план и проверка всех пределов,
//! затем отметка грязного тома, данные, выделение, публикация записи,
//! возврат хвоста, счётчики свободного места. После ошибки отката
//! доступ к этому экземпляру закрыт. Это не журнал на носителе.
use super::*;

const LIMIT: usize = 512;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(super) enum Phase {
    Data = 0,
    Allocate,
    Publish,
    Release,
    Summary,
}
#[derive(Clone, Copy)]
struct Patch {
    at: u64,
    phase: Phase,
    before: Sector,
    after: Sector,
}

impl Patch {
    const EMPTY: Self = Self {
        at: 0,
        phase: Phase::Data,
        before: [0; SECTOR],
        after: [0; SECTOR],
    };
}

pub(super) struct Journal {
    edits: [Patch; LIMIT],
    n: usize,
    // Обнуление необходимо только для байтов, не видимых по прежней
    // длине файла. Поэтому полные секторы не требуют копии для отката.
    zeros: [(u64, u64); LIMIT],
    ranges: usize,
    order: [u16; LIMIT],
    touched: usize,
    clearing: bool,
}
impl Journal {
    pub const EMPTY: Self = Self {
        edits: [Patch::EMPTY; LIMIT],
        n: 0,
        zeros: [(0, 0); LIMIT],
        ranges: 0,
        order: [0; LIMIT],
        touched: 0,
        clearing: false,
    };
    pub fn reset(&mut self) {
        self.n = 0;
        self.ranges = 0;
        self.touched = 0;
        self.clearing = false;
    }
    pub fn zero(&mut self, start: u64, len: u64) -> Result<()> {
        let end = start.checked_add(len).ok_or(Status::Range)?;
        if let Some((_, tail)) = self.zeros[..self.ranges].last_mut()
            && *tail == start
        {
            *tail = end;
            return Ok(());
        }
        *self.zeros.get_mut(self.ranges).ok_or(Status::Limit)? = (start, end);
        self.ranges += 1;
        Ok(())
    }
    fn find(&self, at: u64) -> Option<usize> {
        self.edits[..self.n].iter().position(|p| p.at == at)
    }
    pub fn fresh(&self, at: u64) -> bool {
        self.zeros[..self.ranges]
            .iter()
            .any(|&(s, e)| s <= at && at < e)
    }
}

impl Geometry {
    fn marker(self, at: u64) -> bool {
        if self.extended() {
            at == 0
        } else {
            at == self.layout.table || Some(at) == self.mirror
        }
    }
    /// Не копировать в снимок посторонние изменения из соседних
    /// ячеек той же FAT или битовой карты. Этап подготовки ещё
    /// ничего не записал на устройство.
    fn matches_map(
        self,
        at: u64,
        sector: &Sector,
        links: &[u32],
        used: &[u8],
        bitmap: &[u64],
        phase: Phase,
    ) -> bool {
        let count = self.layout.count as usize;
        let entries = SECTOR / 4;
        for table in [Some(self.layout.table), self.mirror].into_iter().flatten() {
            if !(table..table + ((count + 2).div_ceil(entries) as u64)).contains(&at) {
                continue;
            }
            let base = (at - table) as usize * entries;
            let mask = if self.extended() {
                u32::MAX
            } else {
                0x0fff_ffff
            };
            return sector
                .as_chunks::<4>()
                .0
                .iter()
                .enumerate()
                .all(|(i, word)| {
                    let c = base + i;
                    !(2..count + 2).contains(&c) || links[c - 2] == u32::from_le_bytes(*word) & mask
                });
        }
        if self.extended() && matches!(phase, Phase::Allocate | Phase::Release) {
            let span = self.mapsize();
            let Some(i) = bitmap[..span.div_ceil(SECTOR)]
                .iter()
                .position(|&s| s == at)
            else {
                return false;
            };
            let start = i * SECTOR;
            let len = (span - start).min(SECTOR);
            return sector[..len] == used[start..start + len];
        }
        true
    }

    fn dirty(self, b: &mut Sector) {
        if self.extended() {
            b[106] |= 2;
        } else {
            b[7] &= !8;
        }
    }
}

impl<D: Disk> Mounted<'_, D> {
    pub(super) fn edit(&mut self, at: u64, phase: Phase) -> Result<&mut Sector> {
        if at >= self.geo.layout.total {
            return Err(Status::Corrupt);
        }
        let j = &mut self.w.journal;
        let i = if let Some(i) = j.find(at) {
            i
        } else {
            let i = j.n;
            let fresh = j.fresh(at);
            let p = j.edits.get_mut(i).ok_or(Status::Limit)?;
            self.io.read_sector(at, &mut p.before)?;
            if !self.geo.matches_map(
                at,
                &p.before,
                &self.w.links,
                &self.w.used,
                &self.w.bitmap,
                phase,
            ) {
                self.poisoned = true;
                return Err(Status::Corrupt);
            }
            p.at = at;
            p.phase = phase;
            if fresh {
                p.after.fill(0);
            } else {
                p.after = p.before;
            }
            j.n += 1;
            i
        };
        let p = &mut j.edits[i];
        p.phase = p.phase.max(phase);
        Ok(&mut p.after)
    }

    fn counters(&mut self) -> Result<()> {
        let g = self.geo;
        let free = self.free;
        let hint = self.hint;
        if g.extended() {
            let b = self.edit(0, Phase::Summary)?;
            if word(b, 106) & 0xe != 0 || &b[3..11] != b"EXFAT   " {
                return Err(Status::Corrupt);
            }
            b[112] = ((g.layout.count - u64::from(free)) * 100 / g.layout.count) as u8;
        } else {
            for table in [Some(g.layout.table), g.mirror].into_iter().flatten() {
                let b = self.edit(table, Phase::Data)?;
                if dword(b, 4) & 0x0c00_0000 != 0x0c00_0000 {
                    return Err(Status::Corrupt);
                }
            }
            for at in g.info.into_iter().filter(|&n| n != 0) {
                let b = self.edit(at, Phase::Summary)?;
                if dword(b, 0) != 0x4161_5252
                    || dword(b, 484) != 0x6141_7272
                    || dword(b, 508) != 0xaa55_0000
                {
                    return Err(Status::Corrupt);
                }
                put(b, 488, free);
                put(b, 492, if free == 0 { u32::MAX } else { hint });
            }
        }
        Ok(())
    }

    fn mark(&mut self, dirty: bool, restore: bool) -> Result<()> {
        let g = self.geo;
        let j = &self.w.journal;
        for p in &j.edits[..j.n] {
            if g.marker(p.at) {
                let mut b = if restore { p.before } else { p.after };
                if dirty {
                    g.dirty(&mut b);
                }
                self.io.write_sector(p.at, &b)?;
            }
        }
        self.io.flush()
    }

    fn commit(&mut self) -> Result<()> {
        self.mark(true, true)?;
        let g = self.geo;
        let j = &mut self.w.journal;
        for &(start, end) in &j.zeros[..j.ranges] {
            for at in start..end {
                self.io.write_sector(at, &[0; SECTOR])?;
            }
        }
        for phase in [
            Phase::Data,
            Phase::Allocate,
            Phase::Publish,
            Phase::Release,
            Phase::Summary,
        ] {
            let mut changed = phase == Phase::Data && j.ranges != 0;
            for (i, p) in j.edits[..j.n].iter().enumerate() {
                if p.phase != phase {
                    continue;
                }
                let mut b = p.after;
                if g.marker(p.at) {
                    g.dirty(&mut b);
                }
                // Отказ может означать и уже выполненную запись.
                j.order[j.touched] = i as u16;
                j.touched += 1;
                self.io.write_sector(p.at, &b)?;
                changed = true;
            }
            if changed {
                self.io.flush()?;
            }
        }
        self.w.journal.clearing = true;
        self.mark(false, false)
    }

    fn restore(&mut self) -> Result<()> {
        // Запись чистого признака тоже может завершиться ошибкой
        // после попадания на диск. До начала обратных изменений
        // снова помечаем ещё согласованное новое состояние грязным.
        if self.w.journal.clearing {
            self.mark(true, false)?;
        }
        let g = self.geo;
        let j = &self.w.journal;
        for &i in j.order[..j.touched].iter().rev() {
            let p = &j.edits[usize::from(i)];
            let mut b = p.before;
            if g.marker(p.at) {
                g.dirty(&mut b);
            }
            self.io.write_sector(p.at, &b)?;
        }
        self.io.flush()?;
        self.mark(false, true)
    }

    fn publish(&mut self) {
        let g = self.geo;
        self.w.used[..g.mapsize()].copy_from_slice(&self.w.work[..g.mapsize()]);
        let j = &self.w.journal;
        let end = g.layout.table + (g.layout.count + 2).div_ceil((SECTOR / 4) as u64);
        for p in &j.edits[..j.n] {
            if !(g.layout.table..end).contains(&p.at) {
                continue;
            }
            let first = (p.at - g.layout.table) as usize * (SECTOR / 4);
            for (i, v) in p.after.as_chunks::<4>().0.iter().enumerate() {
                let c = first + i;
                if (2..g.layout.count as usize + 2).contains(&c) {
                    let raw = u32::from_le_bytes(*v);
                    self.w.links[c - 2] = if g.extended() { raw } else { raw & 0x0fff_ffff };
                }
            }
        }
    }

    pub(super) fn update<T>(&mut self, plan: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.writable()?;
        let n = self.geo.mapsize();
        let before = (self.free, self.hint);
        self.w.work[..n].copy_from_slice(&self.w.used[..n]);
        self.w.journal.reset();
        let result = (|| {
            let value = plan(self)?;
            self.counters()?;
            if self.w.journal.zeros[..self.w.journal.ranges]
                .iter()
                .any(|&(first, end)| first < self.geo.layout.data || end > self.geo.layout.total)
            {
                return Err(Status::Corrupt);
            }
            if let Err(e) = self.commit() {
                if self.restore().is_err() {
                    self.poisoned = true;
                }
                return Err(e);
            }
            self.publish();
            Ok(value)
        })();
        if result.is_err() {
            (self.free, self.hint) = before;
        }
        self.w.journal.reset();
        result
    }
}
