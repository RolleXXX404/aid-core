// SPDX-License-Identifier: Apache-2.0
//! Связность цепочек проверяется при монтировании. Перевод смещения
//! в сектор использует снимок, повторное чтение с носителя не может
//! перенаправить запись в соседний файл.
use super::*;
use transaction::Phase;

impl<D: Disk> Mounted<'_, D> {
    fn next_cluster(&self, c: u32) -> Result<Option<u32>> {
        let at = self.geo.cell(c)?;
        let v = self.w.links[at];
        if v == EOC || (!self.geo.extended() && v >= END) {
            return Ok(None);
        }
        self.geo.cell(v)?;
        Ok(Some(v))
    }

    /// Один бит на каждый достигнутый кластер, в том числе под
    /// корневой каталог, системные файлы и пустые каталоги.
    pub(super) fn register(&mut self, n: &mut Node, unbounded: bool) -> Result<()> {
        let expected = n.size.div_ceil(self.geo.bytes());
        if !unbounded && expected == 0 {
            // exFAT разд. 7.6.7 допускает каталог без размещения. Первое
            // добавление выделит кластер и обновит поток родителя.
            if (n.dir() && !self.geo.extended()) || n.first != 0 || n.flat || n.valid != 0 {
                return Err(Status::Corrupt);
            }
            return Ok(());
        }
        if n.first == 0 || expected > self.geo.layout.count || n.valid > n.size {
            return Err(Status::Corrupt);
        }
        if !unbounded && n.dir() && (!n.size.is_multiple_of(self.geo.bytes()) || n.size != n.valid)
        {
            return Err(Status::Corrupt);
        }
        let mut c = n.first;
        loop {
            let at = self.geo.cell(c)?;
            if bit(&self.w.work, at) {
                return Err(Status::Corrupt);
            }
            set(&mut self.w.work, at, true);
            n.clusters += 1;
            if u64::from(n.clusters) > MAX_HOPS {
                return Err(Status::Limit);
            }
            if n.flat {
                if u64::from(n.clusters) == expected {
                    break;
                }
                c += 1;
            } else if let Some(next) = self.next_cluster(c)? {
                c = next;
            } else {
                break;
            }
        }
        if unbounded {
            n.size = u64::from(n.clusters) * self.geo.bytes();
            n.valid = n.size;
        } else if u64::from(n.clusters) != expected {
            return Err(Status::Corrupt);
        }
        Ok(())
    }

    /// Временный список кластеров текущей операции. Его длину берём из
    /// проверенного описателя. Родитель индексируется независимо.
    pub(super) fn expand(&mut self, n: Node) -> Result<()> {
        if n.clusters as u64 > MAX_HOPS {
            return Err(Status::Limit);
        }
        let mut c = n.first;
        for i in 0..n.clusters {
            self.geo.cell(c)?;
            self.w.chain[i as usize] = c;
            if i + 1 < n.clusters {
                c = if n.flat {
                    c + 1
                } else {
                    self.next_cluster(c)?.ok_or(Status::Corrupt)?
                };
            }
        }
        Ok(())
    }
    pub(super) fn offset(&self, count: u32, byte: u64) -> Result<u64> {
        let idx = byte / self.geo.bytes();
        if idx >= u64::from(count) {
            return Err(Status::Corrupt);
        }
        let cluster = *self.w.chain.get(idx as usize).ok_or(Status::Limit)?;
        Ok(self.geo.layout.first(cluster)? + byte / SECTOR as u64 % self.geo.layout.stride)
    }

    fn set_fat(&mut self, cluster: u32, value: u32, phase: Phase) -> Result<()> {
        let g = self.geo;
        let old = self.w.links[g.cell(cluster)?];
        let mask = if g.extended() { u32::MAX } else { 0x0fff_ffff };
        if value & mask == old {
            return Ok(());
        }
        let offset = u64::from(cluster) * 4;
        let byte = offset as usize % SECTOR;
        for base in [Some(g.layout.table), g.mirror].into_iter().flatten() {
            let at = base + offset / SECTOR as u64;
            let block = self.edit(at, phase)?;
            let raw = dword(block, byte);
            if raw & mask != old {
                return Err(Status::Corrupt);
            }
            put(block, byte, raw & !mask | value & mask);
        }
        Ok(())
    }

    fn reserve(&mut self, preferred: u32) -> Result<u32> {
        if self.free == 0 {
            return Err(Status::Limit);
        }
        let max = self.geo.layout.count as u32 + 1;
        let mut c =
            if (2..=max).contains(&preferred) && !bit(&self.w.work, (preferred - 2) as usize) {
                preferred
            } else {
                self.hint
            };
        for _ in 0..self.geo.layout.count {
            let cell = self.geo.cell(c)?;
            if !bit(&self.w.work, cell) {
                self.allocate(c, true)?;
                self.hint = if c == max { 2 } else { c + 1 };
                self.w
                    .journal
                    .zero(self.geo.layout.first(c)?, self.geo.layout.stride)?;
                return Ok(c);
            }
            c = if c == max { 2 } else { c + 1 };
        }
        Err(Status::Corrupt)
    }

    fn allocate(&mut self, cluster: u32, take: bool) -> Result<()> {
        let at = self.geo.cell(cluster)?;
        if bit(&self.w.work, at) == take {
            return Err(Status::Corrupt);
        }
        if self.geo.extended() {
            let sector = self.w.bitmap[at / (SECTOR * 8)];
            if sector < self.geo.layout.data {
                return Err(Status::Corrupt);
            }
            let index = at % (SECTOR * 8);
            let block = self.edit(
                sector,
                if take {
                    Phase::Allocate
                } else {
                    Phase::Release
                },
            )?;
            if bit(block, index) == take {
                return Err(Status::Corrupt);
            }
            set(block, index, take);
        }
        set(&mut self.w.work, at, take);
        if take {
            self.free = self.free.checked_sub(1).ok_or(Status::Corrupt)?;
        } else {
            self.free += 1;
            self.hint = self.hint.min(cluster);
        }
        Ok(())
    }

    /// На выходе chain описывает новое содержимое, а прежняя FAT
    /// остаётся снимком для отката. Непрерывный поток exFAT получает
    /// полную цепочку, когда следующий кластер занят.
    pub(super) fn resize_chain(&mut self, n: &mut Node, count: u32) -> Result<()> {
        if u64::from(count) > MAX_HOPS {
            return Err(Status::Limit);
        }
        self.expand(*n)?;
        let old = n.clusters;
        if count == old {
            return Ok(());
        }
        if count > old {
            if count - old > self.free {
                return Err(Status::Limit);
            }
            let mut flat = self.geo.extended() && (old == 0 || n.flat) && n.id != file::ROOT;
            for i in old..count {
                let next = if i == 0 {
                    0
                } else {
                    self.w.chain[i as usize - 1] + 1
                };
                let c = self.reserve(next)?;
                self.w.chain[i as usize] = c;
                if i != 0 && c != next {
                    flat = false;
                }
            }
            if !flat {
                let begin = if n.flat { 0 } else { old.saturating_sub(1) };
                for i in begin..count {
                    let val = if i + 1 == count {
                        EOC
                    } else {
                        self.w.chain[i as usize + 1]
                    };
                    self.set_fat(self.w.chain[i as usize], val, Phase::Allocate)?;
                }
            }
            n.flat = flat;
        } else {
            if count > 0 && !n.flat {
                self.set_fat(self.w.chain[count as usize - 1], EOC, Phase::Release)?;
            }
            for i in count..old {
                let c = self.w.chain[i as usize];
                self.allocate(c, false)?;
                if !n.flat {
                    self.set_fat(c, 0, Phase::Release)?;
                }
            }
            if count == 0 {
                n.flat = false;
            }
        }
        n.clusters = count;
        n.first = if count == 0 { 0 } else { self.w.chain[0] };
        Ok(())
    }
}
