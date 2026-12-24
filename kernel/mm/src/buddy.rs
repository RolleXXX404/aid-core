// SPDX-License-Identifier: Apache-2.0
//! Buddy-аллокатор кадров (раздел 7.1): блоки по 2^k кадров, освобождённый блок
//! сливается с «близнецом». Метаданные — массив [`FrameMeta`] на каждый кадр
//! диапазона; списки свободных блоков — интрузивные, по индексам, без указателей
//! и без выделения памяти. Близнецы считаются по абсолютному номеру кадра (PFN),
//! поэтому блок порядка k всегда выровнен на 2^k кадров физически.

use crate::{Granule, Range, RangeSet, physmap::MAX_RANGES};

/// Порядков: 0..=18 — блоки до 2^18 кадров (1 ГиБ при 4K, 4 ГиБ при 16K).
pub const MAX_ORDER: usize = 19;
const NIL: u32 = u32::MAX;

/// Индекс плотно упакованных метаданных. Префиксные суммы считают
/// страницы банков, пропуская разрывы в физических адресах.
pub struct FrameIndex<'a> {
    banks: &'a [Range],
    ends: [u32; MAX_RANGES],
    shift: u32,
}

impl<'a> FrameIndex<'a> {
    /// Карта уже выровнена при выборе гранулы. Индексы в списках
    /// свободных блоков должны помещаться в u32 с учётом NIL.
    pub fn new(ram: &'a RangeSet, granule: Granule) -> Option<Self> {
        let banks = ram.as_slice();
        let shift = granule.shift();
        let mut ends = [0; MAX_RANGES];
        let mut total = 0u32;
        for (i, r) in banks.iter().enumerate() {
            if (r.start | r.end) & (granule.size() - 1) != 0 {
                return None;
            }
            total = total.checked_add(u32::try_from(r.size() >> shift).ok()?)?;
            ends[i] = total;
        }
        (total != 0).then_some(Self { banks, ends, shift })
    }

    /// Число кадров ОЗУ, включая зарезервированные участки внутри банков.
    pub fn frames(&self) -> usize {
        self.ends[self.banks.len() - 1] as usize
    }

    /// Число кадров строго ниже границы, даже если она лежит в разрыве.
    pub fn before(&self, pfn: u64) -> usize {
        let i = self.banks.partition_point(|r| r.end >> self.shift <= pfn);
        let Some(bank) = self.banks.get(i) else {
            return self.frames();
        };
        let rest = (bank.end >> self.shift) - pfn.max(bank.start >> self.shift);
        self.ends[i] as usize - rest as usize
    }

    fn ordinal(&self, pfn: u64) -> Option<u64> {
        let i = self.banks.partition_point(|r| r.end >> self.shift <= pfn);
        let bank = self.banks.get(i)?;
        if pfn < bank.start >> self.shift {
            return None;
        }
        Some(u64::from(self.ends[i]) - ((bank.end >> self.shift) - pfn))
    }

    fn pfn(&self, ordinal: u64) -> Option<u64> {
        let i = self.ends[..self.banks.len()].partition_point(|&n| u64::from(n) <= ordinal);
        let end = self.banks.get(i)?.end >> self.shift;
        Some(end - (u64::from(self.ends[i]) - ordinal))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameState {
    /// Не управляется аллокатором: дыра, прошивка, образ, таблицы.
    Reserved = 0,
    /// Голова свободного блока.
    Free = 1,
    /// Голова выданного блока.
    Used = 2,
    /// Внутренний кадр блока (не голова).
    Tail = 3,
}

/// Метаданные кадра — 16 байт (раздел 7.1 целится в 32 с учётом будущих полей).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FrameMeta {
    next: u32,
    prev: u32,
    pub state: FrameState,
    pub order: u8,
    /// Пул, которому списан блок.
    pub pool: u16,
    _reserved: u32,
}

impl FrameMeta {
    pub const RESERVED: FrameMeta = FrameMeta {
        next: NIL,
        prev: NIL,
        state: FrameState::Reserved,
        order: 0,
        pool: 0,
        _reserved: 0,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreeError {
    OutOfRange,
    Misaligned,
    /// Кадр не голова выданного блока этого порядка: двойное освобождение или чужой порядок.
    NotAllocated,
}

pub struct Buddy<'a> {
    meta: &'a mut [FrameMeta],
    /// Начало своего среза в индексе, для одного банка — начальный PFN.
    base: u64,
    index: Option<&'a FrameIndex<'a>>,
    heads: [u32; MAX_ORDER],
    blocks: [u32; MAX_ORDER],
    free_frames: u64,
    max_order: usize,
}

impl<'a> Buddy<'a> {
    /// Все кадры поначалу зарезервированы; свободное добавляет [`Buddy::add_free`].
    pub fn new(meta: &'a mut [FrameMeta], base_pfn: u64, max_order: usize) -> Buddy<'a> {
        meta.fill(FrameMeta::RESERVED);
        Self::empty(meta, base_pfn, max_order, None)
    }

    /// Срез уже зарезервированных метаданных из общей карты. Один индекс
    /// можно разделять, но сами срезы принадлежат разным аллокаторам.
    pub fn indexed(
        meta: &'a mut [FrameMeta],
        index: &'a FrameIndex<'a>,
        offset: usize,
        max_order: usize,
    ) -> Option<Self> {
        if offset.checked_add(meta.len())? > index.frames() {
            return None;
        }
        meta.fill(FrameMeta::RESERVED);
        Some(Self::empty(meta, offset as u64, max_order, Some(index)))
    }

    fn empty(
        meta: &'a mut [FrameMeta],
        base: u64,
        max_order: usize,
        index: Option<&'a FrameIndex<'a>>,
    ) -> Self {
        Buddy {
            meta,
            base,
            index,
            heads: [NIL; MAX_ORDER],
            blocks: [0; MAX_ORDER],
            free_frames: 0,
            max_order: max_order.clamp(1, MAX_ORDER),
        }
    }

    pub fn free_frames(&self) -> u64 {
        self.free_frames
    }

    /// Число свободных блоков порядка `order`.
    pub fn free_blocks(&self, order: usize) -> u32 {
        self.blocks.get(order).copied().unwrap_or(0)
    }

    pub fn frames(&self) -> u64 {
        self.meta.len() as u64
    }

    fn index(&self, pfn: u64) -> Option<usize> {
        let ordinal = match self.index {
            Some(map) => map.ordinal(pfn)?,
            None => pfn,
        };
        let i = usize::try_from(ordinal.checked_sub(self.base)?).ok()?;
        (i < self.meta.len()).then_some(i)
    }

    fn pfn(&self, i: u32) -> Option<u64> {
        let ordinal = self.base.checked_add(u64::from(i))?;
        match self.index {
            Some(map) => map.pfn(ordinal),
            None => Some(ordinal),
        }
    }

    fn covers(&self, pfn: u64, i: usize, order: usize) -> bool {
        let last = (1usize << order) - 1;
        pfn.checked_add(last as u64).and_then(|p| self.index(p)) == Some(i + last)
    }

    /// Добавить свободный диапазон кадров (впервые: из карты памяти).
    pub fn add_free(&mut self, pfn: u64, count: u64) {
        let end = pfn.saturating_add(count);
        let mut p = pfn;
        while p < end {
            let mut order = 0;
            while order + 1 < self.max_order
                && p.is_multiple_of(1 << (order + 1))
                && (1 << (order + 1)) <= end - p
            {
                order += 1;
            }
            let Some(i) = self.index(p) else { break };
            if !self.covers(p, i, order) {
                break;
            }
            // Кадр выдаётся «как выделенный» и тут же освобождается — со слиянием.
            self.meta[i].state = FrameState::Used;
            self.meta[i].order = order as u8;
            let _ = self.free(p, order);
            p += 1 << order;
        }
    }

    /// Выделить блок 2^order кадров; PFN его начала.
    pub fn alloc(&mut self, order: usize) -> Option<u64> {
        let found = (order..self.max_order).find(|&k| self.heads[k] != NIL)?;
        let head = self.heads[found];
        let pfn = self.pfn(head)?;
        self.unlink(found, head);
        let mut k = found;
        while k > order {
            k -= 1;
            let buddy = (head as usize) + (1 << k);
            self.push(k, buddy as u32);
        }
        let m = &mut self.meta[head as usize];
        m.state = FrameState::Used;
        m.order = order as u8;
        self.free_frames -= 1 << order;
        Some(pfn)
    }

    /// Выделить `n` смежных кадров (пробег) — каждый отдельным блоком порядка 0, то есть
    /// освобождаемым по одному (так отдаёт страницы объект памяти). Берётся блок 2^k с
    /// наименьшим k, вмещающий `n`, и дробится; хвост сверх `n` сразу возвращается со
    /// слиянием. `None` — `n` = 0 или столько смежных кадров нет (тогда ничего не занято).
    pub fn alloc_run(&mut self, n: u64) -> Option<u64> {
        if n == 0 {
            return None;
        }
        let order = n.checked_next_power_of_two()?.trailing_zeros() as usize;
        if order >= self.max_order {
            return None;
        }
        let pfn = self.alloc(order)?;
        let head = self.index(pfn)?;
        for m in &mut self.meta[head..head + (1 << order)] {
            m.state = FrameState::Used;
            m.order = 0;
        }
        for k in n..(1 << order) {
            let _ = self.free(pfn + k, 0);
        }
        Some(pfn)
    }

    /// Вернуть блок, выданный [`Buddy::alloc`] с тем же порядком.
    pub fn free(&mut self, pfn: u64, order: usize) -> Result<(), FreeError> {
        if order >= self.max_order {
            return Err(FreeError::Misaligned);
        }
        let mut i = self.index(pfn).ok_or(FreeError::OutOfRange)?;
        if !pfn.is_multiple_of(1 << order) {
            return Err(FreeError::Misaligned);
        }
        let m = self.meta[i];
        if m.state != FrameState::Used || usize::from(m.order) != order {
            return Err(FreeError::NotAllocated);
        }
        self.free_frames += 1 << order;
        let mut k = order;
        let mut pfn = pfn;
        while k + 1 < self.max_order {
            let buddy_pfn = pfn ^ (1 << k);
            let Some(b) = self.index(buddy_pfn) else {
                break;
            };
            let bm = self.meta[b];
            if bm.state != FrameState::Free || usize::from(bm.order) != k {
                break;
            }
            self.unlink(k, b as u32);
            // Голова верхней половины становится внутренним кадром объединённого блока.
            let upper = i.max(b);
            self.meta[upper].state = FrameState::Tail;
            i = i.min(b);
            pfn = pfn.min(buddy_pfn);
            k += 1;
        }
        self.push(k, i as u32);
        Ok(())
    }

    fn push(&mut self, order: usize, i: u32) {
        let old = self.heads[order];
        let m = &mut self.meta[i as usize];
        m.state = FrameState::Free;
        m.order = order as u8;
        m.next = old;
        m.prev = NIL;
        if old != NIL {
            self.meta[old as usize].prev = i;
        }
        self.heads[order] = i;
        self.blocks[order] += 1;
    }

    fn unlink(&mut self, order: usize, i: u32) {
        let FrameMeta { next, prev, .. } = self.meta[i as usize];
        if prev != NIL {
            self.meta[prev as usize].next = next;
        } else {
            self.heads[order] = next;
        }
        if next != NIL {
            self.meta[next as usize].prev = prev;
        }
        self.blocks[order] -= 1;
        let m = &mut self.meta[i as usize];
        m.next = NIL;
        m.prev = NIL;
    }

    /// Проверка инвариантов (для тестов и самопроверки ядра): блоки выровнены,
    /// в пределах диапазона, помечены верно, счётчики сходятся.
    pub fn check(&self) -> Result<(), &'static str> {
        let mut frames = 0u64;
        for order in 0..MAX_ORDER {
            let mut count = 0u32;
            let mut prev = NIL;
            let mut i = self.heads[order];
            while i != NIL {
                let m = self.meta.get(i as usize).ok_or("индекс вне массива")?;
                if m.state != FrameState::Free || usize::from(m.order) != order {
                    return Err("в списке не свободная голова своего порядка");
                }
                if m.prev != prev {
                    return Err("сломан обратный указатель");
                }
                let pfn = self.pfn(i).ok_or("индекс вне банков ОЗУ")?;
                if !pfn.is_multiple_of(1 << order) || !self.covers(pfn, i as usize, order) {
                    return Err("блок не выровнен или выходит за диапазон");
                }
                count += 1;
                frames += 1 << order;
                if count > self.meta.len() as u32 {
                    return Err("цикл в списке");
                }
                prev = i;
                i = m.next;
            }
            if count != self.blocks[order] {
                return Err("счётчик блоков не сходится");
            }
        }
        if frames != self.free_frames {
            return Err("счётчик свободных кадров не сходится");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sky1_sparse_ram_metadata_ignores_the_gap() {
        for g in [Granule::K4, Granule::K16] {
            let mut ram = RangeSet::new();
            let high = 0x80_0000_0000;
            ram.add(Range {
                start: 0x8000_0000,
                end: 0x8_0000_0000,
            })
            .unwrap();
            ram.add(Range {
                start: high,
                end: high + (2 << 30),
            })
            .unwrap();
            let map = FrameIndex::new(&ram, g).unwrap();
            let upper = high >> g.shift();
            let cut = (30u64 << 30) >> g.shift();
            assert_eq!(map.frames() as u64, (32u64 << 30) >> g.shift());
            assert_eq!(map.before(upper - 1), cut as usize);
            assert_eq!(map.before(upper), cut as usize);
            assert_eq!(map.ordinal(upper - 1), None);
            assert_eq!(map.ordinal(upper), Some(cut));
            assert_eq!(map.pfn(cut), Some(upper));
            assert_eq!(map.pfn(cut - 1), Some((0x8_0000_0000 >> g.shift()) - 1));
            assert_eq!(map.pfn(map.frames() as u64), None);
            assert_eq!(map.before(u64::MAX), map.frames());
        }
    }

    #[test]
    fn sparse_split_runs_and_reassembly_keep_physical_boundaries() {
        for g in [Granule::K4, Granule::K16] {
            let page = g.size();
            let banks = [(1u64, 15u64), (17, 9), (0x80_0000_0000 / page, 32)];
            let mut ram = RangeSet::new();
            for (p, n) in banks {
                ram.add(Range {
                    start: p * page,
                    end: (p + n) * page,
                })
                .unwrap();
            }
            let map = FrameIndex::new(&ram, g).unwrap();
            let mut meta = vec![FrameMeta::RESERVED; map.frames()];
            for split in [1, 8, 16, 17, 23, 26, banks[2].0 + 1, u64::MAX] {
                let cut = map.before(split);
                let (low, high) = meta.split_at_mut(cut);
                let mut kernel = Buddy::indexed(low, &map, 0, MAX_ORDER).unwrap();
                let mut user = Buddy::indexed(high, &map, cut, MAX_ORDER).unwrap();
                for (p, n) in banks {
                    let k = split.saturating_sub(p).min(n);
                    kernel.add_free(p, k);
                    user.add_free(p + k, n - k);
                }
                for (b, below) in [(&mut kernel, true), (&mut user, false)] {
                    assert_eq!(b.free_frames(), b.frames());
                    let mut allocated = Vec::new();
                    for order in (0..=6).rev() {
                        while let Some(p) = b.alloc(order) {
                            assert!(p.is_multiple_of(1 << order));
                            assert!(
                                banks
                                    .iter()
                                    .any(|&(first, len)| p >= first
                                        && p + (1 << order) <= first + len)
                            );
                            assert_eq!(p < split, below);
                            allocated.push((p, order));
                        }
                    }
                    assert_eq!(b.free_frames(), 0);
                    for (p, k) in allocated {
                        b.free(p, k).unwrap();
                    }
                    assert_eq!(b.free_frames(), b.frames());
                    b.check().unwrap();
                    assert_eq!(b.free(16, 0), Err(FreeError::OutOfRange));
                    if let Some(p) = b.alloc_run(7) {
                        for k in (0..7).rev() {
                            b.free(p + k, 0).unwrap();
                        }
                        b.check().unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn dense_neighbors_cannot_bridge_missing_pfns() {
        let mut ram = RangeSet::new();
        ram.add(Range {
            start: 0,
            end: 4096,
        })
        .unwrap();
        ram.add(Range {
            start: 12288,
            end: 16384,
        })
        .unwrap();
        let map = FrameIndex::new(&ram, Granule::K4).unwrap();
        let mut meta = [FrameMeta::RESERVED; 2];
        let mut b = Buddy::indexed(&mut meta, &map, 0, MAX_ORDER).unwrap();
        b.add_free(0, 4);
        assert_eq!(b.free_frames(), 0);
        b.add_free(0, 1);
        b.add_free(3, 1);
        assert_eq!(b.alloc(1), None);
        assert_eq!(b.free_blocks(0), 2);
        b.check().unwrap();
        assert!(Buddy::indexed(&mut meta, &map, 1, MAX_ORDER).is_none());
        assert!(FrameIndex::new(&ram, Granule::K16).is_none());
        let mut oversized = RangeSet::new();
        oversized
            .add(Range {
                start: 0,
                end: 1 << 44,
            })
            .unwrap();
        assert!(FrameIndex::new(&oversized, Granule::K4).is_none());
    }

    const BASE: u64 = 0x4_0000; // PFN, кратный 2^18

    fn buddy(meta: &mut [FrameMeta]) -> Buddy<'_> {
        Buddy::new(meta, BASE, MAX_ORDER)
    }

    #[test]
    fn add_free_builds_largest_blocks() {
        let mut meta = vec![FrameMeta::RESERVED; 1024];
        let mut b = buddy(&mut meta);
        b.add_free(BASE, 1024);
        assert_eq!(b.free_frames(), 1024);
        assert_eq!(
            b.free_blocks(10),
            1,
            "1024 выровненных кадра — один блок порядка 10"
        );
        b.check().unwrap();
    }

    #[test]
    fn split_and_coalesce_back() {
        let mut meta = vec![FrameMeta::RESERVED; 1024];
        let mut b = buddy(&mut meta);
        b.add_free(BASE, 1024);
        let a = b.alloc(0).unwrap();
        let c = b.alloc(3).unwrap();
        let d = b.alloc(9).unwrap();
        assert_eq!(a, BASE);
        assert!(c.is_multiple_of(8) && d.is_multiple_of(512));
        assert_eq!(b.free_frames(), 1024 - 1 - 8 - 512);
        b.check().unwrap();
        b.free(c, 3).unwrap();
        b.free(a, 0).unwrap();
        b.free(d, 9).unwrap();
        assert_eq!(
            (b.free_frames(), b.free_blocks(10)),
            (1024, 1),
            "всё слилось обратно"
        );
        b.check().unwrap();
    }

    #[test]
    fn holes_and_unaligned_ranges() {
        let mut meta = vec![FrameMeta::RESERVED; 1024];
        let mut b = buddy(&mut meta);
        b.add_free(BASE + 3, 100);
        b.add_free(BASE + 500, 300);
        assert_eq!(b.free_frames(), 400);
        b.check().unwrap();
        // Блок 2^7 = 128 кадров есть только во втором диапазоне.
        let big = b.alloc(7).unwrap();
        assert!((BASE + 500..BASE + 800).contains(&big));
        assert_eq!(b.alloc(9), None, "512 подряд нет");
        b.check().unwrap();
    }

    #[test]
    fn errors_are_detected() {
        let mut meta = vec![FrameMeta::RESERVED; 64];
        let mut b = buddy(&mut meta);
        b.add_free(BASE, 64);
        let p = b.alloc(2).unwrap();
        assert_eq!(b.free(p, 1), Err(FreeError::NotAllocated), "чужой порядок");
        assert_eq!(b.free(p + 1, 0), Err(FreeError::NotAllocated), "не голова");
        assert_eq!(b.free(p + 2, 2), Err(FreeError::Misaligned));
        assert_eq!(b.free(BASE + 1000, 0), Err(FreeError::OutOfRange));
        b.free(p, 2).unwrap();
        assert_eq!(
            b.free(p, 2),
            Err(FreeError::NotAllocated),
            "двойное освобождение"
        );
        b.check().unwrap();
    }

    #[test]
    fn exhaustion_and_max_order() {
        let mut meta = vec![FrameMeta::RESERVED; 16];
        let mut b = Buddy::new(&mut meta, BASE, 3); // блоки не больше 4 кадров
        b.add_free(BASE, 16);
        assert_eq!(b.free_blocks(2), 4);
        let got: Vec<u64> = (0..4).map(|_| b.alloc(2).unwrap()).collect();
        assert_eq!(b.alloc(0), None);
        for p in got {
            b.free(p, 2).unwrap();
        }
        assert_eq!(b.free_blocks(2), 4, "слияние не выходит за max_order");
        b.check().unwrap();
    }

    #[test]
    fn run_of_frames_is_contiguous_and_freed_one_by_one() {
        let mut meta = vec![FrameMeta::RESERVED; 1024];
        let mut b = buddy(&mut meta);
        b.add_free(BASE, 1024);
        // 18 кадров (буфер трассировки одного ЦП-ядра при 4K): из блока 32 хвост 14 — назад.
        let p = b.alloc_run(18).unwrap();
        assert_eq!(b.free_frames(), 1024 - 18, "хвост блока вернулся сразу");
        b.check().unwrap();
        // Хвост слился обратно: блок 512 занят только первой половиной (32 кадра дробились).
        assert_eq!(b.alloc(9).map(|q| q != p), Some(true));
        // Каждый кадр пробега — свой блок порядка 0: освобождается по одному (`MemObj`).
        for k in 0..18 {
            if k % 2 == 0 {
                assert_eq!(
                    b.free(p + k, 1),
                    Err(FreeError::NotAllocated),
                    "не блок порядка 1"
                );
            }
            b.free(p + k, 0).unwrap();
        }
        assert_eq!(
            b.free(p, 0),
            Err(FreeError::NotAllocated),
            "двойное освобождение"
        );
        b.check().unwrap();
        assert_eq!(b.free_frames(), 1024 - 512);
        // Ровно степень двойки — без хвоста; ноль и больше max_order — отказ.
        let q = b.alloc_run(16).unwrap();
        assert_eq!(b.free_frames(), 1024 - 512 - 16);
        for k in 0..16 {
            b.free(q + k, 0).unwrap();
        }
        assert_eq!(b.alloc_run(0), None);
        assert_eq!(b.alloc_run(1 << MAX_ORDER), None);
        assert_eq!(b.alloc_run(513), None, "1024 подряд нет — половина занята");
        assert_eq!(b.free_frames(), 1024 - 512, "отказ ничего не съел");
        b.check().unwrap();
    }

    #[test]
    fn random_stress_against_model() {
        let mut meta = vec![FrameMeta::RESERVED; 4096];
        let mut b = buddy(&mut meta);
        b.add_free(BASE + 7, 3000);
        let total = b.free_frames();
        let mut live: Vec<(u64, usize)> = Vec::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for step in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            if !seed.is_multiple_of(3) || live.is_empty() {
                let order = (seed >> 8) as usize % 8;
                if let Some(p) = b.alloc(order) {
                    // Не пересекается ни с одним живым блоком.
                    assert!(
                        live.iter()
                            .all(|&(q, o)| p + (1 << order) <= q || q + (1 << o) <= p)
                    );
                    live.push((p, order));
                }
            } else {
                let i = (seed >> 16) as usize % live.len();
                let (p, o) = live.swap_remove(i);
                b.free(p, o).unwrap();
            }
            if step % 997 == 0 {
                b.check().unwrap();
            }
        }
        for (p, o) in live.drain(..) {
            b.free(p, o).unwrap();
        }
        assert_eq!(b.free_frames(), total);
        b.check().unwrap();
    }
}
