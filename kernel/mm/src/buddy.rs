// SPDX-License-Identifier: Apache-2.0
//! Buddy-аллокатор кадров (раздел 7.1): блоки по 2^k кадров, освобождённый блок
//! сливается с «близнецом». Метаданные — массив [`FrameMeta`] на каждый кадр
//! диапазона; списки свободных блоков — интрузивные, по индексам, без указателей
//! и без выделения памяти. Близнецы считаются по абсолютному номеру кадра (PFN),
//! поэтому блок порядка k всегда выровнен на 2^k кадров физически.

/// Порядков: 0..=18 — блоки до 2^18 кадров (1 ГиБ при 4K, 4 ГиБ при 16K).
pub const MAX_ORDER: usize = 19;
const NIL: u32 = u32::MAX;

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
    /// PFN первого кадра, описанного `meta`.
    base: u64,
    heads: [u32; MAX_ORDER],
    blocks: [u32; MAX_ORDER],
    free_frames: u64,
    max_order: usize,
}

impl<'a> Buddy<'a> {
    /// Все кадры поначалу зарезервированы; свободное добавляет [`Buddy::add_free`].
    pub fn new(meta: &'a mut [FrameMeta], base_pfn: u64, max_order: usize) -> Buddy<'a> {
        meta.fill(FrameMeta::RESERVED);
        Buddy {
            meta,
            base: base_pfn,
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
        let i = pfn.checked_sub(self.base)? as usize;
        (i < self.meta.len()).then_some(i)
    }

    /// Добавить свободный диапазон кадров (впервые: из карты памяти).
    pub fn add_free(&mut self, pfn: u64, count: u64) {
        let end = pfn.saturating_add(count);
        let mut p = pfn;
        while p < end {
            let mut order = 0;
            while order + 1 < self.max_order
                && p.is_multiple_of(1 << (order + 1))
                && p + (1 << (order + 1)) <= end
            {
                order += 1;
            }
            let Some(i) = self.index(p) else { break };
            if self.index(p + (1 << order) - 1).is_none() {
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
        self.unlink(found, head);
        let pfn = self.base + u64::from(head);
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
                let pfn = self.base + u64::from(i);
                if !pfn.is_multiple_of(1 << order) || self.index(pfn + (1 << order) - 1).is_none() {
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
                assert_eq!(b.free(p + k, 1), Err(FreeError::NotAllocated), "не блок порядка 1");
            }
            b.free(p + k, 0).unwrap();
        }
        assert_eq!(b.free(p, 0), Err(FreeError::NotAllocated), "двойное освобождение");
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
