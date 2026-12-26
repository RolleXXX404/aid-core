// SPDX-License-Identifier: Apache-2.0
//! Таблицы страниц в физической памяти. До включения MMU адреса совпадают с
//! физическими, после — таблицы доступны через линейное отображение.

use aid_mm::{Granule, RangeSet, TableStore};

pub struct PhysStore<'a> {
    free: &'a mut RangeSet,
    granule: Granule,
    /// VA = PA + virt_offset (0 — MMU выключен).
    virt_offset: u64,
    hint: u64,
    /// Диапазон, покрывающий все таблицы, выделенные этим хранилищем.
    pub lo: u64,
    pub hi: u64,
    pub count: usize,
}

impl<'a> PhysStore<'a> {
    pub fn new(
        free: &'a mut RangeSet,
        granule: Granule,
        virt_offset: u64,
        hint: u64,
    ) -> PhysStore<'a> {
        PhysStore {
            free,
            granule,
            virt_offset,
            hint,
            lo: u64::MAX,
            hi: 0,
            count: 0,
        }
    }

    fn entry(&self, table: u64, index: usize) -> *mut u64 {
        (table.wrapping_add(self.virt_offset) as usize + index * 8) as *mut u64
    }

    /// Где хранилище остановилось — чтобы продолжить его позже (`resume`) над тем же `free`.
    pub fn save(&self) -> StoreState {
        StoreState {
            hint: self.hint,
            lo: self.lo,
            hi: self.hi,
            count: self.count,
        }
    }

    /// Продолжить хранилище с места `save` (ранняя тождественная карта → `mm::switch`).
    pub fn resume(
        free: &'a mut RangeSet,
        granule: Granule,
        virt_offset: u64,
        at: StoreState,
    ) -> PhysStore<'a> {
        PhysStore {
            free,
            granule,
            virt_offset,
            hint: at.hint,
            lo: at.lo,
            hi: at.hi,
            count: at.count,
        }
    }
}

/// Состояние `PhysStore` между этапами (без заимствования свободной памяти).
#[derive(Clone, Copy, Debug)]
pub struct StoreState {
    hint: u64,
    lo: u64,
    hi: u64,
    count: usize,
}

impl TableStore for PhysStore<'_> {
    fn alloc_table(&mut self) -> Option<u64> {
        let size = self.granule.size();
        let pa = self.free.take(size, size, self.hint)?;
        self.hint = pa + size;
        self.lo = self.lo.min(pa);
        self.hi = self.hi.max(pa + size);
        self.count += 1;
        for i in 0..self.granule.entries() {
            // SAFETY: страница только что изъята из свободной памяти и принадлежит нам;
            // адрес доступен (до MMU — физический, после — линейное отображение).
            // Пишем по 8 байт: без MMU память — Device, невыровненный доступ недопустим.
            unsafe { self.entry(pa, i).write_volatile(0) };
        }
        Some(pa)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: table — таблица этого дерева в ОЗУ, index < числа записей (Mapper).
        unsafe { self.entry(table, index).read_volatile() }
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        // SAFETY: как в read.
        unsafe { self.entry(table, index).write_volatile(value) }
    }
}

/// Таблицы после запуска аллокатора кадров: новая таблица — кадр из запаса ядра (`new`) или
/// из пула программ со списанием с пула процесса (`user`, ADR 057); доступ — через линейное
/// отображение.
pub struct FrameStore {
    granule: Granule,
    virt_offset: u64,
    /// Чей кадр новой таблицы: `frames::KERNEL` или пул программ.
    pub pool: u16,
    pub count: usize,
}

impl FrameStore {
    pub fn new(granule: Granule, virt_offset: u64) -> FrameStore {
        FrameStore::user(granule, virt_offset, crate::frames::KERNEL)
    }

    /// Таблицы процесса: кадры — с пула `pool`.
    pub fn user(granule: Granule, virt_offset: u64, pool: u16) -> FrameStore {
        FrameStore {
            granule,
            virt_offset,
            pool,
            count: 0,
        }
    }

    fn entry(&self, table: u64, index: usize) -> *mut u64 {
        (table.wrapping_add(self.virt_offset) as usize + index * 8) as *mut u64
    }
}

impl aid_mm::stack::StackStore for FrameStore {
    fn return_table(&mut self, table: u64) {
        // Таблица ещё не связана с TTBR1. Её не мог увидеть обходчик.
        assert!(crate::frames::free(table, 0, self.pool).is_ok());
        self.count -= 1;
    }
}

impl TableStore for FrameStore {
    fn alloc_table(&mut self) -> Option<u64> {
        // У таблицы ровно один кадр порядка 0. Эта проверка нужна
        // до выделения и до первой записи, в том числе для SMMU.
        if self.granule.shift() > crate::frames::get().shift {
            return None;
        }
        let pa = crate::frames::alloc(0, self.pool).ok()?;
        self.count += 1;
        // Отдельный кадр ещё не связан с деревом. При 4K таблице
        // в кадре 16K неиспользуемый хвост тоже принадлежит нам.
        debug_assert_eq!(self.virt_offset, super::state().linear_offset);
        crate::frames::zero(pa);
        // До появления адреса в родительской записи или корневом
        // регистре все нули должны стать видны обходчику.
        crate::arch::store_barrier();
        Some(pa)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: table — таблица дерева ядра в ОЗУ, index < числа записей (Mapper).
        unsafe { self.entry(table, index).read_volatile() }
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        // SAFETY: как в read.
        unsafe { self.entry(table, index).write_volatile(value) }
    }
}
