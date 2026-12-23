// SPDX-License-Identifier: Apache-2.0
//! Стек вторичного ЦП-ядра до CPU_ON. Сначала собираем все изменения
//! отдельно. Пока запись не опубликована, таблицы можно вернуть без
//! TLBI и без риска оставить отображение отданного аллокатору кадра.
#![forbid(unsafe_code)]

use crate::{Attrs, MapError, Mapper, TableStore, layout};

/// Новая таблица пуста и ещё не связана с деревом TTBR1.
pub trait StackStore: TableStore {
    fn return_table(&mut self, table: u64);
}

// Стек выровнен на свой размер, помещается в одну таблицу уровня 3.
// При грануле 4 КиБ на него приходится 16 листьев, при 16 КиБ — 4.
const LINKS: usize = 3;
const WRITES: usize = LINKS + (layout::STACK_SIZE / 4096) as usize;

#[derive(Clone, Copy, Default)]
struct Write {
    table: u64,
    index: usize,
    value: u64,
}

/// Зарезервированные кадры таблиц принадлежат плану до commit.
/// Обычный выход по ошибке возвращает все кадры в обратном порядке.
#[must_use]
pub struct Pending<'a, S: StackStore>(Changes<'a, S>);

// Интерфейс TableStore остаётся внутри модуля. После валидации
// вызывающий может только применить или отменить готовое изменение.
struct Changes<'a, S: StackStore> {
    store: &'a mut S,
    fresh: [u64; LINKS],
    tables: usize,
    writes: [Write; WRITES],
    len: usize,
    overflow: bool,
    bounds: (u64, u64),
}

impl<S: StackStore> TableStore for Changes<'_, S> {
    fn alloc_table(&mut self) -> Option<u64> {
        let slot = self.fresh.get_mut(self.tables)?;
        let pa = self.store.alloc_table()?;
        *slot = pa;
        self.tables += 1;
        Some(pa)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        for w in self.writes[..self.len].iter().rev() {
            if w.table == table && w.index == index {
                return w.value;
            }
        }
        self.store.read(table, index)
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        if let Some(slot) = self.writes.get_mut(self.len) {
            *slot = Write {
                table,
                index,
                value,
            };
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }
}

impl<S: StackStore> Drop for Changes<'_, S> {
    fn drop(&mut self) {
        for &table in self.fresh[..self.tables].iter().rev() {
            self.store.return_table(table);
        }
    }
}

impl<S: StackStore> Pending<'_, S> {
    pub fn tables(&self) -> usize {
        self.0.tables
    }

    /// Листья идут в таблицу раньше родительских ссылок. После возврата
    /// вызывающий ставит барьер видимости до любого доступа к стеку.
    pub fn commit(mut self) -> (u64, u64) {
        let txn = &mut self.0;
        txn.tables = 0;
        for w in txn.writes[..txn.len].iter().rev() {
            txn.store.write(w.table, w.index, w.value);
        }
        txn.bounds
    }
}

fn bounds(index: usize) -> Result<(u64, u64), MapError> {
    if index as u64 >= layout::STACKS_SIZE / layout::STACK_SLOT {
        return Err(MapError::OutOfRange);
    }
    Ok(layout::stack_slot(index as u64))
}

/// Сверить каждую страницу всего слота, включая защитные области.
/// При pa=None ожидается целиком пустой слот.
pub fn matches_slot(
    mapper: &Mapper,
    store: &impl TableStore,
    index: usize,
    pa: Option<u64>,
) -> bool {
    let Ok((lo, hi)) = bounds(index) else {
        return false;
    };
    let start = lo - layout::STACK_SIZE;
    let mut va = start;
    while va < start + layout::STACK_SLOT {
        let want = if (lo..hi).contains(&va) {
            pa.map(|base| (base.wrapping_add(va - lo), Attrs::DATA))
        } else {
            None
        };
        if mapper.translate(store, va) != want {
            return false;
        }
        va += mapper.granule.size();
    }
    true
}

pub fn prepare<'a, S: StackStore>(
    mapper: &Mapper,
    store: &'a mut S,
    index: usize,
    pa: u64,
) -> Result<Pending<'a, S>, MapError> {
    let bounds = bounds(index)?;
    if !matches_slot(mapper, store, index, None) {
        return Err(MapError::Overlap);
    }
    let mut txn = Changes {
        store,
        fresh: [0; LINKS],
        tables: 0,
        writes: [Write::default(); WRITES],
        len: 0,
        overflow: false,
        bounds,
    };
    mapper.map(&mut txn, bounds.0, pa, layout::STACK_SIZE, Attrs::DATA)?;
    if txn.overflow {
        return Err(MapError::NoTables);
    }
    if !matches_slot(mapper, &txn, index, Some(pa)) {
        return Err(MapError::NotMapped);
    }
    Ok(Pending(txn))
}

#[cfg(test)]
mod tests;
