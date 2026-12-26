// SPDX-License-Identifier: Apache-2.0
//! Отображение диапазонов в таблицы страниц: крупнейшие блоки, без рекурсии
//! (правило ядра, раздел 15.4). Где лежат таблицы, решает [`TableStore`]: в ядре
//! это физическая память, в тестах — вектор.

use crate::granule::Granule;
use crate::pte::{self, Attrs};

/// Хранилище таблиц страниц, адресуемых физическими адресами.
pub trait TableStore {
    /// Выделить обнулённую таблицу размером в гранулу.
    fn alloc_table(&mut self) -> Option<u64>;
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, value: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    NoTables,
    Misaligned,
    Overlap,
    NotMapped,
    /// Смена атрибутов задела бы часть блока.
    WouldSplit,
    /// Физический адрес не помещается в дескриптор (выше 48 бит): маска молча обрезала бы его
    /// до чужой памяти (MDI-09).
    OutOfRange,
}

/// Дерево таблиц одного регистра TTBR.
#[derive(Clone, Copy, Debug)]
pub struct Mapper {
    pub granule: Granule,
    pub va_bits: u32,
    pub root: u64,
}

impl Mapper {
    pub fn new<S: TableStore>(
        store: &mut S,
        granule: Granule,
        va_bits: u32,
    ) -> Result<Mapper, MapError> {
        let root = store.alloc_table().ok_or(MapError::NoTables)?;
        Ok(Mapper {
            granule,
            va_bits,
            root,
        })
    }

    /// Отобразить `[va, va + size)` на `[pa, pa + size)`. Адреса и размер — кратны грануле.
    pub fn map<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        pa: u64,
        size: u64,
        attrs: Attrs,
    ) -> Result<(), MapError> {
        let g = self.granule;
        let mask = g.size() - 1;
        if va & mask != 0 || pa & mask != 0 || size & mask != 0 {
            return Err(MapError::Misaligned);
        }
        let last = pa.checked_add(size.saturating_sub(1)).ok_or(MapError::OutOfRange)?;
        if (pa | last) & !(crate::pte::OA_MASK | 0xfff) != 0 {
            return Err(MapError::OutOfRange);
        }
        let start = g.start_level(self.va_bits);
        let mut off = 0;
        while off < size {
            let (v, p, left) = (va.wrapping_add(off), pa + off, size - off);
            let level = (start..=3)
                .find(|&l| {
                    let bs = g.level_size(l);
                    (l == 3 || g.block_allowed(l))
                        && v & (bs - 1) == 0
                        && p & (bs - 1) == 0
                        && left >= bs
                })
                .unwrap_or(3);
            let mut table = self.root;
            for l in start..level {
                let idx = g.index(v, l, self.va_bits);
                let d = store.read(table, idx);
                table = if !pte::is_valid(d) {
                    let next = store.alloc_table().ok_or(MapError::NoTables)?;
                    store.write(table, idx, pte::table(next));
                    next
                } else if pte::is_table(d, l) {
                    pte::output_address(d, g)
                } else {
                    return Err(MapError::Overlap);
                };
            }
            let idx = g.index(v, level, self.va_bits);
            if pte::is_valid(store.read(table, idx)) {
                return Err(MapError::Overlap);
            }
            store.write(table, idx, pte::leaf(p, attrs, level == 3));
            off += g.level_size(level);
        }
        Ok(())
    }

    /// Конечная запись для VA: (таблица, индекс, уровень, дескриптор).
    fn leaf_entry<S: TableStore>(&self, store: &S, va: u64) -> Option<(u64, usize, u32, u64)> {
        let g = self.granule;
        let mut table = self.root;
        for (level, idx) in g.walk(va, self.va_bits) {
            let d = store.read(table, idx);
            if !pte::is_valid(d) {
                return None;
            }
            if pte::is_table(d, level) {
                table = pte::output_address(d, g);
                continue;
            }
            return Some((table, idx, level, d));
        }
        None
    }

    /// Шаг обхода `[va, va + size)` с позиции `off` (< `size`): блок либо слот L3,
    /// покрывающий `va + off`, и позиция за охватом записи, на которой путь кончился, —
    /// не дальше `size`. Дыра перешагивается охватом недействительной записи (у пустой ветки
    /// уровня 1 — гигабайты), а не по страницам: обход стоит по таблицам и записям, а не по
    /// размеру диапазона (AUD-03).
    fn step<S: TableStore>(&self, store: &S, va: u64, size: u64, off: u64) -> Step {
        let g = self.granule;
        let v = va.wrapping_add(off);
        let mut table = self.root;
        let mut entry = None;
        let mut level_end = g.start_level(self.va_bits);
        for (level, idx) in g.walk(v, self.va_bits) {
            level_end = level;
            let d = store.read(table, idx);
            // На L3 и пустая запись даёт позицию для прохода по
            // соседним слотам без повторного поиска от корня.
            if level != 3 && !pte::is_valid(d) {
                break;
            }
            if pte::is_table(d, level) {
                table = pte::output_address(d, g);
                continue;
            }
            entry = Some((table, idx, level, d));
            break;
        }
        let span = g.level_size(level_end);
        let next = (v & !(span - 1)).wrapping_add(span).wrapping_sub(va);
        // За концом диапазона или по кругу у вершины пространства — конец.
        let next = if next <= off || next > size { size } else { next };
        Step { entry, next }
    }

    /// Пройти не больше `budget` шагов `[va, va + size)` с позиции `from`: блок (не страница) —
    /// `WouldSplit`. Ответ — позиция, до которой дошли (`size` — до конца).
    fn check_pages<S: TableStore>(
        &self,
        store: &S,
        va: u64,
        size: u64,
        from: u64,
        budget: usize,
    ) -> Result<u64, MapError> {
        let g = self.granule.size();
        if !va.is_multiple_of(g) || !size.is_multiple_of(g) || !from.is_multiple_of(g) {
            return Err(MapError::Misaligned);
        }
        let (mut off, mut steps) = (from, 0);
        while off < size && steps < budget {
            let st = self.step(store, va, size, off);
            match st.entry {
                Some((_, _, 3, _)) => {
                    // Достигли L3: до границы этой таблицы могут быть
                    // только страницы и дыры по одной грануле. Каждая
                    // по-прежнему стоит ровно один шаг. Выше границы
                    // обязательно заново проверить путь от корня.
                    let span = self.granule.level_size(2);
                    let left = span - (va.wrapping_add(off) & (span - 1));
                    let n = ((size - off).min(left) >> self.granule.shift()) as usize;
                    let count = n.min(budget - steps);
                    off += (count as u64) << self.granule.shift();
                    steps += count;
                }
                Some(_) => return Err(MapError::WouldSplit),
                None => {
                    off = st.next;
                    steps += 1;
                }
            }
        }
        Ok(off)
    }

    /// Физический адрес и атрибуты для VA.
    pub fn translate<S: TableStore>(&self, store: &S, va: u64) -> Option<(u64, Attrs)> {
        let (_, _, level, d) = self.leaf_entry(store, va)?;
        let size = self.granule.level_size(level);
        let pa = (pte::output_address(d, self.granule) & !(size - 1)) | (va & (size - 1));
        Some((pa, pte::attrs_of(d)))
    }

    /// Сменить атрибуты отображённого диапазона, не дробя блоки. Всё или ничего: сначала
    /// проверяется весь диапазон, потом пишутся записи — отказ таблиц не трогает.
    pub fn protect<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
        attrs: Attrs,
    ) -> Result<(), MapError> {
        let mut off = 0;
        while off < size {
            let v = va.wrapping_add(off);
            let (_, _, level, _) = self.leaf_entry(store, v).ok_or(MapError::NotMapped)?;
            let bs = self.granule.level_size(level);
            if v & (bs - 1) != 0 || size - off < bs {
                return Err(MapError::WouldSplit);
            }
            off += bs;
        }
        off = 0;
        while off < size {
            // Проверено выше, а таблицы с тех пор никто не менял (`&mut store`).
            let Some((table, idx, level, d)) = self.leaf_entry(store, va.wrapping_add(off)) else {
                return Err(MapError::NotMapped);
            };
            let pa = pte::output_address(d, self.granule);
            store.write(table, idx, pte::leaf(pa, attrs, level == 3));
            off += self.granule.level_size(level);
        }
        Ok(())
    }

    /// Сменить атрибуты страниц `[va, va + size)` региона программы: неотображённые
    /// пропускаются (ленивые регионы), блок в диапазоне — `WouldSplit`. Всё или ничего, как
    /// `protect`. `each(pa)` зовётся для каждой страницы до смены её записи (синхронизация
    /// кэша команд — до того, как страница станет исполняемой). Возвращает число
    /// изменённых страниц; TLB сбрасывает вызывающий.
    pub fn protect_pages<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
        attrs: Attrs,
        each: impl FnMut(u64),
    ) -> Result<usize, MapError> {
        self.check_pages(store, va, size, 0, usize::MAX)?;
        Ok(self.protect_checked(store, va, 0, size, attrs, each))
    }

    /// Сменить атрибуты страниц части `[va, va + size)`: с позиции `from` — не больше `budget`
    /// шагов обхода (страница или перешагнутая дыра). Всё или ничего в пределах части: блок в
    /// ней — `WouldSplit`, записи не тронуты. Ответ — позиция, с которой продолжить (`size` —
    /// конец), и число изменённых страниц. Так работа под блокировкой регионов ограничена
    /// бюджетом, а не размером региона (AUD-03); TLB сбрасывает вызывающий.
    #[allow(clippy::too_many_arguments)]
    pub fn protect_part<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
        from: u64,
        budget: usize,
        attrs: Attrs,
        each: impl FnMut(u64),
    ) -> Result<(u64, usize), MapError> {
        let end = self.check_pages(store, va, size, from, budget)?;
        Ok((end, self.protect_checked(store, va, from, end, attrs, each)))
    }

    /// Сменить атрибуты страниц `[from, end)` диапазона, уже проверенного `check_pages`.
    fn protect_checked<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        from: u64,
        end: u64,
        attrs: Attrs,
        mut each: impl FnMut(u64),
    ) -> usize {
        let (changed, _) = self.change_pages(store, va, from, end, |d| {
            let pa = pte::output_address(d, self.granule);
            each(pa);
            pte::leaf(pa, attrs, true)
        });
        changed
    }

    /// `check_pages` уже проверил всю часть, а `prune` начнётся
    /// только после последней записи. Таблица не меняет владельца.
    /// У границы таблицы повторяем обход; внутри читаем каждый PTE,
    /// пропускаем дыры и вызываем `change` строго перед записью.
    /// Вместе с числом изменений возвращаем позицию следующего слота,
    /// только если он и вся пройденная часть лежат в одной L3.
    fn change_pages<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        from: u64,
        end: u64,
        mut change: impl FnMut(u64) -> u64,
    ) -> (usize, Option<(u64, usize)>) {
        let (mut off, mut changed) = (from, 0);
        while off < end {
            let st = self.step(store, va, end, off);
            let Some((table, idx, level, first)) = st.entry else {
                off = st.next;
                continue;
            };
            debug_assert_eq!(level, 3);
            let pages = (end - off) >> self.granule.shift();
            let n = pages.min((self.entries_at(3) - idx) as u64) as usize;
            if pte::is_valid(first) {
                store.write(table, idx, change(first));
                changed += 1;
            }
            for slot in idx + 1..idx + n {
                let d = store.read(table, slot);
                if pte::is_valid(d) {
                    store.write(table, slot, change(d));
                    changed += 1;
                }
            }
            if off == from && n as u64 == pages && idx + n < self.entries_at(3) {
                return (changed, Some((table, idx + n)));
            }
            off += (n as u64) << self.granule.shift();
        }
        (changed, None)
    }
}

/// Шаг обхода диапазона (`Mapper::step`).
struct Step {
    /// (таблица, индекс, уровень, дескриптор). На L3 слот может быть
    /// пустым. Выше возвращаем только действительный блок.
    entry: Option<(u64, usize, u32, u64)>,
    /// Позиция за охватом записи (от начала диапазона).
    next: u64,
}

/// Таблицы, вынутые из дерева снятием (`Mapper::unmap`, ADR 056): все их записи нулевые и
/// родитель на них больше не указывает, но адрес ещё может жить в кэше обхода таблиц (TLB)
/// ЦП-ядра или SMMU — обход по нему после повторной выдачи кадра пошёл бы по чужим данным.
/// Вернуть их аллокатору можно только после сброса TLB, снимающего и промежуточные записи
/// (по ASID, а не только последнего уровня), и его завершения. Список — без выделений: звено
/// лежит в записи 0 самой вынутой таблицы. Адрес следующей кратен грануле, бит 0 у него
/// нулевой — для обхода таблиц это недействительная запись, как и ноль.
#[derive(Debug, Default)]
pub struct Retired {
    head: u64,
    count: usize,
}

impl Retired {
    pub const fn new() -> Retired {
        Retired { head: 0, count: 0 }
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn push<S: TableStore>(&mut self, store: &mut S, table: u64) {
        store.write(table, 0, self.head);
        self.head = table;
        self.count += 1;
    }

    /// Следующая вынутая таблица — снова целиком нулевая. Звать только после сброса TLB (см.
    /// тип): дальше кадр принадлежит вызывающему.
    pub fn pop<S: TableStore>(&mut self, store: &mut S) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let table = self.head;
        self.head = store.read(table, 0);
        store.write(table, 0, 0);
        self.count -= 1;
        Some(table)
    }
}

impl Drop for Retired {
    fn drop(&mut self) {
        // Брошенные таблицы не вернутся в пул: их нет ни в дереве, ни в списке.
        debug_assert!(self.count == 0, "вынутые таблицы не возвращены: {}", self.count);
    }
}

impl Mapper {
    /// Снять отображение страниц `[va, va + size)`: отображённые страницы стираются,
    /// неотображённые пропускаются (ленивые регионы). Блок в диапазоне — `WouldSplit`. Всё или
    /// ничего: сначала проверяется весь диапазон, отказ таблиц не трогает. Опустевшие таблицы
    /// над диапазоном вынимаются снизу вверх (корень — никогда) и ложатся в `retired`; их
    /// возвращает аллокатору вызывающий — после сброса TLB, как и сами снятые страницы.
    /// Возвращает число снятых страниц.
    pub fn unmap<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
        retired: &mut Retired,
    ) -> Result<usize, MapError> {
        self.check_pages(store, va, size, 0, usize::MAX)?;
        Ok(self.unmap_checked(store, va, 0, size, retired))
    }

    /// Снять часть `[va, va + size)`: с позиции `from` — не больше `budget` шагов обхода
    /// (страница или перешагнутая дыра), опустевшие таблицы над пройденным — в `retired`. Всё
    /// или ничего в пределах части (блок — `WouldSplit`, ничего не тронуто). Ответ — позиция,
    /// с которой продолжить (`size` — конец), и число снятых страниц. Таблица, которую часть
    /// опустошила лишь наполовину, вынется частью, опустошившей её до конца. Работа части —
    /// не больше `budget` шагов и обрезка не больше `budget` таблиц последнего уровня с их
    /// предками (AUD-03).
    pub fn unmap_part<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
        from: u64,
        budget: usize,
        retired: &mut Retired,
    ) -> Result<(u64, usize), MapError> {
        let end = self.check_pages(store, va, size, from, budget)?;
        Ok((end, self.unmap_checked(store, va, from, end, retired)))
    }

    /// Снять страницы `[from, end)` диапазона, уже проверенного `check_pages`, и вынуть
    /// опустевшие над ними таблицы.
    fn unmap_checked<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        from: u64,
        end: u64,
        retired: &mut Retired,
    ) -> usize {
        let (cleared, after) = self.change_pages(store, va, from, end, |_| 0);
        // Если единственная затронутая L3 непуста, все её родители
        // остаются связанными. При переходе между таблицами проверяем
        // их все: последняя непустая таблица ничего не говорит о первой.
        if end > from && after.is_none_or(|(table, slot)| store.read(table, slot) == 0) {
            self.prune(store, va.wrapping_add(from), end - from, retired);
        }
        cleared
    }

    /// Вынуть опустевшие таблицы над `[va, va + size)` (`size` > 0): для каждой таблицы
    /// последнего уровня, задетой диапазоном, — путь от корня; снизу вверх, пока таблица
    /// пуста, обнуляется запись родителя, таблица уходит в `retired`. Корень остаётся. Шаг —
    /// охват записи, на которой путь кончился: за ней таблиц нет, и смотреть их незачем.
    fn prune<S: TableStore>(&self, store: &mut S, va: u64, size: u64, retired: &mut Retired) {
        let g = self.granule;
        let start = g.start_level(self.va_bits);
        // Расстояния от `va` (до последнего байта — `size - 1`): без переполнения у вершины
        // пространства (TTBR1).
        let end = size - 1;
        let mut pos = 0u64;
        // Таблица, уже найденная непустой (и после этого ничего не вынуто): соседние дыры в ней
        // её не перепроверяют — иначе каждая дыра таблицы читала бы её целиком, и обрезка
        // стоила бы записей × записи (AUD-03).
        let mut known_full = 0u64;
        loop {
            let v = va.wrapping_add(pos);
            // (таблица, индекс записи в ней) по уровням от корня; уровней не больше четырёх.
            let mut path = [(0u64, 0usize); 4];
            let mut depth = 0;
            let mut table = self.root;
            for (level, idx) in g.walk(v, self.va_bits) {
                path[depth] = (table, idx);
                depth += 1;
                let d = store.read(table, idx);
                if level == 3 || !pte::is_table(d, level) {
                    break;
                }
                table = pte::output_address(d, g);
            }
            // Уровень записи, на которой путь кончился (у таблицы последнего уровня — её охват).
            let mut stop = (start + depth as u32 - 1).min(2);
            let mut k = depth - 1;
            while k > 0 && path[k].0 != known_full {
                // При нескольких таблицах проба H31 относится только
                // к последней. Для единственной её сделал unmap_checked.
                let after = va.wrapping_add(size);
                if pos != 0 && start + k as u32 == 3 && (after ^ v) < g.level_size(2)
                    && store.read(path[k].0, g.index(after, 3, self.va_bits)) != 0
                {
                    break;
                }
                if !self.table_empty(store, path[k].0) {
                    break;
                }
                let (parent, idx) = path[k - 1];
                store.write(parent, idx, 0);
                retired.push(store, path[k].0);
                // Родитель изменился: найденное непустым прежде — перепроверять.
                known_full = 0;
                k -= 1;
                stop = start + k as u32;
            }
            if k > 0 {
                known_full = path[k].0;
            }
            let span = g.level_size(stop);
            let next = (v & !(span - 1)).wrapping_add(span).wrapping_sub(va);
            if next <= pos || next > end {
                return;
            }
            pos = next;
        }
    }

    /// Все записи таблицы (не корня) нулевые.
    fn table_empty<S: TableStore>(&self, store: &S, table: u64) -> bool {
        // При снятии последней страницы требуется полный проход.
        // Один переход на восемь слов, включая недействительные записи
        // с ненулевыми служебными битами. Обе гранулы кратны группе.
        const GROUP: usize = 8;
        let entries = self.granule.entries();
        assert!(entries.is_multiple_of(GROUP));
        let mut i = 0;
        while i < entries {
            let mut bits = 0;
            for j in 0..GROUP {
                bits |= store.read(table, i + j);
            }
            if bits != 0 {
                return false;
            }
            i += GROUP;
        }
        true
    }

    /// Записей в таблице уровня `level` (у корня их может быть меньше гранулы).
    fn entries_at(&self, level: u32) -> usize {
        let g = self.granule;
        if level == g.start_level(self.va_bits) {
            let span = 1u64 << self.va_bits;
            ((span / g.level_size(level)) as usize).clamp(1, g.entries())
        } else {
            g.entries()
        }
    }

    /// Разобрать дерево: для каждой конечной записи — `leaf(pa, size)`, затем для каждой
    /// таблицы (снизу вверх, корень последним) — `table(pa)`. Без рекурсии: явный стек
    /// уровней. Записи не обнуляются — дерево после этого не используется.
    pub fn destroy<S: TableStore>(
        &self,
        store: &S,
        mut leaf: impl FnMut(u64, u64),
        mut table: impl FnMut(u64),
    ) {
        let g = self.granule;
        let start = g.start_level(self.va_bits);
        // (таблица, уровень, следующий индекс); уровней не больше четырёх.
        let mut stack = [(0u64, 0u32, 0usize); 4];
        stack[0] = (self.root, start, 0);
        let mut depth = 1usize;
        while depth > 0 {
            let (t, level, idx) = stack[depth - 1];
            if idx >= self.entries_at(level) {
                depth -= 1;
                table(t);
                continue;
            }
            stack[depth - 1].2 = idx + 1;
            let d = store.read(t, idx);
            if !pte::is_valid(d) {
                continue;
            }
            if pte::is_table(d, level) && depth < stack.len() {
                stack[depth] = (pte::output_address(d, g), level + 1, 0);
                depth += 1;
            } else {
                let size = g.level_size(level);
                leaf(pte::output_address(d, g) & !(size - 1), size);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Таблицы в векторах; «физические» адреса — с 0x7000_0000. Освобождённая таблица
    /// уходит из `tables`: обращение к ней — паника (так тесты ловят обход освобождённого).
    pub struct VecStore {
        pub granule: Granule,
        pub tables: HashMap<u64, Vec<u64>>,
        next: u64,
        pub limit: usize,
        pub allocated: usize,
        pub freed: usize,
        /// Прочитано записей (мера работы обхода, AUD-03).
        pub reads: std::cell::Cell<usize>,
    }

    impl VecStore {
        pub fn new(granule: Granule) -> VecStore {
            VecStore {
                granule,
                tables: HashMap::new(),
                next: 0x7000_0000,
                limit: usize::MAX,
                allocated: 0,
                freed: 0,
                reads: std::cell::Cell::new(0),
            }
        }

        /// Вернуть таблицу «аллокатору»: она обязана быть нулевой и выданной (не дважды).
        pub fn free(&mut self, table: u64) {
            let t = self.tables.remove(&table).expect("освобождение невыданной таблицы");
            assert!(t.iter().all(|&e| e == 0), "таблица {table:#x} уходит не нулевой");
            self.freed += 1;
        }

        /// Вернуть все вынутые таблицы (их адреса — в ответе).
        pub fn release(&mut self, retired: &mut Retired) -> Vec<u64> {
            let mut out = Vec::new();
            while let Some(t) = retired.pop(self) {
                out.push(t);
                self.free(t);
            }
            out
        }
    }

    impl TableStore for VecStore {
        fn alloc_table(&mut self) -> Option<u64> {
            if self.tables.len() >= self.limit {
                return None;
            }
            let pa = self.next;
            self.next += self.granule.size();
            self.tables.insert(pa, vec![0; self.granule.entries()]);
            self.allocated += 1;
            Some(pa)
        }
        fn read(&self, table: u64, index: usize) -> u64 {
            self.reads.set(self.reads.get() + 1);
            self.tables[&table][index]
        }
        fn write(&mut self, table: u64, index: usize, value: u64) {
            self.tables.get_mut(&table).expect("таблица")[index] = value;
        }
    }

    const LINEAR: u64 = 0xffff_8000_0000_0000;
    const IMAGE: u64 = 0xffff_c000_0000_0000;

    #[test]
    fn an_empty_table_must_have_no_set_bit_in_any_slot() {
        for g in [Granule::K4, Granule::K16] {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, g.default_va_bits()).unwrap();
            let table = s.alloc_table().unwrap();
            assert!(m.table_empty(&s, table));
            assert_eq!(s.reads.get(), g.entries());
            for index in 0..g.entries() {
                let bit = 1u64 << (index % 64);
                s.write(table, index, bit);
                s.reads.set(0);
                assert!(!m.table_empty(&s, table), "{g:?} {index}");
                assert!((index + 1..=(index + 8).min(g.entries())).contains(&s.reads.get()));
                assert_eq!(s.read(table, index), bit);
                s.write(table, index, 0);
            }
            assert!(m.table_empty(&s, table));
            s.free(table);
        }
    }

    /// Адрес выше 48 бит не обрезается маской дескриптора, а отвергается (MDI-09).
    #[test]
    fn physical_address_beyond_descriptor_is_refused() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        let high = 1u64 << 48;
        assert_eq!(m.map(&mut s, LINEAR, high, 0x1000, Attrs::DATA), Err(MapError::OutOfRange));
        assert_eq!(
            m.map(&mut s, LINEAR, high - 0x1000, 0x2000, Attrs::DATA),
            Err(MapError::OutOfRange),
            "хвост за пределом"
        );
        assert_eq!(m.translate(&s, LINEAR), None, "ничего не отображено");
    }

    #[test]
    fn linear_map_uses_blocks() {
        for (g, va_bits, block) in [(Granule::K4, 48, 2u64 << 20), (Granule::K16, 47, 32 << 20)] {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            m.map(&mut s, LINEAR, 0x4000_0000, 512 << 20, Attrs::DATA)
                .unwrap();
            // 4K: 1 ГиБ не влез (512 МиБ) → блоки по 2 МиБ; 16K: блоки по 32 МиБ.
            let tables = s.tables.len();
            assert!(tables <= 4, "{} таблиц для {}", tables, g.name());
            let (pa, attrs) = m.translate(&s, LINEAR + 0x123_4567).unwrap();
            assert_eq!((pa, attrs), (0x4123_4567, Attrs::DATA));
            assert_eq!(m.translate(&s, LINEAR + (512 << 20)), None);
            let _ = block;
        }
    }

    #[test]
    fn destroy_visits_every_leaf_and_table() {
        for (g, va_bits) in [(Granule::K4, 48), (Granule::K16, 47)] {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            // Страницы кода, данные, стек у вершины и блок.
            m.map(&mut s, 0x40_0000, 0x8000_0000, 3 * gs, Attrs::USER_TEXT)
                .unwrap();
            m.map(&mut s, 0x80_0000, 0x9000_0000, gs, Attrs::USER_DATA)
                .unwrap();
            let top = (1u64 << va_bits) - 16 * gs;
            m.map(&mut s, top, 0xa000_0000, 2 * gs, Attrs::USER_DATA)
                .unwrap();
            let block = g.level_size(2);
            m.map(&mut s, 16 * block, 0xc000_0000, block, Attrs::DATA)
                .unwrap();
            let tables = s.tables.len();
            let (mut leaves, mut bytes, mut freed) = (0, 0u64, Vec::new());
            m.destroy(
                &s,
                |_, size| {
                    leaves += 1;
                    bytes += size;
                },
                |t| freed.push(t),
            );
            assert_eq!(leaves, 3 + 1 + 2 + 1, "{}", g.name());
            assert_eq!(bytes, 6 * gs + block);
            assert_eq!(freed.len(), tables, "все таблицы, без повторов");
            assert_eq!(freed.last(), Some(&m.root), "корень последним");
            freed.sort();
            freed.dedup();
            assert_eq!(freed.len(), tables);
        }
    }

    #[test]
    fn unmap_pages_and_refuse_splitting_blocks() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        m.map(&mut s, 0x40_0000, 0x8000_0000, 4 * 4096, Attrs::USER_DATA)
            .unwrap();
        let mut r = Retired::new();
        // Снять две средние страницы и одну неотображённую за концом.
        assert_eq!(m.unmap(&mut s, 0x40_1000, 2 * 4096, &mut r), Ok(2));
        assert!(m.translate(&s, 0x40_0000).is_some());
        assert!(m.translate(&s, 0x40_1000).is_none());
        assert!(m.translate(&s, 0x40_2000).is_none());
        assert!(m.translate(&s, 0x40_3000).is_some());
        assert_eq!(
            m.unmap(&mut s, 0x40_3000, 2 * 4096, &mut r),
            Ok(1),
            "пустая страница пропущена"
        );
        assert!(r.is_empty(), "в таблице ещё страница 0x40_0000");
        assert_eq!(
            m.unmap(&mut s, 0x40_0800, 4096, &mut r),
            Err(MapError::Misaligned)
        );
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA)
            .unwrap();
        assert_eq!(
            m.unmap(&mut s, 0x4000_0000, 4096, &mut r),
            Err(MapError::WouldSplit)
        );
        assert!(r.is_empty());
    }

    /// Таблиц, достижимых из корня (с ним самим).
    fn linked_tables(m: &Mapper, s: &VecStore) -> usize {
        let mut n = 0;
        m.destroy(s, |_, _| {}, |_| n += 1);
        n
    }

    /// Гранулы и разрядности: процессы (4K/48, 16K/47, 16K/48 — корень из двух записей) и
    /// домены SMMU (39 бит).
    const CONFIGS: [(Granule, u32); 5] = [
        (Granule::K4, 48),
        (Granule::K16, 47),
        (Granule::K16, 48),
        (Granule::K4, 39),
        (Granule::K16, 39),
    ];

    /// Адреса через разные таблицы всех уровней: по записи с номером 3 на каждом уровне и
    /// последняя страница пространства.
    fn spread(g: Granule, va_bits: u32) -> Vec<u64> {
        let top = 1u64 << va_bits;
        let mut out: Vec<u64> = (g.start_level(va_bits)..=3)
            .map(|l| 3 * g.level_size(l))
            .filter(|&va| va < top)
            .collect();
        out.push(top - g.size());
        out
    }

    /// Prove-It (ADR 056): страницы в разных местах дерева — через разные таблицы всех уровней;
    /// после снятия всех в дереве остаётся один корень, а каждая вынутая таблица возвращается
    /// «аллокатору» нулевой: выдано ровно на одну таблицу больше, чем возвращено.
    #[test]
    fn unmap_returns_emptied_tables_prove_it() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let addrs = spread(g, va_bits);
            for (i, &va) in addrs.iter().enumerate() {
                m.map(&mut s, va, 0x8000_0000 + i as u64 * gs, gs, Attrs::USER_DATA)
                    .unwrap();
            }
            let built = linked_tables(&m, &s);
            assert!(built > addrs.len(), "{} {va_bits}: {built}", g.name());
            let mut r = Retired::new();
            for &va in &addrs {
                assert_eq!(m.unmap(&mut s, va, gs, &mut r), Ok(1));
            }
            assert_eq!(r.len(), built - 1, "{} {va_bits}", g.name());
            let freed = s.release(&mut r);
            assert!(!freed.contains(&m.root), "корень не вынимается");
            assert_eq!(linked_tables(&m, &s), 1, "{} {va_bits}: остался только корень", g.name());
            assert_eq!((s.allocated - s.freed, s.tables.len()), (1, 1));
            assert!(s.tables[&m.root].iter().all(|&e| e == 0), "корень пуст");
        }
    }

    /// Снятие одной из двух страниц общей таблицы последнего уровня таблиц не трогает; снятие
    /// второй вынимает всю ветку.
    #[test]
    fn partial_unmap_keeps_shared_tables() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let va = 5 * g.level_size(2);
            m.map(&mut s, va, 0x8000_0000, 2 * gs, Attrs::USER_DATA)
                .unwrap();
            let built = s.tables.len();
            let mut r = Retired::new();
            assert_eq!(m.unmap(&mut s, va + gs, gs, &mut r), Ok(1));
            assert!(r.is_empty(), "{}: в таблице осталась запись", g.name());
            assert_eq!(s.tables.len(), built);
            assert_eq!(m.translate(&s, va).map(|t| t.0), Some(0x8000_0000));
            assert_eq!(m.unmap(&mut s, va, gs, &mut r), Ok(1));
            assert_eq!(s.release(&mut r).len(), built - 1);
            assert_eq!(linked_tables(&m, &s), 1);
        }
    }

    /// Опустевшая таблица последнего уровня вынимается, а её родитель, в котором осталась
    /// запись (вторая ветка), — нет; уцелевшая страница переводится как прежде.
    #[test]
    fn parent_with_remaining_entries_stays() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            // Две таблицы последнего уровня под одной таблицей уровня 2.
            let (a, b) = (7 * g.level_size(2), 9 * g.level_size(2));
            m.map(&mut s, a, 0x8000_0000, gs, Attrs::USER_DATA).unwrap();
            m.map(&mut s, b, 0x9000_0000, gs, Attrs::USER_DATA).unwrap();
            let built = s.tables.len();
            let mut r = Retired::new();
            assert_eq!(m.unmap(&mut s, a, gs, &mut r), Ok(1));
            assert_eq!(r.len(), 1, "{} {va_bits}: только таблица последнего уровня", g.name());
            s.release(&mut r);
            assert_eq!(s.tables.len(), built - 1);
            assert_eq!(m.translate(&s, b), Some((0x9000_0000, Attrs::USER_DATA)));
            assert_eq!(m.translate(&s, a), None);
        }
    }

    /// После возврата таблиц то же место отображается заново (новые таблицы, новый адрес).
    #[test]
    fn remap_after_release() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let mut r = Retired::new();
            for (round, &va) in spread(g, va_bits).iter().cycle().take(12).enumerate() {
                let pa = 0x8000_0000 + round as u64 * gs;
                m.map(&mut s, va, pa, gs, Attrs::USER_DATA).unwrap();
                assert_eq!(m.translate(&s, va + 8), Some((pa + 8, Attrs::USER_DATA)));
                assert_eq!(m.unmap(&mut s, va, gs, &mut r), Ok(1));
                s.release(&mut r);
                assert_eq!(s.tables.len(), 1, "{} {va_bits} круг {round}", g.name());
                assert_eq!(m.translate(&s, va), None);
            }
        }
    }

    /// Блок в диапазоне — `WouldSplit`, и ничего не тронуто: ни страницы до блока, ни таблицы.
    #[test]
    fn would_split_changes_nothing() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        m.map(&mut s, 0x3fff_f000, 0x8000_0000, 0x1000, Attrs::USER_DATA)
            .unwrap();
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA)
            .unwrap();
        let built = s.tables.len();
        let mut r = Retired::new();
        assert_eq!(
            m.unmap(&mut s, 0x3fff_f000, 0x2000, &mut r),
            Err(MapError::WouldSplit)
        );
        assert!(r.is_empty());
        assert_eq!(s.tables.len(), built);
        assert!(m.translate(&s, 0x3fff_f000).is_some(), "страница до блока цела");
        assert_eq!(
            m.unmap(&mut s, 0x4000_0000, 2 << 20, &mut r),
            Err(MapError::WouldSplit),
            "и блок целиком"
        );
        assert!(m.translate(&s, 0x4010_0000).is_some());
    }

    /// Пустые таблицы, оставленные отказом `map` (кончились таблицы на середине пути),
    /// вынимает снятие этого места, даже если снимать нечего.
    #[test]
    fn leftover_empty_tables_are_collected() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        s.limit = 3;
        let m = Mapper::new(&mut s, g, 48).unwrap();
        let va = 3 * g.level_size(0);
        assert_eq!(
            m.map(&mut s, va, 0x8000_0000, 0x1000, Attrs::USER_DATA),
            Err(MapError::NoTables)
        );
        assert_eq!(s.tables.len(), 3, "корень и две пустые таблицы");
        let mut r = Retired::new();
        assert_eq!(m.unmap(&mut s, va, 0x1000, &mut r), Ok(0));
        assert_eq!(s.release(&mut r).len(), 2);
        assert_eq!(linked_tables(&m, &s), 1);
    }

    /// Звено списка в вынутой таблице — недействительная запись (бит 0 = 0): ЦП-ядро или SMMU,
    /// чей кэш обхода ещё помнит таблицу, получат отказ трансляции, как от нулевой. Прочие записи
    /// нулевые.
    #[test]
    fn retired_tables_hold_only_invalid_links() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let addrs = spread(g, va_bits);
            for &va in &addrs {
                m.map(&mut s, va, 0x8000_0000, gs, Attrs::USER_DATA).unwrap();
            }
            let mut r = Retired::new();
            for &va in &addrs {
                m.unmap(&mut s, va, gs, &mut r).unwrap();
            }
            for (pa, t) in s.tables.iter().filter(|&(&pa, _)| pa != m.root) {
                assert!(!pte::is_valid(t[0]), "{pa:#x}: звено — действительная запись");
                assert!(t[0] == 0 || s.tables.contains_key(&t[0]), "звено ведёт в таблицу");
                assert!(t[1..].iter().all(|&e| e == 0));
            }
            s.release(&mut r);
        }
    }

    /// Диапазон поперёк границы записи корня, с дырами: разреженные страницы снимаются одним
    /// вызовом, ветки по обе стороны вынимаются, а ветка соседа за концом диапазона остаётся.
    #[test]
    fn sparse_range_across_root_entry() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let (gs, l2) = (g.size(), g.level_size(2));
            let cross = g.level_size(g.start_level(va_bits));
            let (base, len) = (cross - 3 * l2, 6 * l2);
            let pages = [0, gs, 2 * l2 + 5 * gs, 3 * l2 + 7 * gs, len - gs];
            for (i, &off) in pages.iter().enumerate() {
                m.map(&mut s, base + off, 0x8000_0000 + i as u64 * gs, gs, Attrs::USER_DATA)
                    .unwrap();
            }
            m.map(&mut s, base + len, 0x9000_0000, gs, Attrs::USER_DATA).unwrap();
            let mut r = Retired::new();
            assert_eq!(m.unmap(&mut s, base, len, &mut r), Ok(pages.len()));
            s.release(&mut r);
            let mut only = std::collections::BTreeSet::new();
            only.insert(base + len);
            assert_eq!(s.tables.len(), minimal_tables(g, va_bits, &only), "{} {va_bits}", g.name());
            assert_eq!(m.translate(&s, base + len).map(|t| t.0), Some(0x9000_0000));
        }
    }

    /// Дыра в целую запись уровня 1 посреди диапазона: обход перешагивает её, но ветку за ней
    /// не теряет.
    #[test]
    fn hole_skip_does_not_lose_branches() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        let (gs, gib) = (g.size(), g.level_size(1));
        let (base, len) = (gib - (4 << 20), 2 * gib + (8 << 20));
        for (i, va) in [base, 2 * gib + 5 * gs, base + len - gs].into_iter().enumerate() {
            m.map(&mut s, va, 0x8000_0000 + i as u64 * gs, gs, Attrs::USER_DATA)
                .unwrap();
        }
        let mut r = Retired::new();
        assert_eq!(m.unmap(&mut s, base, len, &mut r), Ok(3));
        s.release(&mut r);
        assert_eq!(linked_tables(&m, &s), 1);
    }

    /// Верх пространства TTBR1: расстояния не переполняются, обход кончается.
    #[test]
    fn top_of_upper_half() {
        for (g, va_bits) in [(Granule::K4, 48), (Granule::K16, 47)] {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let top = 0u64.wrapping_sub(gs);
            m.map(&mut s, top - gs, 0x8000_0000, 2 * gs, Attrs::DATA).unwrap();
            let mut r = Retired::new();
            assert_eq!(m.unmap(&mut s, top - gs, 2 * gs, &mut r), Ok(2));
            s.release(&mut r);
            assert_eq!(linked_tables(&m, &s), 1, "{}", g.name());
        }
    }

    /// Минимальное дерево для набора страниц: корень и по таблице на каждую различную запись
    /// уровней выше последнего.
    fn minimal_tables(g: Granule, va_bits: u32, pages: &std::collections::BTreeSet<u64>) -> usize {
        let start = g.start_level(va_bits);
        1 + (start + 1..=3)
            .map(|l| {
                let shift = g.level_shift(l - 1);
                pages
                    .iter()
                    .map(|&va| va >> shift)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
            })
            .sum::<usize>()
    }

    /// Модельный тест: случайные отображения и снятия (по одной странице и диапазонами) —
    /// после каждого шага дерево минимально для набора отображённых страниц, а перевод
    /// совпадает с моделью: ни лишней таблицы, ни потерянной страницы.
    #[test]
    fn random_map_unmap_keeps_minimal_tree() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let start = g.start_level(va_bits);
            // Немного мест на каждом уровне — чтобы ветки делились и расходились.
            let slot = |r: u64| -> u64 {
                let mut va = 0;
                for l in start..=3 {
                    va += (r >> (l * 3) & 3) * g.level_size(l);
                }
                va & ((1u64 << va_bits) - 1) & !(gs - 1)
            };
            let mut model = std::collections::BTreeMap::new();
            for step in 0..3000u64 {
                let r = rand();
                let va = slot(r);
                let mut ret = Retired::new();
                if r & 1 == 0 {
                    let pa = 0x1_0000_0000 + step * gs;
                    let done = m.map(&mut s, va, pa, gs, Attrs::USER_DATA);
                    assert_eq!(done.is_ok(), !model.contains_key(&va));
                    model.entry(va).or_insert(pa);
                } else {
                    let wide = r & 2 != 0 && va + 4 * gs <= 1u64 << va_bits;
                    let len = if wide { 4 * gs } else { gs };
                    let want = model.range(va..va.saturating_add(len)).count();
                    assert_eq!(m.unmap(&mut s, va, len, &mut ret), Ok(want));
                    model.retain(|&k, _| k < va || k >= va.saturating_add(len));
                    s.release(&mut ret);
                }
                let pages = model.keys().copied().collect();
                assert_eq!(
                    s.tables.len(),
                    minimal_tables(g, va_bits, &pages),
                    "{} {va_bits} шаг {step}",
                    g.name()
                );
                if step % 64 == 0 {
                    for (&va, &pa) in &model {
                        assert_eq!(m.translate(&s, va).map(|t| t.0), Some(pa));
                    }
                }
            }
        }
    }

    /// Брошенный непустой список ловит отладочная сборка.
    #[test]
    #[should_panic(expected = "вынутые таблицы не возвращены")]
    fn dropped_retired_list_is_caught() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        m.map(&mut s, 0x40_0000, 0x8000_0000, 0x1000, Attrs::USER_DATA)
            .unwrap();
        let mut r = Retired::new();
        m.unmap(&mut s, 0x40_0000, 0x1000, &mut r).unwrap();
        drop(r);
    }

    #[test]
    fn protect_changes_all_or_nothing() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        // Две страницы, за ними — блок 2 МиБ.
        m.map(&mut s, 0x3fff_e000, 0x8000_0000, 0x2000, Attrs::DATA)
            .unwrap();
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA)
            .unwrap();
        assert_eq!(
            m.protect(&mut s, 0x3fff_e000, 0x3000, Attrs::RODATA),
            Err(MapError::WouldSplit),
            "третья страница задевает блок частично"
        );
        for va in [0x3fff_e000, 0x3fff_f000, 0x4000_0000] {
            assert_eq!(
                m.translate(&s, va).unwrap().1,
                Attrs::DATA,
                "не тронуто: {va:#x}"
            );
        }
        m.protect(&mut s, 0x3fff_e000, 0x2000 + (2 << 20), Attrs::RODATA)
            .unwrap();
        assert_eq!(m.translate(&s, 0x4010_0000).unwrap().1, Attrs::RODATA);
        assert_eq!(m.translate(&s, 0x3fff_f000).unwrap().1, Attrs::RODATA);
    }

    #[test]
    fn protect_pages_skips_holes_and_refuses_blocks() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        // Страница, дыра (ленивый регион), блок 2 МиБ.
        m.map(&mut s, 0x3fff_e000, 0x8000_0000, 0x1000, Attrs::USER_DATA)
            .unwrap();
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA)
            .unwrap();
        let mut seen = Vec::new();
        assert_eq!(
            m.protect_pages(&mut s, 0x3fff_e000, 0x3000, Attrs::USER_RODATA, |pa| {
                seen.push(pa)
            }),
            Err(MapError::WouldSplit)
        );
        assert!(seen.is_empty(), "до отказа ни одна страница не тронута");
        assert_eq!(m.translate(&s, 0x3fff_e000).unwrap().1, Attrs::USER_DATA);
        assert_eq!(
            m.protect_pages(&mut s, 0x3fff_e000, 0x2000, Attrs::USER_RODATA, |pa| {
                seen.push(pa)
            }),
            Ok(1),
            "дыра пропущена"
        );
        assert_eq!(seen, [0x8000_0000]);
        assert_eq!(m.translate(&s, 0x3fff_e000).unwrap().1, Attrs::USER_RODATA);
        assert!(
            m.translate(&s, 0x3fff_f000).is_none(),
            "дыра так и осталась"
        );
        assert_eq!(
            m.protect_pages(&mut s, 0x3fff_e800, 0x1000, Attrs::USER_DATA, |_| {}),
            Err(MapError::Misaligned)
        );
    }

    /// Prove-It (AUD-03): снятие и смена прав огромного разреженного региона (2^34 байт, две
    /// страницы по краям) перешагивают дыры охватом недействительной записи, а не по страницам:
    /// работа — по таблицам и страницам, а не по размеру региона (по страницам вышло бы
    /// 2^22 обходов при 4K — блокировку регионов держали бы секунды).
    #[test]
    fn sparse_region_steps_over_holes() {
        for (g, va_bits) in CONFIGS {
            const SIZE: u64 = 1 << 34;
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let gs = g.size();
            let va = 1u64 << 35;
            if va + SIZE > 1 << va_bits {
                continue;
            }
            m.map(&mut s, va, 0x8000_0000, gs, Attrs::USER_DATA).unwrap();
            m.map(&mut s, va + SIZE - gs, 0x9000_0000, gs, Attrs::USER_DATA).unwrap();
            // Шаг — запись существующей таблицы (обход от корня — до 4 чтений), проходов два
            // (проверка и запись), у снятия ещё обрезка (полная таблица на путь): работа — по
            // таблицам. По страницам было бы 2^34 / гранулу обходов.
            let tables = linked_tables(&m, &s);
            let bound = 2 * 4 * (tables * g.entries() + 64);
            s.reads.set(0);
            let mut seen = 0;
            assert_eq!(
                m.protect_pages(&mut s, va, SIZE, Attrs::USER_RODATA, |_| seen += 1),
                Ok(2)
            );
            assert_eq!(seen, 2);
            assert!(s.reads.get() < bound, "{} {va_bits}: protect — {} чтений", g.name(), s.reads.get());
            s.reads.set(0);
            let mut r = Retired::new();
            assert_eq!(m.unmap(&mut s, va, SIZE, &mut r), Ok(2));
            assert!(s.reads.get() < 2 * bound, "{} {va_bits}: unmap — {} чтений", g.name(), s.reads.get());
            s.release(&mut r);
            assert_eq!(linked_tables(&m, &s), 1, "{} {va_bits}: остался корень", g.name());
        }
    }

    /// Страницы в разных ветках и дырах между ними (для частей).
    fn scattered(m: &Mapper, s: &mut VecStore, va: u64) -> Vec<u64> {
        let g = m.granule;
        let gs = g.size();
        let mut pages = Vec::new();
        for k in 0..40u64 {
            // Плотные пробеги, дыры внутри таблицы последнего уровня и целые пустые ветки.
            let at = va + (k / 8) * 3 * g.level_size(2) + (k % 8) * 2 * gs;
            m.map(s, at, 0x8000_0000 + k * gs, gs, Attrs::USER_DATA).unwrap();
            pages.push(at);
        }
        pages
    }

    #[test]
    fn pruning_a_prefix_does_not_rescan_it_or_forget_earlier_pages() {
        for (g, bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, bits).unwrap();
            let (page, span) = (g.size(), g.level_size(2));
            let base = 4 * span;
            let tail = span / 2;
            let mut retired = Retired::new();
            m.map(&mut s, base, 0x4000_0000, tail, Attrs::USER_DATA).unwrap();
            let initial = s.tables.len();
            let mut from = page; // Самая первая страница принадлежит соседу.
            while from < tail {
                s.reads.set(0);
                let (next, count) = m.unmap_part(&mut s, base, tail, from, 32, &mut retired).unwrap();
                if next != tail {
                    assert_eq!(count, 32);
                    assert!(s.reads.get() <= 32 + 2 * g.levels(bits) as usize);
                }
                assert!(retired.is_empty());
                assert_eq!(s.tables.len(), initial);
                assert_eq!(m.translate(&s, base), Some((0x4000_0000, Attrs::USER_DATA)));
                from = next;
            }
            assert_eq!(m.unmap(&mut s, base, page, &mut retired), Ok(1));
            assert_eq!(s.release(&mut retired).len(), initial - 1);
        }
    }

    #[test]
    fn a_live_neighbour_in_the_last_table_does_not_keep_the_first_one() {
        for (g, bits) in CONFIGS {
            let (page, span) = (g.size(), g.level_size(2));
            for boundary in [4 * span, 0u64.wrapping_sub(span)] {
                let mut s = VecStore::new(g);
                let m = Mapper::new(&mut s, g, bits).unwrap();
                let base = boundary - 2 * page;
                let pa = 0x8000_0000;
                m.map(&mut s, base, pa, 4 * page, Attrs::USER_DATA).unwrap();
                let first = m.leaf_entry(&s, base).unwrap().0;
                let last = m.leaf_entry(&s, boundary).unwrap().0;
                assert_ne!(first, last);
                let mut retired = Retired::new();
                let result = m.unmap_part(&mut s, base, 4 * page, 0, 3, &mut retired);
                assert_eq!(result, Ok((3 * page, 3)));
                assert_eq!(s.release(&mut retired), [first]);
                let live = boundary + page;
                assert_eq!(m.translate(&s, live), Some((pa + 3 * page, Attrs::USER_DATA)));
                assert_eq!(m.unmap(&mut s, live, page, &mut retired), Ok(1));
                assert!(s.release(&mut retired).contains(&last));
                assert_eq!(s.tables.len(), 1);
            }
        }
    }

    /// У первой дыры есть служебный бит. Её нельзя ни отобразить
    /// при смене прав, ни переписать при снятии соседних страниц.
    #[test]
    fn leading_holes_keep_the_table_and_never_receive_a_write() {
        const INVALID: u64 = 1 << 55;
        for (g, bits) in CONFIGS {
            let (page, span) = (g.size(), g.level_size(2));
            for base in [4 * span, 0u64.wrapping_sub(span)] {
                let mut s = VecStore::new(g);
                let m = Mapper::new(&mut s, g, bits).unwrap();
                let pa = 0x8000_0000;
                for i in [9, 31, 32] {
                    m.map(&mut s, base + i * page, pa + i * page, page, Attrs::USER_DATA).unwrap();
                }
                let (table, slot, level, _) = m.leaf_entry(&s, base + 9 * page).unwrap();
                assert_eq!((slot, level), (9, 3));
                s.write(table, 0, INVALID);
                s.reads.set(0);
                let mut seen = Vec::new();
                let part = m.protect_part(&mut s, base, span, 0, 32, Attrs::USER_RODATA, |p| seen.push(p));
                assert_eq!(part, Ok((32 * page, 2)));
                assert_eq!(s.reads.get(), 2 * g.levels(bits) as usize + 31);
                assert_eq!(seen, [pa + 9 * page, pa + 31 * page]);
                assert_eq!(s.read(table, 0), INVALID);
                assert_eq!(m.translate(&s, base), None);
                let mut retired = Retired::new();
                assert_eq!(m.unmap_part(&mut s, base, span, 0, 32, &mut retired), Ok((32 * page, 2)));
                assert!(retired.is_empty());
                assert_eq!(s.read(table, 0), INVALID);
                assert_eq!(m.translate(&s, base + 32 * page), Some((pa + 32 * page, Attrs::USER_DATA)));
                assert_eq!(m.unmap(&mut s, base + 32 * page, page, &mut retired), Ok(1));
                assert!(retired.is_empty(), "в таблице остался служебный бит");
                s.write(table, 0, 0);
                assert_eq!(m.unmap(&mut s, base, page, &mut retired), Ok(0));
                assert_eq!(s.release(&mut retired).len(), g.levels(bits) as usize - 1);
            }
        }
    }

    /// Окно вокруг границы L3, с дырой внутри. Проверяем эффекты
    /// относительно исходной карты каждого адреса, в том числе у TTBR1.
    #[test]
    fn ranges_in_two_tables_change_only_valid_entries_in_order() {
        for (g, bits) in CONFIGS {
            let page = g.size();
            let span = g.level_size(2);
            for base in [4 * span, 0u64.wrapping_sub(span)] {
                let mut s = VecStore::new(g);
                let m = Mapper::new(&mut s, g, bits).unwrap();
                let va = base - 40 * page;
                let pa = 0x8000_0000;
                for i in 0..80 {
                    if !matches!(i, 35 | 40 | 44 | 67) {
                        m.map(&mut s, va.wrapping_add(i * page), pa + i * page, page, Attrs::USER_DATA).unwrap();
                    }
                }
                let before: Vec<_> = (0..80).map(|i| m.translate(&s, va.wrapping_add(i * page))).collect();
                let mut seen = Vec::new();
                s.reads.set(0);
                let part = m.protect_part(&mut s, va, 80 * page, 0, 32, Attrs::USER_RODATA, |p| seen.push(p));
                assert_eq!(part, Ok((32 * page, 32)));
                assert_eq!(s.reads.get(), 2 * g.levels(bits) as usize + 31);
                let part = m.protect_part(&mut s, va, 80 * page, 32 * page, 32,
                                          Attrs::USER_RODATA, |p| seen.push(p));
                assert_eq!(part, Ok((64 * page, 29)));
                assert_eq!(seen, before[..64].iter().flatten().map(|(p, _)| *p).collect::<Vec<_>>());
                let mut retired = Retired::new();
                let part = m.unmap_part(&mut s, va, 80 * page, 25 * page, 33, &mut retired);
                assert_eq!(part, Ok((58 * page, 30)));
                assert!(retired.is_empty());
                for (i, &entry) in before.iter().enumerate() {
                    let want = if (25..58).contains(&i) { None }
                        else if i < 64 { entry.map(|(p, _)| (p, Attrs::USER_RODATA)) }
                        else { entry };
                    assert_eq!(m.translate(&s, va.wrapping_add(i as u64 * page)), want, "страница {i}");
                }
            }
        }
    }

    /// Сравнить с обходом по одной записи, включая отказ до первой записи.
    #[test]
    fn page_validation_keeps_exact_budget_and_stops_before_blocks() {
        for (g, bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, bits).unwrap();
            let unit = g.size();
            let span = g.level_size(2);
            let va = 4 * span;
            let pa = 0x4000_0000;
            // Два края таблицы, в середине пропуски. За ней целая
            // пустая ветка, в следующей таблице страница перед блоком.
            m.map(&mut s, va, pa, 32 * unit, Attrs::USER_DATA).unwrap();
            for i in [span - unit, 2 * span, 3 * span - unit] {
                m.map(&mut s, va + i, pa + i, unit, Attrs::USER_DATA).unwrap();
            }
            m.map(&mut s, va + 3 * span, pa, span, Attrs::DATA).unwrap();
            let size = 4 * span;
            s.reads.set(0);
            assert_eq!(m.check_pages(&s, va, size, 0, 32), Ok(32 * unit));
            assert_eq!(s.reads.get(), g.levels(bits) as usize);
            for start in [0, unit, 32 * unit, span - unit, span, span + unit,
                          2 * span, 3 * span - unit, 3 * span, size] {
                for budget in [0, 1, 2, 31, 32, g.entries(), 2 * g.entries() + 1, usize::MAX] {
                    let mut expected = Ok(start);
                    for _ in 0..budget {
                        let Ok(off) = expected else { break };
                        if off >= size { break; }
                        let step = m.step(&s, va, size, off);
                        expected = if step.entry.is_some_and(|(_, _, l, _)| l != 3) {
                            Err(MapError::WouldSplit)
                        } else { Ok(step.next) };
                    }
                    assert_eq!(m.check_pages(&s, va, size, start, budget), expected,
                        "{g:?}/{bits}, начало {start:#x}, бюджет {budget}");
                }
            }
            let old = s.tables.clone();
            let mut retired = Retired::new();
            assert_eq!(m.unmap_part(&mut s, va, size, 3 * span - unit, 2, &mut retired),
                       Err(MapError::WouldSplit));
            assert!(retired.is_empty());
            assert_eq!(s.tables, old);
        }
    }

    /// Снятие частями (AUD-03): каждая часть — не больше `budget` шагов (страница или
    /// перешагнутая дыра) и ограниченной работы, позиция возобновляет обход, итог — тот же,
    /// что у снятия целиком: страницы сняты, опустевшие таблицы вынуты (корень — нет).
    #[test]
    fn unmap_part_resumes_within_budget() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let va = 4 * g.level_size(2);
            let pages = scattered(&m, &mut s, va);
            let size = 16 * g.level_size(2);
            let built = linked_tables(&m, &s);
            let (mut from, mut cleared, mut parts) = (0u64, 0usize, 0);
            let mut r = Retired::new();
            while from < size {
                s.reads.set(0);
                let (next, n) = m.unmap_part(&mut s, va, size, from, 8, &mut r).unwrap();
                assert!(next > from && next <= size, "{}: часть продвинулась", g.name());
                assert!(n <= 8);
                // Два прохода по 8 шагов и обрезка: не больше 8 таблиц на 4 уровня.
                assert!(
                    s.reads.get() <= 2 * 8 * 4 + 8 * 4 * g.entries(),
                    "{} {va_bits}: часть — {} чтений",
                    g.name(),
                    s.reads.get()
                );
                cleared += n;
                from = next;
                parts += 1;
            }
            assert!(parts > 5, "частей было несколько");
            assert_eq!(cleared, pages.len());
            assert!(pages.iter().all(|&p| m.translate(&s, p).is_none()));
            assert_eq!(r.len(), built - 1, "{} {va_bits}: все таблицы, кроме корня", g.name());
            s.release(&mut r);
            assert_eq!(linked_tables(&m, &s), 1);
            assert_eq!(
                m.unmap_part(&mut s, va, size, size, 8, &mut r),
                Ok((size, 0)),
                "конец — пустая часть"
            );
            assert_eq!(
                m.unmap_part(&mut s, va, size, g.size() / 2, 8, &mut r),
                Err(MapError::Misaligned)
            );
        }
    }

    /// Смена прав частями: блок в части — отказ без изменений в ней; иначе права всех страниц
    /// сменены, дыры остались дырами, `each` — по разу на страницу.
    #[test]
    fn protect_part_resumes_within_budget() {
        for (g, va_bits) in CONFIGS {
            let mut s = VecStore::new(g);
            let m = Mapper::new(&mut s, g, va_bits).unwrap();
            let va = 4 * g.level_size(2);
            let pages = scattered(&m, &mut s, va);
            let size = 16 * g.level_size(2);
            let (mut from, mut seen, mut changed) = (0u64, Vec::new(), 0);
            while from < size {
                let (next, n) = m
                    .protect_part(&mut s, va, size, from, 8, Attrs::USER_RODATA, |pa| seen.push(pa))
                    .unwrap();
                assert!(next > from && n <= 8);
                changed += n;
                from = next;
            }
            assert_eq!((changed, seen.len()), (pages.len(), pages.len()));
            assert!(pages.iter().all(|&p| m.translate(&s, p).unwrap().1 == Attrs::USER_RODATA));
            assert!(m.translate(&s, va + g.size()).is_none(), "дыра осталась дырой");
        }
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        m.map(&mut s, 0x3fff_f000, 0x8000_0000, 0x1000, Attrs::USER_DATA).unwrap();
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA).unwrap();
        let mut seen = 0;
        assert_eq!(
            m.protect_part(&mut s, 0x3fff_f000, 0x2000, 0, 8, Attrs::USER_RODATA, |_| seen += 1),
            Err(MapError::WouldSplit)
        );
        assert_eq!((seen, m.translate(&s, 0x3fff_f000).unwrap().1), (0, Attrs::USER_DATA));
    }

    #[test]
    fn gigabyte_block_with_4k() {
        let mut s = VecStore::new(Granule::K4);
        let m = Mapper::new(&mut s, Granule::K4, 48).unwrap();
        m.map(&mut s, LINEAR, 0x4000_0000, 1 << 30, Attrs::DATA)
            .unwrap();
        assert_eq!(s.tables.len(), 2, "корень + L1, в L1 — блок 1 ГиБ");
    }

    #[test]
    fn image_pages_and_protect() {
        let g = Granule::K16;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 47).unwrap();
        m.map(&mut s, IMAGE, 0x4020_0000, 0x3_0000, Attrs::TEXT)
            .unwrap();
        m.map(&mut s, IMAGE + 0x3_0000, 0x4023_0000, 0x1_0000, Attrs::DATA)
            .unwrap();
        assert_eq!(
            m.translate(&s, IMAGE + 0x3_0010).unwrap(),
            (0x4023_0010, Attrs::DATA)
        );
        m.protect(&mut s, IMAGE + 0x3_0000, 0x1_0000, Attrs::RODATA)
            .unwrap();
        assert_eq!(m.translate(&s, IMAGE + 0x3_8000).unwrap().1, Attrs::RODATA);
        assert_eq!(m.translate(&s, IMAGE).unwrap().1, Attrs::TEXT);
        assert_eq!(
            m.protect(&mut s, IMAGE + 0x10_0000, 0x4000, Attrs::RODATA),
            Err(MapError::NotMapped)
        );
    }

    #[test]
    fn errors() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        assert_eq!(
            m.map(&mut s, IMAGE + 1, 0, 0x1000, Attrs::DATA),
            Err(MapError::Misaligned)
        );
        m.map(&mut s, IMAGE, 0x4000_0000, 0x20_0000, Attrs::DATA)
            .unwrap();
        assert_eq!(
            m.map(&mut s, IMAGE + 0x1000, 0x5000_0000, 0x1000, Attrs::DATA),
            Err(MapError::Overlap)
        );
        assert_eq!(
            m.protect(&mut s, IMAGE, 0x1000, Attrs::RODATA),
            Err(MapError::WouldSplit)
        );
        let mut tight = VecStore::new(g);
        tight.limit = 2;
        let m = Mapper::new(&mut tight, g, 48).unwrap();
        assert_eq!(
            m.map(&mut tight, IMAGE, 0x4000_0000, 0x1000, Attrs::DATA),
            Err(MapError::NoTables)
        );
    }

    #[test]
    fn identity_low_half() {
        let g = Granule::K4;
        let mut s = VecStore::new(g);
        let m = Mapper::new(&mut s, g, 48).unwrap();
        m.map(&mut s, 0x4020_0000, 0x4020_0000, 0x6_0000, Attrs::TEXT)
            .unwrap();
        m.map(&mut s, 0x0900_0000, 0x0900_0000, 0x1000, Attrs::DEVICE)
            .unwrap();
        assert_eq!(m.translate(&s, 0x4020_1234).unwrap().0, 0x4020_1234);
        assert_eq!(
            m.translate(&s, 0x0900_0018).unwrap(),
            (0x0900_0018, Attrs::DEVICE)
        );
    }
}
