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
        for level in g.start_level(self.va_bits)..=3 {
            let idx = g.index(va, level, self.va_bits);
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
        mut each: impl FnMut(u64),
    ) -> Result<usize, MapError> {
        let g = self.granule.size();
        if !va.is_multiple_of(g) || !size.is_multiple_of(g) {
            return Err(MapError::Misaligned);
        }
        let mut off = 0;
        while off < size {
            if let Some((_, _, level, _)) = self.leaf_entry(store, va.wrapping_add(off))
                && level != 3
            {
                return Err(MapError::WouldSplit);
            }
            off += g;
        }
        let mut changed = 0;
        off = 0;
        while off < size {
            if let Some((table, idx, _, d)) = self.leaf_entry(store, va.wrapping_add(off)) {
                let pa = pte::output_address(d, self.granule);
                each(pa);
                store.write(table, idx, pte::leaf(pa, attrs, true));
                changed += 1;
            }
            off += g;
        }
        Ok(changed)
    }
}

impl Mapper {
    /// Снять отображение страниц `[va, va + size)`: отображённые страницы стираются,
    /// неотображённые пропускаются (ленивые регионы). Блок, задетый частично, —
    /// `WouldSplit`. Возвращает число снятых страниц; TLB сбрасывает вызывающий.
    pub fn unmap<S: TableStore>(
        &self,
        store: &mut S,
        va: u64,
        size: u64,
    ) -> Result<usize, MapError> {
        let g = self.granule.size();
        if !va.is_multiple_of(g) || !size.is_multiple_of(g) {
            return Err(MapError::Misaligned);
        }
        let mut cleared = 0;
        let mut off = 0;
        while off < size {
            let v = va.wrapping_add(off);
            if let Some((table, idx, level, _)) = self.leaf_entry(store, v) {
                if level != 3 {
                    return Err(MapError::WouldSplit);
                }
                store.write(table, idx, 0);
                cleared += 1;
            }
            off += g;
        }
        Ok(cleared)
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

    /// Таблицы в векторах; «физические» адреса — с 0x7000_0000.
    pub struct VecStore {
        pub granule: Granule,
        pub tables: HashMap<u64, Vec<u64>>,
        next: u64,
        pub limit: usize,
    }

    impl VecStore {
        pub fn new(granule: Granule) -> VecStore {
            VecStore {
                granule,
                tables: HashMap::new(),
                next: 0x7000_0000,
                limit: usize::MAX,
            }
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
            Some(pa)
        }
        fn read(&self, table: u64, index: usize) -> u64 {
            self.tables[&table][index]
        }
        fn write(&mut self, table: u64, index: usize, value: u64) {
            self.tables.get_mut(&table).expect("таблица")[index] = value;
        }
    }

    const LINEAR: u64 = 0xffff_8000_0000_0000;
    const IMAGE: u64 = 0xffff_c000_0000_0000;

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
        // Снять две средние страницы и одну неотображённую за концом.
        assert_eq!(m.unmap(&mut s, 0x40_1000, 2 * 4096), Ok(2));
        assert!(m.translate(&s, 0x40_0000).is_some());
        assert!(m.translate(&s, 0x40_1000).is_none());
        assert!(m.translate(&s, 0x40_2000).is_none());
        assert!(m.translate(&s, 0x40_3000).is_some());
        assert_eq!(
            m.unmap(&mut s, 0x40_3000, 2 * 4096),
            Ok(1),
            "пустая страница пропущена"
        );
        assert_eq!(m.unmap(&mut s, 0x40_0800, 4096), Err(MapError::Misaligned));
        m.map(&mut s, 0x4000_0000, 0x4000_0000, 2 << 20, Attrs::DATA)
            .unwrap();
        assert_eq!(
            m.unmap(&mut s, 0x4000_0000, 4096),
            Err(MapError::WouldSplit)
        );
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
