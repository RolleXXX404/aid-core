// SPDX-License-Identifier: Apache-2.0
//! Индекс страниц объекта памяти (раздел 7.3, ADR 057): радикс-дерево кадров вместо одного
//! кадра адресов. Узел — кадр из `E = 2^shift` слов (гранула / 8); в листе — записи страниц,
//! во внутреннем узле — адреса дочерних. Дерево полное: узлы для всех `pages` страниц
//! выделяются сразу (их стоимость списывается вместе с объектом — `nodes_for`), поэтому чтение
//! и запись записи памяти не выделяют и не отказывают. Смысл записей решает владелец (ядро);
//! дерево только хранит слова, ноль — пустая запись.
//!
//! Обход — без рекурсии: явный стек глубиной не больше `MAX_DEPTH`.

/// Уровней не больше: при 4K — 2^36 страниц, при 16K — 2^44.
pub const MAX_DEPTH: u32 = 4;

/// Память узлов: обнулённый узел, освобождение, слова.
pub trait NodeStore {
    fn alloc_node(&mut self) -> Option<u64>;
    fn free_node(&mut self, node: u64);
    fn read(&self, node: u64, index: usize) -> u64;
    fn write(&mut self, node: u64, index: usize, value: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageTree {
    root: u64,
    /// Уровней: 1 — корень и есть лист.
    depth: u32,
    pages: u64,
    /// log2 записей в узле.
    shift: u32,
}

/// Кадр стека обхода.
#[derive(Clone, Copy, Default)]
struct Frame {
    node: u64,
    /// Уровень узла: 0 — лист.
    level: u32,
    /// Первая страница, которую покрывает узел.
    base: u64,
    /// Следующая запись узла.
    next: usize,
    /// Узел уходит целиком (после обхода — освободить и обнулить запись родителя).
    whole: bool,
}

impl PageTree {
    /// Уровней для `pages` страниц; `None` — ноль страниц или больше, чем вмещает `MAX_DEPTH`.
    pub fn depth_for(pages: u64, shift: u32) -> Option<u32> {
        if pages == 0 || shift == 0 || shift * MAX_DEPTH >= 64 {
            return None;
        }
        (1..=MAX_DEPTH).find(|&d| pages <= 1u64 << (shift * d))
    }

    /// Узлов в полном дереве на `pages` страниц: на уровне `l` (листья — 1) — ⌈pages / E^l⌉.
    pub fn nodes_for(pages: u64, shift: u32) -> Option<u64> {
        let depth = Self::depth_for(pages, shift)?;
        Some(
            (1..=depth)
                .map(|l| pages.div_ceil(1u64 << (shift * l)))
                .sum(),
        )
    }

    /// Новое дерево на `pages` страниц, все узлы выделены и обнулены. Памяти не хватило —
    /// выделенное возвращается, `None`.
    pub fn new<S: NodeStore>(store: &mut S, pages: u64, shift: u32) -> Option<PageTree> {
        let depth = Self::depth_for(pages, shift)?;
        let root = store.alloc_node()?;
        let tree = PageTree {
            root,
            depth,
            pages: 0,
            shift,
        };
        let mut t = tree;
        if !t.fill(store, pages) {
            t.trim(store, 0, |_| {});
            store.free_node(t.root);
            return None;
        }
        t.pages = pages;
        Some(t)
    }

    pub const fn pages(&self) -> u64 {
        self.pages
    }

    pub const fn root(&self) -> u64 {
        self.root
    }

    pub const fn depth(&self) -> u32 {
        self.depth
    }

    const fn mask(&self) -> u64 {
        (1u64 << self.shift) - 1
    }

    /// Лист и ячейка в нём для страницы `index` (внутри `pages`).
    fn leaf<S: NodeStore>(&self, store: &S, index: u64) -> Option<(u64, usize)> {
        if index >= self.pages {
            return None;
        }
        let mut node = self.root;
        for level in (1..self.depth).rev() {
            node = store.read(node, ((index >> (self.shift * level)) & self.mask()) as usize);
            if node == 0 {
                return None;
            }
        }
        Some((node, (index & self.mask()) as usize))
    }

    /// Запись страницы `index`; вне объекта — `None`.
    pub fn get<S: NodeStore>(&self, store: &S, index: u64) -> Option<u64> {
        let (node, i) = self.leaf(store, index)?;
        Some(store.read(node, i))
    }

    /// Записать `value` для страницы `index`; вне объекта — `false`.
    pub fn set<S: NodeStore>(&self, store: &mut S, index: u64, value: u64) -> bool {
        match self.leaf(store, index) {
            Some((node, i)) => {
                store.write(node, i, value);
                true
            }
            None => false,
        }
    }

    /// Пройти записи `[start, end)` (обрезается по объекту): `f(индекс, запись)` даёт новую.
    pub fn update<S: NodeStore>(
        &self,
        store: &mut S,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64, u64) -> u64,
    ) {
        let end = end.min(self.pages);
        let mut index = start;
        while index < end {
            let Some((node, first)) = self.leaf(store, index) else {
                return;
            };
            let in_leaf = ((self.mask() + 1) - first as u64).min(end - index);
            for k in 0..in_leaf as usize {
                let old = store.read(node, first + k);
                let new = f(index + k as u64, old);
                if new != old {
                    store.write(node, first + k, new);
                }
            }
            index += in_leaf;
        }
    }

    /// Достроить узлы для страниц `[0, pages)` (их глубина уже достаточна). `false` — память
    /// кончилась; выделенное остаётся в дереве (его уберёт `trim`).
    fn fill<S: NodeStore>(&mut self, store: &mut S, pages: u64) -> bool {
        let leaves = pages.div_ceil(self.mask() + 1);
        for leaf in 0..leaves {
            let index = leaf << self.shift;
            let mut node = self.root;
            for level in (1..self.depth).rev() {
                let i = ((index >> (self.shift * level)) & self.mask()) as usize;
                let mut child = store.read(node, i);
                if child == 0 {
                    let Some(c) = store.alloc_node() else {
                        return false;
                    };
                    store.write(node, i, c);
                    child = c;
                }
                node = child;
            }
        }
        true
    }

    /// Оставить узлы, нужные страницам `[0, keep)`: записи страниц `≥ keep` — в `gone`
    /// (ненулевые) и обнуляются, узлы целиком за `keep` освобождаются. Корень не трогается.
    fn trim<S: NodeStore>(&mut self, store: &mut S, keep: u64, mut gone: impl FnMut(u64)) {
        let entries = (self.mask() + 1) as usize;
        let mut stack = [Frame::default(); MAX_DEPTH as usize];
        stack[0] = Frame {
            node: self.root,
            level: self.depth - 1,
            base: 0,
            next: 0,
            whole: false,
        };
        let mut top = 1usize;
        while top > 0 {
            let f = stack[top - 1];
            if f.level == 0 {
                for s in 0..entries {
                    if f.base + s as u64 >= keep {
                        let v = store.read(f.node, s);
                        if v != 0 {
                            gone(v);
                            store.write(f.node, s, 0);
                        }
                    }
                }
                top -= 1;
                self.finish(store, &stack[..top], f);
                continue;
            }
            if f.next == entries {
                top -= 1;
                self.finish(store, &stack[..top], f);
                continue;
            }
            let i = f.next;
            stack[top - 1].next += 1;
            let child = store.read(f.node, i);
            let span = 1u64 << (self.shift * f.level);
            let base = f.base + i as u64 * span;
            if child == 0 || base.saturating_add(span) <= keep {
                continue;
            }
            stack[top] = Frame {
                node: child,
                level: f.level - 1,
                base,
                next: 0,
                whole: base >= keep,
            };
            top += 1;
        }
    }

    /// Узел `f` обойдён: целиком ушедший — освободить, запись родителя (вершина `parents`) —
    /// обнулить.
    fn finish<S: NodeStore>(&self, store: &mut S, parents: &[Frame], f: Frame) {
        if !f.whole {
            return;
        }
        if let Some(p) = parents.last() {
            // Родитель уже сдвинул `next` за эту запись.
            store.write(p.node, p.next - 1, 0);
        }
        store.free_node(f.node);
    }

    /// Опустить лишние уровни: пока страниц вмещает меньшая глубина, корнем становится его
    /// запись 0 (остальные уже пусты — `trim`).
    fn lower<S: NodeStore>(&mut self, store: &mut S, pages: u64) {
        let want = Self::depth_for(pages, self.shift).unwrap_or(1);
        while self.depth > want {
            let child = store.read(self.root, 0);
            store.free_node(self.root);
            self.root = child;
            self.depth -= 1;
        }
    }

    /// Сменить размер. Уменьшение не отказывает: записи страниц за новым концом — в `gone`
    /// (ненулевые), их узлы освобождаются. Увеличение выделяет узлы; не хватило памяти —
    /// `false`, дерево прежнее (выделенное возвращено).
    pub fn resize<S: NodeStore>(
        &mut self,
        store: &mut S,
        pages: u64,
        gone: impl FnMut(u64),
    ) -> bool {
        let Some(depth) = Self::depth_for(pages, self.shift) else {
            return false;
        };
        if pages <= self.pages {
            self.trim(store, pages, gone);
            self.lower(store, pages);
            self.pages = pages;
            return true;
        }
        let old = self.pages;
        while self.depth < depth {
            let Some(top) = store.alloc_node() else {
                self.lower(store, old);
                return false;
            };
            store.write(top, 0, self.root);
            self.root = top;
            self.depth += 1;
        }
        if !self.fill(store, pages) {
            self.trim(store, old, |_| {});
            self.lower(store, old);
            return false;
        }
        self.pages = pages;
        true
    }

    /// Разобрать дерево: ненулевые записи — в `gone`, все узлы — в хранилище.
    pub fn destroy<S: NodeStore>(mut self, store: &mut S, gone: impl FnMut(u64)) {
        self.trim(store, 0, gone);
        store.free_node(self.root);
    }

    /// Узлов в дереве сейчас (для сверок и тестов).
    pub fn count_nodes<S: NodeStore>(&self, store: &S) -> u64 {
        self.count_subtree(store, self.root, self.depth - 1)
    }

    /// Узлов в поддереве `node` уровня `level` (обход без рекурсии).
    fn count_subtree<S: NodeStore>(&self, store: &S, node: u64, level: u32) -> u64 {
        let entries = (self.mask() + 1) as usize;
        let mut stack = [Frame::default(); MAX_DEPTH as usize];
        stack[0] = Frame {
            node,
            level,
            ..Frame::default()
        };
        let (mut top, mut count) = (1usize, 0u64);
        while top > 0 {
            let f = stack[top - 1];
            if f.next == 0 {
                count += 1;
            }
            if f.level == 0 || f.next == entries {
                top -= 1;
                continue;
            }
            stack[top - 1].next += 1;
            let c = store.read(f.node, f.next);
            if c != 0 {
                stack[top] = Frame {
                    node: c,
                    level: f.level - 1,
                    ..Frame::default()
                };
                top += 1;
            }
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// Узлы — векторы в куче; адрес — номер узла × 0x1000 + 0x1000 (не ноль). Освобождённый
    /// узел трогать нельзя — паника.
    struct Heap {
        nodes: BTreeMap<u64, Vec<u64>>,
        entries: usize,
        next: u64,
        /// Сколько ещё выделений удастся (None — сколько угодно).
        budget: Option<u64>,
        freed: BTreeSet<u64>,
    }

    impl Heap {
        fn new(shift: u32) -> Heap {
            Heap {
                nodes: BTreeMap::new(),
                entries: 1 << shift,
                next: 0x1000,
                budget: None,
                freed: BTreeSet::new(),
            }
        }
    }

    impl NodeStore for Heap {
        fn alloc_node(&mut self) -> Option<u64> {
            if let Some(b) = &mut self.budget {
                if *b == 0 {
                    return None;
                }
                *b -= 1;
            }
            let a = self.next;
            self.next += 0x1000;
            self.nodes.insert(a, vec![0; self.entries]);
            Some(a)
        }

        fn free_node(&mut self, node: u64) {
            assert!(self.nodes.remove(&node).is_some(), "освобождение чужого узла {node:#x}");
            self.freed.insert(node);
        }

        fn read(&self, node: u64, index: usize) -> u64 {
            assert!(!self.freed.contains(&node), "чтение освобождённого узла");
            self.nodes[&node][index]
        }

        fn write(&mut self, node: u64, index: usize, value: u64) {
            self.nodes.get_mut(&node).expect("запись в чужой узел")[index] = value;
        }
    }

    /// Маленький узел (8 записей): глубина растёт быстро.
    const S: u32 = 3;

    #[test]
    fn depth_and_node_counts() {
        assert_eq!(PageTree::depth_for(0, S), None);
        assert_eq!(PageTree::depth_for(1, S), Some(1));
        assert_eq!(PageTree::depth_for(8, S), Some(1));
        assert_eq!(PageTree::depth_for(9, S), Some(2));
        assert_eq!(PageTree::depth_for(64, S), Some(2));
        assert_eq!(PageTree::depth_for(65, S), Some(3));
        assert_eq!(PageTree::depth_for(4096, S), Some(4));
        assert_eq!(PageTree::depth_for(4097, S), None, "больше MAX_DEPTH уровней");
        assert_eq!(PageTree::nodes_for(8, S), Some(1));
        assert_eq!(PageTree::nodes_for(9, S), Some(2 + 1));
        assert_eq!(PageTree::nodes_for(65, S), Some(9 + 2 + 1));
        // 4K: 512 записей; 1 ГиБ — 262144 страницы — 512 листьев и корень.
        assert_eq!(PageTree::nodes_for(262_144, 9), Some(513));
        assert_eq!(PageTree::depth_for(1 << 36, 9), Some(4));
        assert_eq!(PageTree::depth_for((1 << 36) + 1, 9), None);
        assert_eq!(PageTree::depth_for(1, 16), None, "узел шире 2^15 не бывает");
    }

    #[test]
    fn full_tree_has_exactly_counted_nodes() {
        for pages in [1u64, 7, 8, 9, 63, 64, 65, 100, 511, 512, 513, 4096] {
            let mut h = Heap::new(S);
            let t = PageTree::new(&mut h, pages, S).unwrap();
            let want = PageTree::nodes_for(pages, S).unwrap();
            assert_eq!(h.nodes.len() as u64, want, "{pages} страниц");
            assert_eq!(t.count_nodes(&h), want);
            t.destroy(&mut h, |_| {});
            assert!(h.nodes.is_empty(), "{pages}: разбор вернул все узлы");
        }
    }

    #[test]
    fn get_set_and_bounds() {
        let mut h = Heap::new(S);
        let t = PageTree::new(&mut h, 100, S).unwrap();
        for i in 0..100 {
            assert_eq!(t.get(&h, i), Some(0));
            assert!(t.set(&mut h, i, 0x10_0000 + i));
        }
        assert_eq!(t.get(&h, 100), None);
        assert!(!t.set(&mut h, 100, 1));
        for i in 0..100 {
            assert_eq!(t.get(&h, i), Some(0x10_0000 + i), "страница {i}");
        }
        let mut seen = Vec::new();
        t.destroy(&mut h, |v| seen.push(v));
        seen.sort();
        assert_eq!(seen, (0..100).map(|i| 0x10_0000 + i).collect::<Vec<_>>());
    }

    #[test]
    fn update_range_clips_and_replaces() {
        let mut h = Heap::new(S);
        let t = PageTree::new(&mut h, 30, S).unwrap();
        let mut visited = Vec::new();
        t.update(&mut h, 5, 40, |i, v| {
            visited.push(i);
            v + i
        });
        assert_eq!(visited, (5..30).collect::<Vec<_>>(), "обрезано по объекту");
        assert_eq!(t.get(&h, 4), Some(0));
        assert_eq!(t.get(&h, 29), Some(29));
        t.update(&mut h, 10, 10, |_, _| panic!("пустой диапазон"));
    }

    #[test]
    fn new_out_of_memory_returns_everything() {
        for budget in 0..12 {
            let mut h = Heap::new(S);
            h.budget = Some(budget);
            match PageTree::new(&mut h, 65, S) {
                Some(_) => assert!(budget >= 12),
                None => assert!(h.nodes.is_empty(), "бюджет {budget}: выделенное возвращено"),
            }
        }
    }

    #[test]
    fn grow_and_shrink_keep_tree_exact() {
        let mut h = Heap::new(S);
        let mut t = PageTree::new(&mut h, 5, S).unwrap();
        for i in 0..5 {
            t.set(&mut h, i, 0x100 + i);
        }
        assert!(t.resize(&mut h, 600, |_| panic!("рост ничего не отдаёт")));
        assert_eq!(t.depth(), 4);
        assert_eq!(h.nodes.len() as u64, PageTree::nodes_for(600, S).unwrap());
        for i in 0..5 {
            assert_eq!(t.get(&h, i), Some(0x100 + i), "данные пережили рост глубины");
        }
        t.set(&mut h, 599, 0x999);
        t.set(&mut h, 70, 0x70);
        t.set(&mut h, 65, 0x65);
        let mut gone = Vec::new();
        assert!(t.resize(&mut h, 66, |v| gone.push(v)));
        gone.sort();
        assert_eq!(gone, vec![0x70, 0x999], "ушло всё за новым концом");
        assert_eq!(t.depth(), 3);
        assert_eq!(h.nodes.len() as u64, PageTree::nodes_for(66, S).unwrap());
        assert_eq!(t.get(&h, 66), None);
        let mut gone = Vec::new();
        assert!(t.resize(&mut h, 3, |v| gone.push(v)));
        gone.sort();
        assert_eq!(gone, vec![0x65, 0x103, 0x104]);
        assert_eq!((t.depth(), h.nodes.len()), (1, 1));
        assert_eq!(t.get(&h, 2), Some(0x102));
        assert!(!t.resize(&mut h, 0, |_| {}), "нулевой размер — отказ");
        assert!(!t.resize(&mut h, 5000, |_| {}), "глубже MAX_DEPTH — отказ");
        assert_eq!(t.pages(), 3);
    }

    #[test]
    fn failed_grow_leaves_tree_unchanged() {
        for budget in 0..20 {
            let mut h = Heap::new(S);
            let mut t = PageTree::new(&mut h, 10, S).unwrap();
            t.set(&mut h, 9, 0x99);
            let before = h.nodes.len();
            h.budget = Some(budget);
            let ok = t.resize(&mut h, 300, |_| {});
            if ok {
                assert_eq!(h.nodes.len() as u64, PageTree::nodes_for(300, S).unwrap());
            } else {
                assert_eq!(h.nodes.len(), before, "бюджет {budget}: возвращено всё выделенное");
                assert_eq!((t.pages(), t.depth()), (10, 2));
                assert_eq!(t.get(&h, 9), Some(0x99));
                assert_eq!(t.count_nodes(&h), before as u64);
            }
        }
    }

    /// Модель: случайные записи и смены размера; после каждой — узлов ровно `nodes_for`,
    /// записи совпадают с моделью, ушедшие — те, что были за новым концом.
    #[test]
    fn model_random_ops() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for shift in [2u32, 3] {
            let mut h = Heap::new(shift);
            let max = 1u64 << (shift * MAX_DEPTH);
            let mut t = PageTree::new(&mut h, 1, shift).unwrap();
            let mut model: BTreeMap<u64, u64> = BTreeMap::new();
            for step in 0..3000u64 {
                match next() % 4 {
                    0 | 1 => {
                        let i = next() % t.pages();
                        let v = 0x1000 + step;
                        assert!(t.set(&mut h, i, v));
                        model.insert(i, v);
                    }
                    2 => {
                        let n = 1 + next() % max;
                        let mut gone = Vec::new();
                        assert!(t.resize(&mut h, n, |v| gone.push(v)));
                        let mut want: Vec<u64> = model.range(n..).map(|(_, &v)| v).collect();
                        model.retain(|&i, _| i < n);
                        gone.sort();
                        want.sort();
                        assert_eq!(gone, want);
                    }
                    _ => {
                        let a = next() % t.pages();
                        let b = a + next() % 40;
                        t.update(&mut h, a, b, |_, _| 0);
                        model.retain(|&i, _| i < a || i >= b);
                    }
                }
                assert_eq!(
                    h.nodes.len() as u64,
                    PageTree::nodes_for(t.pages(), shift).unwrap(),
                    "шаг {step}"
                );
                for (&i, &v) in &model {
                    assert_eq!(t.get(&h, i), Some(v));
                }
            }
            t.destroy(&mut h, |_| {});
            assert!(h.nodes.is_empty());
        }
    }
}
