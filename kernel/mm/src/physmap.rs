// SPDX-License-Identifier: Apache-2.0
//! Физическая память: множества диапазонов без выделения памяти (раздел 7.1).

pub const MAX_RANGES: usize = 128;

/// Вверх до границы `a` (степень двойки). У самого верха адресного пространства
/// насыщается последней границей: адреса из DT недоверенные, паники быть не должно.
pub const fn align_up(v: u64, a: u64) -> u64 {
    match v.checked_add(a - 1) {
        Some(x) => x & !(a - 1),
        None => !(a - 1),
    }
}

/// Вверх до границы `a`; `None` — граница за пределами u64.
pub const fn checked_align_up(v: u64, a: u64) -> Option<u64> {
    match v.checked_add(a - 1) {
        Some(x) => Some(x & !(a - 1)),
        None => None,
    }
}

pub const fn align_down(v: u64, a: u64) -> u64 {
    v & !(a - 1)
}

/// Полуинтервал `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

impl Range {
    pub const EMPTY: Range = Range { start: 0, end: 0 };

    pub fn new(start: u64, size: u64) -> Option<Range> {
        Some(Range {
            start,
            end: start.checked_add(size)?,
        })
    }

    pub const fn size(self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(self) -> bool {
        self.end <= self.start
    }

    /// Сжать до границ `align` (для свободной памяти).
    pub const fn align_inward(self, align: u64) -> Range {
        Range {
            start: align_up(self.start, align),
            end: align_down(self.end, align),
        }
    }

    /// Расширить до границ `align` (для резервов).
    pub const fn align_outward(self, align: u64) -> Range {
        Range {
            start: align_down(self.start, align),
            end: align_up(self.end, align),
        }
    }
}

/// Переполнение фиксированной ёмкости.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// Упорядоченное множество непересекающихся диапазонов; соседние сливаются.
#[derive(Clone)]
pub struct RangeSet {
    items: [Range; MAX_RANGES],
    len: usize,
}

impl Default for RangeSet {
    fn default() -> RangeSet {
        RangeSet::new()
    }
}

impl RangeSet {
    pub const fn new() -> RangeSet {
        RangeSet {
            items: [Range::EMPTY; MAX_RANGES],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[Range] {
        &self.items[..self.len]
    }

    pub fn total(&self) -> u64 {
        self.as_slice().iter().map(|r| r.size()).sum()
    }

    pub fn add(&mut self, r: Range) -> Result<(), Full> {
        if r.is_empty() {
            return Ok(());
        }
        let mut out = RangeSet::new();
        let mut merged = r;
        let mut placed = false;
        for &x in self.as_slice() {
            if x.end < merged.start {
                out.push(x)?;
            } else if x.start > merged.end {
                if !placed {
                    out.push(merged)?;
                    placed = true;
                }
                out.push(x)?;
            } else {
                merged = Range {
                    start: x.start.min(merged.start),
                    end: x.end.max(merged.end),
                };
            }
        }
        if !placed {
            out.push(merged)?;
        }
        *self = out;
        Ok(())
    }

    pub fn remove(&mut self, r: Range) -> Result<(), Full> {
        if r.is_empty() {
            return Ok(());
        }
        let mut out = RangeSet::new();
        for &x in self.as_slice() {
            if x.end <= r.start || x.start >= r.end {
                out.push(x)?;
                continue;
            }
            if x.start < r.start {
                out.push(Range {
                    start: x.start,
                    end: r.start,
                })?;
            }
            if x.end > r.end {
                out.push(Range {
                    start: r.end,
                    end: x.end,
                })?;
            }
        }
        *self = out;
        Ok(())
    }

    fn push(&mut self, r: Range) -> Result<(), Full> {
        let slot = self.items.get_mut(self.len).ok_or(Full)?;
        *slot = r;
        self.len += 1;
        Ok(())
    }

    pub fn contains(&self, r: Range) -> bool {
        self.as_slice()
            .iter()
            .any(|x| x.start <= r.start && r.end <= x.end)
    }

    /// Выделить `size` байт с выравниванием `align`: сначала не ниже `hint`, потом где угодно.
    pub fn take(&mut self, size: u64, align: u64, hint: u64) -> Option<u64> {
        let fit = |x: &Range, from: u64| {
            let start = align_up(x.start.max(from), align);
            (start.checked_add(size)? <= x.end).then_some(start)
        };
        let start = self
            .as_slice()
            .iter()
            .filter(|x| x.end > hint)
            .find_map(|x| fit(x, hint))
            .or_else(|| self.as_slice().iter().find_map(|x| fit(x, 0)))?;
        self.remove(Range {
            start,
            end: start + size,
        })
        .ok()?;
        Some(start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u64, end: u64) -> Range {
        Range { start, end }
    }

    #[test]
    fn add_merges_and_sorts() {
        let mut s = RangeSet::new();
        s.add(r(30, 40)).unwrap();
        s.add(r(10, 20)).unwrap();
        s.add(r(20, 25)).unwrap(); // смежный — сливается
        s.add(r(35, 50)).unwrap(); // пересекающийся
        assert_eq!(s.as_slice(), [r(10, 25), r(30, 50)]);
        s.add(r(0, 100)).unwrap();
        assert_eq!(s.as_slice(), [r(0, 100)]);
    }

    #[test]
    fn remove_splits() {
        let mut s = RangeSet::new();
        s.add(r(0, 100)).unwrap();
        s.remove(r(10, 20)).unwrap();
        s.remove(r(90, 200)).unwrap();
        assert_eq!(s.as_slice(), [r(0, 10), r(20, 90)]);
        assert_eq!(s.total(), 80);
        assert!(s.contains(r(25, 30)) && !s.contains(r(5, 15)));
    }

    #[test]
    fn take_prefers_hint() {
        let mut s = RangeSet::new();
        s.add(r(0x4000_0000, 0x4020_0000)).unwrap();
        s.add(r(0x4026_0000, 0x4800_0000)).unwrap();
        let a = s.take(0x4000, 0x4000, 0x4026_0000).unwrap();
        assert_eq!(a, 0x4026_0000);
        let b = s.take(0x4000, 0x4000, 0x4026_0000).unwrap();
        assert_eq!(b, 0x4026_4000);
        // Подсказка выше всей памяти — берётся первое подходящее место.
        assert_eq!(s.take(0x1000, 0x1000, 0x9000_0000), Some(0x4000_0000));
        assert_eq!(s.take(1 << 40, 0x1000, 0), None);
    }

    #[test]
    fn capacity_is_reported() {
        let mut s = RangeSet::new();
        for i in 0..MAX_RANGES as u64 {
            s.add(r(i * 10, i * 10 + 5)).unwrap();
        }
        assert_eq!(s.add(r(10_000, 10_005)), Err(Full));
        assert_eq!(s.remove(r(1, 2)), Err(Full)); // расщепление не помещается
        assert_eq!(r(5, 13).align_inward(4), r(8, 12));
        assert_eq!(r(5, 13).align_outward(4), r(4, 16));
    }
}
