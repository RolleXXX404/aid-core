// SPDX-License-Identifier: Apache-2.0
//! aid-virtq — учёт дескрипторов virtqueue (virtio 1.x, раздельные кольца) для драйверов
//! EL0 (ADR 041).
//!
//! Устройство недоверенное: память очереди ему видна, и всё, что оно пишет (used-кольцо),
//! — входные данные. Поэтому цепочки дескрипторов учитываются тенью — в памяти драйвера,
//! которой устройство не видит: связи «следующий» записывает сам `issue`, и разбор
//! завершения идёт по ним, а не по таблице дескрипторов. От устройства берётся только
//! номер головы из used-кольца, и он проверяется до любого использования: в пределах
//! очереди и голова цепочки, выданной устройству. Повторное завершение, номер звена
//! вместо головы, номер за очередью — `Corrupt`, и ни один дескриптор при этом не
//! освобождается.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod gpu;
pub mod input;
pub mod net;
pub mod transfer;
pub mod watch;

/// Нарушение протокола очереди устройством.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// Номер из used-кольца — за пределами очереди.
    Id,
    /// Номер — не голова цепочки у устройства: повторное завершение или звено цепочки.
    NotHead,
    /// Used-кольцо продвинулось больше, чем на число выданных цепочек.
    Index,
}

/// Конец цепочки в теневых связях.
const END: u16 = u16::MAX;

/// Дескрипторы очереди из `N` (`N` ≤ 32768 — предел virtio): свободные и выданные цепочки.
pub struct Chains<const N: usize> {
    /// Стек свободных номеров.
    free: [u16; N],
    nfree: usize,
    /// Теневая связь выданной цепочки: следующий номер или `END`.
    link: [u16; N],
    /// Номер — голова цепочки, выданной устройству.
    head: [bool; N],
    /// Цепочек у устройства.
    issued: usize,
}

impl<const N: usize> Default for Chains<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Chains<N> {
    pub const fn new() -> Self {
        assert!(N > 0 && N <= 1 << 15);
        let mut free = [0u16; N];
        let mut i = 0;
        // Сверху стека — младшие номера.
        while i < N {
            free[i] = (N - 1 - i) as u16;
            i += 1;
        }
        Chains {
            free,
            nfree: N,
            link: [END; N],
            head: [false; N],
            issued: 0,
        }
    }

    /// Свободных дескрипторов.
    pub fn available(&self) -> usize {
        self.nfree
    }

    /// Цепочек у устройства.
    pub fn issued(&self) -> usize {
        self.issued
    }

    /// Выдать цепочку из `out.len()` дескрипторов: номера по порядку — в `out` (их поля
    /// «следующий» в таблице драйвер пишет сам), ответ — голова. Не хватает — `None`, ничего
    /// не занято.
    pub fn issue(&mut self, out: &mut [u16]) -> Option<u16> {
        let n = out.len();
        if n == 0 || n > self.nfree {
            return None;
        }
        for slot in out.iter_mut() {
            self.nfree -= 1;
            *slot = self.free[self.nfree];
        }
        for k in 0..n {
            self.link[usize::from(out[k])] = if k + 1 < n { out[k + 1] } else { END };
        }
        self.head[usize::from(out[0])] = true;
        self.issued += 1;
        Some(out[0])
    }

    /// Устройство вернуло цепочку с головой `id` (из used-кольца, как есть): проверить номер и
    /// освободить цепочку по теневым связям. Ответ — голова и длина цепочки.
    pub fn complete(&mut self, id: u32) -> Result<(u16, usize), Corrupt> {
        let h = usize::try_from(id)
            .ok()
            .filter(|&h| h < N)
            .ok_or(Corrupt::Id)?;
        if !self.head[h] {
            return Err(Corrupt::NotHead);
        }
        self.head[h] = false;
        self.issued -= 1;
        let mut cur = h;
        let mut len = 0;
        // Связи свои, но обход всё равно ограничен очередью: стек свободных не переполнится.
        while self.nfree < N {
            self.free[self.nfree] = cur as u16;
            self.nfree += 1;
            len += 1;
            let next = core::mem::replace(&mut self.link[cur], END);
            if next == END {
                break;
            }
            cur = usize::from(next);
        }
        Ok((h as u16, len))
    }

    /// Новых записей used-кольца с прошлого разбора (`seen` — свой счётчик, `idx` — индекс
    /// устройства): больше, чем цепочек у устройства, — `Corrupt::Index`.
    pub fn fresh(&self, seen: u16, idx: u16) -> Result<u16, Corrupt> {
        let n = idx.wrapping_sub(seen);
        if usize::from(n) > self.issued {
            return Err(Corrupt::Index);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_complete_restore_everything() {
        let mut c = Chains::<8>::new();
        let mut a = [0u16; 3];
        let mut b = [0u16; 2];
        let ha = c.issue(&mut a).unwrap();
        let hb = c.issue(&mut b).unwrap();
        assert_eq!((c.available(), c.issued()), (3, 2));
        // Завершения — в любом порядке.
        assert_eq!(c.complete(u32::from(hb)), Ok((hb, 2)));
        assert_eq!(c.complete(u32::from(ha)), Ok((ha, 3)));
        assert_eq!((c.available(), c.issued()), (8, 0));
        // Всё снова выдаётся, и без повторов номеров.
        let mut all = [0u16; 8];
        c.issue(&mut all).unwrap();
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn not_enough_descriptors_takes_nothing() {
        let mut c = Chains::<4>::new();
        let mut big = [0u16; 5];
        assert_eq!(c.issue(&mut big), None);
        assert_eq!(c.issue(&mut []), None);
        assert_eq!(c.available(), 4);
    }

    #[test]
    fn id_outside_queue() {
        let mut c = Chains::<4>::new();
        let mut a = [0u16; 2];
        c.issue(&mut a).unwrap();
        assert_eq!(c.complete(4), Err(Corrupt::Id));
        assert_eq!(c.complete(u32::MAX), Err(Corrupt::Id));
        // Номер за очередью не сводится по модулю к настоящей голове.
        assert_eq!(c.complete(4 + u32::from(a[0])), Err(Corrupt::Id));
        assert_eq!((c.available(), c.issued()), (2, 1));
    }

    #[test]
    fn duplicate_completion_and_link_instead_of_head() {
        let mut c = Chains::<8>::new();
        let mut a = [0u16; 3];
        let h = c.issue(&mut a).unwrap();
        assert_eq!(c.complete(u32::from(a[1])), Err(Corrupt::NotHead));
        assert_eq!(c.complete(u32::from(h)), Ok((h, 3)));
        assert_eq!(c.complete(u32::from(h)), Err(Corrupt::NotHead));
        // Свободный дескриптор не освобождается второй раз: стек не переполнен.
        assert_eq!(c.available(), 8);
        assert_eq!(c.complete(5), Err(Corrupt::NotHead));
        assert_eq!(c.available(), 8);
    }

    #[test]
    fn device_cannot_free_a_chain_in_flight_through_another() {
        // Голова другой цепочки — только её дескрипторы: связи теневые, таблица не читается.
        let mut c = Chains::<8>::new();
        let (mut a, mut b) = ([0u16; 2], [0u16; 2]);
        let ha = c.issue(&mut a).unwrap();
        let hb = c.issue(&mut b).unwrap();
        assert_eq!(c.complete(u32::from(ha)), Ok((ha, 2)));
        assert_eq!(c.issued(), 1);
        assert_eq!(c.complete(u32::from(b[1])), Err(Corrupt::NotHead));
        assert_eq!(c.complete(u32::from(hb)), Ok((hb, 2)));
    }

    #[test]
    fn used_index_cannot_run_ahead() {
        let mut c = Chains::<8>::new();
        let mut a = [0u16; 1];
        c.issue(&mut a).unwrap();
        c.issue(&mut a).unwrap();
        assert_eq!(c.fresh(0, 2), Ok(2));
        assert_eq!(c.fresh(0, 3), Err(Corrupt::Index));
        // По кругу: 0xffff → 1 — две записи.
        assert_eq!(c.fresh(0xffff, 1), Ok(2));
        assert_eq!(c.fresh(5, 4), Err(Corrupt::Index));
    }
}
