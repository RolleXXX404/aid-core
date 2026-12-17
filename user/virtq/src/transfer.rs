// SPDX-License-Identifier: Apache-2.0
//! Одна активная команда в раздельной очереди. Номера дескрипторов, размеры
//! и оба индекса хранятся у драйвера. Команда состоит из входного для устройства
//! буфера, выходного или обоих в этом порядке.

use super::{Chains, Corrupt};

pub const N: usize = 8;
pub const PAGE: usize = 4096;

#[derive(Default)]
pub struct Transfer {
    chains: Chains<N>,
    next: u16,
    capacity: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Offer {
    pub head: u16,
    pub next: Option<u16>,
    pub slot: u16,
    pub index: u16,
}

impl Transfer {
    pub fn issue(&mut self, input: usize, capacity: usize) -> Option<Offer> {
        if self.chains.issued() != 0 || input > PAGE || capacity > PAGE {
            return None;
        }
        let count = usize::from(input != 0) + usize::from(capacity != 0);
        let mut ids = [0; 2];
        let head = self.chains.issue(&mut ids[..count])?;
        self.capacity = capacity;
        Some(Offer {
            head,
            next: (count == 2).then_some(ids[1]),
            slot: self.slot(),
            index: self.next.wrapping_add(1),
        })
    }

    pub fn slot(&self) -> u16 {
        self.next % N as u16
    }

    pub fn ready(&self, idx: u16) -> Result<bool, Corrupt> {
        self.chains.fresh(self.next, idx).map(|n| n == 1)
    }

    /// Повторное завершение, номер звена вместо головы и запись за концом
    /// возвращённого буфера не должны освобождать выданную цепочку.
    pub fn complete(&mut self, id: u32, written: u32) -> Option<usize> {
        let n = usize::try_from(written).ok()?;
        if n > self.capacity {
            return None;
        }
        self.chains.complete(id).ok()?;
        self.next = self.next.wrapping_add(1);
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_used() {
        let mut valid = vec![1, 0, 0, 0, 0, 0, 0, 1, 0, 0];
        let mut seeds = vec![valid.clone()];
        valid[2] = 1;
        seeds.push(valid);
        aid_mutfuzz::run("virtio-used", &seeds, 3000, aid_mutfuzz::as_is, |b| {
            let &[lo, hi, a, c, d, e, f, g, h, i] = b else {
                return;
            };
            let idx = u16::from_le_bytes([lo, hi]);
            let id = u32::from_le_bytes([a, c, d, e]);
            let written = u32::from_le_bytes([f, g, h, i]);
            let mut t = Transfer::default();
            let q = t.issue(12, 256).unwrap();
            let ready = t.ready(idx);
            assert_eq!(
                ready,
                match idx {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(Corrupt::Index),
                }
            );
            if ready == Ok(true) {
                let completion = t.complete(id, written);
                if id == u32::from(q.head) && written <= 256 {
                    assert_eq!(completion, Some(written as usize));
                    assert_eq!(t.complete(id, written), None);
                    return;
                }
                assert_eq!(completion, None);
            }
            // Отказ сохраняет цепочку, освобождает её только верное завершение.
            assert_eq!(t.complete(q.head.into(), 256), Some(256));
            assert_eq!(t.chains.available(), N);
        });
    }

    #[test]
    fn short_response_and_wrap() {
        let mut t = Transfer::default();
        for index in (0..=u16::MAX).chain(0..10) {
            assert_eq!(t.ready(index), Ok(false));
            let q = t.issue(0, 256).unwrap();
            assert!(q.next.is_none());
            assert_eq!(q.slot, index % N as u16);
            assert_eq!(q.index, index.wrapping_add(1));
            assert_eq!(t.ready(q.index), Ok(true));
            assert_eq!(t.complete(q.head.into(), 17), Some(17));
        }
    }

    #[test]
    fn invalid_result_keeps_ownership() {
        let mut t = Transfer::default();
        assert_eq!(t.issue(0, 0), None);
        assert_eq!(t.issue(PAGE + 1, 0), None);
        assert_eq!(t.issue(1, PAGE + 1), None);
        let q = t.issue(12, 8).unwrap();
        assert_eq!(t.ready(2), Err(Corrupt::Index));
        assert_eq!(t.complete(q.head.into(), 9), None);
        assert_eq!(t.complete(q.next.unwrap().into(), 1), None);
        assert_eq!(t.complete(u32::MAX, 1), None);
        assert!(t.issue(1, 0).is_none());
        assert_eq!(t.complete(q.head.into(), 8), Some(8));
        assert_eq!(t.complete(q.head.into(), 8), None);
        assert!(t.issue(1, 0).is_some());
    }
}
