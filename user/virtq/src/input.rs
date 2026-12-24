// SPDX-License-Identifier: Apache-2.0
//! virtio-input, §5.8. Передаём устройству сразу несколько буферов,
//! чтобы событие клавиши и SYN_REPORT поместились в одной группе.
//! До проверки всей группы номера не возвращаются в доступное кольцо.

use super::{Chains, Corrupt};

pub const N: usize = 64;
pub const BYTES: usize = 8;
pub const ID: u64 = 18;

/// Состояние индикаторов statusq. В полёте одно изменение. Соседние
/// переключения объединяются до последнего запрошенного состояния.
pub struct Indicators {
    supported: u8,
    known: u8,
    shown: u8,
    flight: Option<(u8, bool)>,
}

impl Indicators {
    pub fn new(supported: u8) -> Self {
        Self {
            supported: supported & 7,
            known: 0,
            shown: 0,
            flight: None,
        }
    }

    pub fn pending(&self) -> bool {
        self.flight.is_some()
    }

    pub fn offer(&mut self, desired: u8) -> Option<[u8; BYTES]> {
        let changed = self.supported & (!self.known | (desired ^ self.shown));
        if self.pending() || changed == 0 {
            return None;
        }
        let id = changed.trailing_zeros() as u8;
        let mask = 1 << id;
        let on = desired & mask != 0;
        self.flight = Some((mask, on));
        Some([0x11, 0, id, 0, u8::from(on), 0, 0, 0])
    }

    /// Устройство только читает восемь байт. QEMU 10 возвращает
    /// длину прочитанного события, другие реализации могут вернуть 0.
    pub fn complete(&mut self, len: u32) -> bool {
        if !matches!(len, 0 | 8) {
            return false;
        }
        let Some((mask, on)) = self.flight.take() else {
            return false;
        };
        self.known |= mask;
        if on {
            self.shown |= mask;
        } else {
            self.shown &= !mask;
        }
        true
    }
}

#[derive(Default)]
pub struct Events {
    chains: Chains<N>,
    offered: u16,
    seen: u16,
}

impl Events {
    /// Номер дескриптора, место в avail и следующий индекс.
    pub fn offer(&mut self) -> Option<(u16, usize, u16)> {
        let id = self.chains.issue(&mut [0])?;
        let pos = usize::from(self.offered) % N;
        self.offered = self.offered.wrapping_add(1);
        Some((id, pos, self.offered))
    }

    pub fn count(&self, idx: u16) -> Result<usize, Corrupt> {
        self.chains.fresh(self.seen, idx).map(usize::from)
    }

    pub fn slot(&self) -> usize {
        usize::from(self.seen) % N
    }

    /// Возвращается только проверенный номер, смещение считается локально.
    pub fn take(&mut self, id: u32, bytes: u32) -> Option<usize> {
        if bytes != BYTES as u32 {
            return None;
        }
        let (head, _) = self.chains.complete(id).ok()?;
        self.seen = self.seen.wrapping_add(1);
        Some(usize::from(head))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_tracks_only_acknowledged_and_supported_changes() {
        let mut leds = Indicators::new(0b110);
        assert_eq!(leds.offer(7), Some([17, 0, 1, 0, 1, 0, 0, 0]));
        assert_eq!(leds.offer(0), None);
        assert!(!leds.complete(9));
        assert!(leds.pending());
        assert!(leds.complete(8));
        assert!(!leds.complete(0));
        assert_eq!(leds.offer(1), Some([17, 0, 1, 0, 0, 0, 0, 0]));
        assert!(leds.complete(0));
        assert_eq!(leds.offer(1), Some([17, 0, 2, 0, 0, 0, 0, 0]));
        assert!(leds.complete(0));
        assert_eq!(leds.offer(0), None);
        assert_eq!(leds.offer(1), None);
        assert_eq!(Indicators::new(0).offer(7), None);
    }
    #[test]
    fn refill_out_of_order_across_wrap() {
        let mut q = Events {
            offered: u16::MAX,
            seen: u16::MAX,
            ..Events::default()
        };
        let (a, s, i) = q.offer().unwrap();
        assert_eq!((s, i), (N - 1, 0));
        let (b, s, i) = q.offer().unwrap();
        assert_eq!((s, i), (0, 1));
        assert_eq!(q.count(1), Ok(2));
        assert_eq!(q.count(2), Err(Corrupt::Index));
        assert_eq!(q.slot(), N - 1);
        assert_eq!(q.take(b.into(), 8), Some(b.into()));
        assert_eq!(q.take(b.into(), 8), None);
        assert_eq!(q.take(a.into(), 9), None);
        assert_eq!(q.slot(), 0);
        assert_eq!(q.take(a.into(), 8), Some(a.into()));
        assert_eq!(q.count(1), Ok(0));
        for _ in 0..N {
            q.offer().unwrap();
        }
        assert_eq!(q.offer(), None);
    }

    #[test]
    fn mutated_event_ring_never_returns_a_foreign_slot() {
        let seeds = [
            vec![2, 0, 0, 0, 0, 0, 8, 0, 0, 0],
            vec![2, 0, 1, 0, 0, 0, 8, 0, 0, 0],
        ];
        aid_mutfuzz::run("virtio-input-used", &seeds, 4000, aid_mutfuzz::as_is, |b| {
            let &[lo, hi, a, c, d, e, f, g, h, i] = b else {
                return;
            };
            let idx = u16::from_le_bytes([lo, hi]);
            let id = u32::from_le_bytes([a, c, d, e]);
            let n = u32::from_le_bytes([f, g, h, i]);
            let mut q = Events::default();
            q.offer().unwrap();
            q.offer().unwrap();
            assert_eq!(q.count(idx).ok(), (idx <= 2).then_some(idx as usize));
            let got = q.take(id, n);
            assert_eq!(got, (id < 2 && n == 8).then_some(id as usize));
            assert_eq!(q.take(id, n), None);
            assert_eq!(q.slot(), usize::from(got.is_some()));
        });
    }
}
