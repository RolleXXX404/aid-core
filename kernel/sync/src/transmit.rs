// SPDX-License-Identifier: Apache-2.0
//! Ограниченная очередь байтов для вывода в устройство с FIFO.
//! Доступ сериализует владелец. Неуспешная передача оставляет байт
//! в голове, а при исчерпании места владелец получает отказ до записи.
pub struct Queue<const N: usize> {
    buf: [u8; N],
    head: usize,
    used: usize,
}
impl<const N: usize> Default for Queue<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> Queue<N> {
    pub const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            buf: [0; N],
            head: 0,
            used: 0,
        }
    }
    pub const fn pending(&self) -> usize {
        self.used
    }
    pub const fn free(&self) -> usize {
        N - self.used
    }

    /// Отказ атомарен относительно всей переданной порции.
    pub fn push(&mut self, data: &[u8]) -> bool {
        if data.len() > self.free() {
            return false;
        }
        let start = (self.head + self.used) & (N - 1);
        let first = data.len().min(N - start);
        self.buf[start..start + first].copy_from_slice(&data[..first]);
        self.buf[..data.len() - first].copy_from_slice(&data[first..]);
        self.used += data.len();
        true
    }

    /// Одно обращение на байт и остановка при первом полном FIFO.
    pub fn drain(&mut self, limit: usize, mut try_put: impl FnMut(u8) -> bool) -> usize {
        let mut n = 0;
        while n < limit && self.used > 0 && try_put(self.buf[self.head]) {
            self.head = (self.head + 1) & (N - 1);
            self.used -= 1;
            n += 1;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    #[test]
    fn backpressure_preserves_wrapped_output() {
        let mut q = Queue::<8>::new();
        assert!(q.push(b"012345"));
        let mut out = Vec::new();
        assert_eq!(
            q.drain(6, |v| {
                if v == b'4' {
                    return false;
                }
                out.push(v);
                true
            }),
            4
        );
        assert!(q.push(b"6789AB"));
        assert!(!q.push(b"C"));
        assert_eq!(q.free(), 0);
        let mut attempts = 0;
        assert_eq!(
            q.drain(8, |_| {
                attempts += 1;
                false
            }),
            0
        );
        assert_eq!(attempts, 1);
        assert_eq!(q.drain(0, |_| panic!()), 0);
        assert_eq!(
            q.drain(usize::MAX, |v| {
                out.push(v);
                true
            }),
            8
        );
        assert_eq!(&out, b"0123456789AB");
        assert_eq!(q.free(), 8);
    }
    #[test]
    fn short_drains_match_a_byte_queue() {
        let mut q = Queue::<128>::new();
        let mut model = VecDeque::new();
        let mut r = 42u32;
        for i in 0..20_000usize {
            r = r.wrapping_mul(1664525).wrapping_add(1013904223);
            let block = [i as u8; 192];
            let size = (r as usize >> 16) % block.len();
            if i % 3 != 0 {
                let ok = size + model.len() <= 128;
                assert_eq!(q.push(&block[..size]), ok);
                if ok {
                    model.extend(&block[..size]);
                }
            } else {
                let mut n = 0;
                let available = (r & 127) as usize;
                let expected = model.len().min(size).min(available);
                assert_eq!(
                    q.drain(size, |b| {
                        if n >= available {
                            return false;
                        }
                        assert_eq!(model.pop_front(), Some(b));
                        n += 1;
                        true
                    }),
                    expected
                );
            }
            assert_eq!(q.pending(), model.len());
        }
    }
}
