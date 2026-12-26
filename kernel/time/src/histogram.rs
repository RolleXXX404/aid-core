// SPDX-License-Identifier: Apache-2.0
//! Ограниченный профиль задержек. Единица — наносекунда. У процентиля
//! известна верхняя граница, точный максимум хранится отдельно.
#![forbid(unsafe_code)]

pub const BINS: usize = 22;

/// 0…255, 256…511, 512…1023, …, 2^28…u64::MAX.
#[inline]
pub fn bucket(ns: u64) -> usize {
    ((u64::BITS - (ns >> 8).leading_zeros()) as usize).min(BINS - 1)
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Histogram {
    pub bins: [u64; BINS],
    pub total_ns: u64,
    pub peak_ns: u64,
    pub over_10us: u64,
}

impl Histogram {
    pub fn merge(&mut self, other: &Self) {
        for (dst, n) in self.bins.iter_mut().zip(&other.bins) {
            *dst = dst.saturating_add(*n);
        }
        self.total_ns = self.total_ns.saturating_add(other.total_ns);
        self.peak_ns = self.peak_ns.max(other.peak_ns);
        self.over_10us = self.over_10us.saturating_add(other.over_10us);
    }

    pub fn count(&self) -> u64 {
        self.bins.iter().copied().fold(0, u64::saturating_add)
    }

    /// Ранг округляется вверх. Для пустой выборки все поля равны нулю.
    pub fn percentile_le(&self, percent: u8) -> u64 {
        let n: u128 = self.bins.iter().map(|&v| u128::from(v)).sum();
        let mut rank = (n * u128::from(percent.clamp(1, 100))).div_ceil(100);
        for (i, &count) in self.bins.iter().enumerate() {
            rank = rank.saturating_sub(u128::from(count));
            if rank == 0 && i < BINS - 1 {
                return self.peak_ns.min((1 << (8 + i)) - 1);
            }
        }
        self.peak_ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn series(values: &[u64]) -> Histogram {
        let mut h = Histogram::default();
        for &ns in values {
            h.bins[bucket(ns)] += 1;
            h.total_ns = h.total_ns.saturating_add(ns);
            h.peak_ns = h.peak_ns.max(ns);
            h.over_10us += u64::from(ns > 10_000);
        }
        h
    }

    #[test]
    fn merged_quantiles_bound_the_sorted_samples() {
        let mut values = vec![0, 1, 10_000, 10_001, u64::MAX];
        for i in 0..64 {
            let n = 1u64 << i;
            values.extend([n - 1, n, n + 1]);
        }
        let expected = series(&values);
        let mut h = series(&[]);
        assert_eq!(h.percentile_le(99), 0);
        for chunk in values.chunks(7) {
            h.merge(&series(chunk));
        }
        assert_eq!(h, expected);
        assert_eq!(h.count() as usize, values.len());
        assert_eq!(h.total_ns, u64::MAX);
        values.sort_unstable();
        for p in 1..=100 {
            let v = values[(values.len() * p).div_ceil(100) - 1];
            let upper = h.percentile_le(p as u8);
            assert!(upper >= v && bucket(v) == bucket(upper));
        }
        assert_eq!(bucket(255), 0);
        assert_eq!(bucket(256), 1);
        assert_eq!(bucket(1 << 28), BINS - 1);
        assert_eq!(series(&[1, 4, 600, 800]).percentile_le(50), 255);
        assert_eq!(series(&[1, 4, 600, 800]).percentile_le(95), 800);
        assert_eq!(series(&[10_000, 10_001]).over_10us, 1);
    }
}
