// SPDX-License-Identifier: Apache-2.0
//! Проверка прогресса очереди с выданными командами. В простое
//! нет периодического пробуждения. Сам факт пробуждения не даёт
//! права вернуть ни один дескриптор.
#![forbid(unsafe_code)]

pub const STEPS: u32 = 64;
pub const INTERVAL_NS: u64 = 2_000_000_000 / STEPS as u64;

#[derive(Default)]
pub struct Watch(u32);

impl Watch {
    pub fn timeout(outstanding: bool) -> u64 {
        if outstanding { INTERVAL_NS } else { 0 }
    }

    /// После проверки used, до выпуска следующих команд. Предел
    /// действует и при непрерывной серии посторонних событий.
    pub fn progress(&mut self, outstanding: bool, advanced: bool) -> bool {
        if !outstanding || advanced {
            self.0 = 0;
        } else {
            self.0 = self.0.saturating_add(1);
        }
        self.0 < STEPS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_idle_tick_and_no_unbounded_wait_for_a_command() {
        assert_eq!(Watch::timeout(false), 0);
        assert_eq!(Watch::timeout(true) * u64::from(STEPS), 2_000_000_000);
        let mut w = Watch::default();
        for _ in 0..STEPS * 2 {
            assert!(w.progress(false, false));
        }
        for _ in 1..STEPS {
            assert!(w.progress(true, false));
        }
        assert!(w.progress(true, true));
        for _ in 1..STEPS {
            assert!(w.progress(true, false));
        }
        assert!(!w.progress(true, false));
        assert!(!w.progress(true, false));
        assert!(w.progress(false, false));
        assert!(w.progress(true, false));
    }
}
