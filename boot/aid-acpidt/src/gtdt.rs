// SPDX-License-Identifier: Apache-2.0
//! Описание SBSA Generic Watchdog в GTDT. Разбор не выполняет MMIO.
//! ACPI 6.6, 5.2.25, Platform Timer Structure типа 1.
use super::{u16_at, u32_at, u64_at};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watchdog {
    pub refresh: u64,
    pub control: u64,
    pub gsiv: u32,
    pub flags: u32,
}

impl Watchdog {
    pub fn secure(self) -> bool {
        self.flags & 4 != 0
    }
}

pub(super) fn watchdog(t: &[u8]) -> Option<Watchdog> {
    let min = if *t.get(8)? >= 3 { 104 } else { 96 };
    if t.len() < min {
        return None;
    }
    let count = u32_at(t, 88) as usize;
    let start = u32_at(t, 92) as usize;
    if start < min || !(1..=64).contains(&count) {
        return None;
    }
    let mut rest = t.get(start..)?;
    let mut out = None;
    for _ in 0..count {
        let header = rest.get(..4)?;
        let len = usize::from(u16_at(header, 1));
        if len < 4 {
            return None;
        }
        let (entry, tail) = rest.split_at_checked(len)?;
        rest = tail;
        if entry[0] != 1 {
            continue;
        }
        if out.is_some() || len != 28 || entry[3] != 0 {
            return None;
        }
        let w = Watchdog {
            refresh: u64_at(entry, 4),
            control: u64_at(entry, 12),
            gsiv: u32_at(entry, 20),
            flags: u32_at(entry, 24),
        };
        if w.control == w.refresh
            || w.flags & !7 != 0
            || [w.control, w.refresh]
                .into_iter()
                .any(|a| a == 0 || !a.is_multiple_of(4096) || a.checked_add(4096).is_none())
        {
            return None;
        }
        out = Some(w);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sky1() -> Vec<u8> {
        let mut b = vec![0; 132];
        b[8] = 3;
        b[88] = 1;
        b[92] = 104;
        b[104] = 1;
        b[105] = 28;
        b[108..116].copy_from_slice(&0x1600_8000u64.to_le_bytes());
        b[116..124].copy_from_slice(&0x1600_3000u64.to_le_bytes());
        b[124..128].copy_from_slice(&408u32.to_le_bytes());
        b
    }
    #[test]
    fn checks_entire_timer_directory() {
        let mut t = sky1();
        assert_eq!(
            watchdog(&t),
            Some(Watchdog {
                refresh: 0x1600_8000,
                control: 0x1600_3000,
                gsiv: 408,
                flags: 0
            })
        );
        for i in 0..t.len() {
            assert_eq!(watchdog(&t[..i]), None);
        }
        for (off, value) in [
            (88, 0),
            (88, 2),
            (92, 96),
            (92, 0xff),
            (104, 2),
            (105, 3),
            (105, 27),
            (107, 1),
            (108, 2),
            (117, 0x80),
            (128, 8),
        ] {
            let mut bad = t.clone();
            bad[off] = value;
            assert_eq!(watchdog(&bad), None, "offset {off}");
        }
        t[128] = 4;
        assert!(watchdog(&t).unwrap().secure());
        t.extend_from_within(104..);
        t[88] = 2;
        assert_eq!(watchdog(&t), None);
        t[104] = 0;
        assert!(watchdog(&t).unwrap().secure());
    }
    #[test]
    fn mutations_do_not_construct_unaligned_frames() {
        aid_mutfuzz::run(
            "gtdt-watchdog",
            &[sky1()],
            2000,
            |_, _| {},
            |t| {
                if let Some(w) = watchdog(t) {
                    assert_ne!(w.refresh, w.control);
                    assert_eq!((w.refresh | w.control) & 4095, 0);
                    assert!(w.flags < 8);
                }
            },
        );
    }
}
