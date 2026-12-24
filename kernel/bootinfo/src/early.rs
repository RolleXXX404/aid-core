// SPDX-License-Identifier: Apache-2.0
//! Передача раннего сторожа CIX Sky1 от aid-boot. Номер профиля
//! обозначает фиксированные окна платы. Адрес из параметров не принимается.
use super::{BootInfo, FLAG_UEFI, MemKind, MemRegion, u32_at};

pub const MARKER: usize = 108;
pub const CONTROL: u64 = 0x1600_3000;
pub const REFRESH: u64 = 0x1600_8000;
pub const FRAME: u64 = 4096;

pub fn seconds(args: &str) -> Option<u32> {
    let mut list = args
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("aid.sbsa="));
    let raw = list.next()?;
    if list.next().is_some() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok().filter(|n| (5..=240).contains(n))
}

pub fn ticks(args: &str, hz: u64) -> Option<u64> {
    hz.checked_mul(u64::from(seconds(args)?))
        .filter(|&n| n > 0 && n < 1 << 48)
}

/// В обоих случаях проверяется полная страница самой крупной
/// поддержанной гранулы. Нельзя создать псевдоним ОЗУ типа Device.
pub fn separate(regions: impl Iterator<Item = MemRegion>) -> bool {
    for r in regions {
        let Some(end) = r.base.checked_add(r.size) else {
            return false;
        };
        if r.kind == MemKind::Reserved {
            continue;
        }
        for frame in [CONTROL, REFRESH] {
            let start = frame & !0x3fff;
            if start < end && r.base < start + 0x4000 {
                return false;
            }
        }
    }
    true
}

impl BootInfo<'_> {
    pub fn early_watchdog(&self) -> bool {
        u32_at(self.bytes, MARKER) == 1
            && self.flags() & FLAG_UEFI != 0
            && self.log().is_some()
            && self.acpi_rsdp().is_some()
            && seconds(self.cmdline()).is_some()
            && separate(self.regions())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Builder, HEADER};

    #[test]
    fn only_a_single_bounded_interval_is_accepted() {
        assert_eq!(ticks("a aid.sbsa=180 x", 24_000_000), Some(4_320_000_000));
        assert_eq!(ticks("aid.sbsa=5", 0), None);
        assert_eq!(ticks("aid.sbsa=240", u64::MAX), None);
        assert_eq!(ticks("aid.sbsa=5", 1 << 47), None);
        for bad in [
            "",
            "aid.sbsa=+5",
            "aid.sbsa=off",
            "aid.sbsa=0",
            "aid.sbsa=4",
            "aid.sbsa=241",
            "aid.sbsa=5 aid.sbsa=5",
        ] {
            assert_eq!(ticks(bad, 24_000_000), None);
        }
    }
    #[test]
    fn handoff_requires_success_marker_and_distinct_memory() {
        assert_eq!(MARKER, 108);
        let mut buf = [0xff; HEADER + 256];
        let mut b = Builder::new(&mut buf, 0x8000_0000).unwrap();
        b.set_cmdline("aid.log=esp aid.sbsa=60").unwrap();
        b.set_flags(FLAG_UEFI);
        b.set_acpi_rsdp(0x8100_0000);
        b.set_log(0x8200_0000, 1 << 20);
        let size = b.finish();
        let armed = |data: &[u8]| BootInfo::parse(&data[..size]).unwrap().early_watchdog();
        assert!(!armed(&buf));
        buf[MARKER] = 1;
        assert!(armed(&buf));
        buf[MARKER] = 2;
        assert!(!armed(&buf));
        for base in [0x1600_0000, CONTROL, REFRESH, REFRESH + 0x3000, u64::MAX] {
            let r = MemRegion {
                base,
                size: 4096,
                kind: MemKind::Usable,
            };
            assert!(!separate(core::iter::once(r)));
        }
        let r = MemRegion {
            base: 0x1600_4000,
            size: 0x4000,
            kind: MemKind::Firmware,
        };
        assert!(separate(core::iter::once(r)));
    }
}
