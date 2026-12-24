// SPDX-License-Identifier: Apache-2.0
//! Маршрут сообщения определяется парой (контроллер, DeviceID).
//! Номера одинаковых устройств разных ITS могут совпадать.
pub const MAX_ITS: usize = 8;
pub const SIZE: u64 = 0x2_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub base: u64,
    pub phandle: u32,
}

#[derive(Clone, Copy, Default)]
pub struct Controllers {
    units: [Option<Controller>; MAX_ITS],
    invalid: bool,
}
impl Controllers {
    pub fn insert(&mut self, reg: Option<(u64, u64)>, phandle: Option<u32>) {
        let Some(((base, size), phandle)) = reg.zip(phandle) else {
            self.invalid = true;
            return;
        };
        if base == 0
            || !base.is_multiple_of(0x1_0000)
            || size < SIZE
            || base.checked_add(size).is_none()
            || matches!(phandle, 0 | u32::MAX)
            || self
                .units
                .iter()
                .flatten()
                .any(|u| u.phandle == phandle || u.base.abs_diff(base) < SIZE)
        {
            self.invalid = true;
            return;
        }
        if let Some(slot) = self.units.iter_mut().find(|s| s.is_none()) {
            *slot = Some(Controller { base, phandle });
        } else {
            self.invalid = true;
        }
    }
    pub fn valid(&self) -> bool {
        !self.invalid
    }
    pub fn iter(&self) -> impl Iterator<Item = Controller> + '_ {
        self.units
            .iter()
            .flatten()
            .copied()
            .filter(|_| !self.invalid)
    }
    pub fn first(&self) -> Option<u64> {
        self.iter().next().map(|u| u.base)
    }
}

/// Запись msi-map или iommu-map. Целевой номер не должен переходить
/// через границу u32, даже если его начальное значение близко к ней.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mapping {
    pub rid: u32,
    pub phandle: u32,
    pub id: u32,
    pub len: u32,
}
impl Mapping {
    pub fn valid_after(&self, entries: &[Self]) -> bool {
        if matches!(self.phandle, 0 | u32::MAX)
            || self.len == 0
            || self.rid.checked_add(self.len).is_none_or(|x| x > 65536)
            || self.id.checked_add(self.len - 1).is_none()
        {
            return false;
        }
        !entries
            .iter()
            .any(|e| self.rid < e.rid.saturating_add(e.len) && e.rid < self.rid + self.len)
    }
    pub fn target(self, rid: u32) -> Option<(u32, u32)> {
        let d = rid.checked_sub(self.rid)?;
        if d >= self.len {
            return None;
        }
        Some((self.phandle, self.id.checked_add(d)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn separate_controllers_with_the_same_device_id() {
        let mut c = Controllers::default();
        c.insert(Some((0x0808_0000, SIZE)), Some(16));
        c.insert(Some((0x0810_0000, SIZE)), Some(17));
        let left = Mapping {
            rid: 0,
            phandle: 16,
            id: 0,
            len: 256,
        };
        let right = Mapping {
            rid: 256,
            phandle: 17,
            ..left
        };
        assert!(right.valid_after(&[left]));
        assert_eq!(left.target(1), Some((16, 1)));
        assert_eq!(right.target(257), Some((17, 1)));
        assert_eq!(left.target(256), None);
        assert_eq!(right.target(255), None);
        assert_eq!(
            c.iter().find(|t| t.phandle == 17).unwrap().base,
            0x0810_0000
        );
        for bad in [
            Mapping { rid: 255, ..right },
            Mapping {
                rid: 65535,
                ..right
            },
            Mapping { len: 0, ..right },
            Mapping {
                id: u32::MAX,
                ..right
            },
            Mapping {
                phandle: 0,
                ..right
            },
        ] {
            assert!(!bad.valid_after(&[left]));
        }
    }
    #[test]
    fn incomplete_topologies_disable_selection() {
        let mut a = Controllers::default();
        a.insert(Some((0x1_0000, SIZE)), Some(8));
        for (reg, handle) in [
            (None, Some(9)),
            (Some((0x4_0000, SIZE)), None),
            (Some((0x2_0000, SIZE)), Some(9)),
            (Some((0x4_0000, SIZE)), Some(8)),
            (Some((0x4_0000, SIZE - 1)), Some(9)),
            (Some((0x4_0001, SIZE)), Some(9)),
            (Some((u64::MAX - 0xffff, SIZE)), Some(10)),
        ] {
            let mut b = a;
            b.insert(reg, handle);
            assert!(!b.valid());
            assert_eq!(b.first(), None);
        }
        for i in 1..MAX_ITS {
            a.insert(Some((i as u64 * SIZE + 0x1_0000, SIZE)), Some(8 + i as u32));
        }
        assert_eq!(a.iter().count(), MAX_ITS);
        a.insert(Some((0x200_0000, SIZE)), Some(32));
        assert!(!a.valid());
    }
}
