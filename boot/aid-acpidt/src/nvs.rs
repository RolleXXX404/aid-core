// SPDX-License-Identifier: Apache-2.0
//! Область данных AML в памяти ACPI NVS. Формат EFI_MEMORY_DESCRIPTOR:
//! https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html#efi-boot-services-getmemorymap
use super::{u32_at, u64_at};

/// Адрес одного байта, если вся область находится в единственном дескрипторе
/// EfiACPIMemoryNVS. Проверка смещения не заменяет проверку диапазона целиком.
pub fn nvs_byte_address(
    map: &[u8],
    stride: usize,
    base: u64,
    len: usize,
    offset: usize,
) -> Option<u64> {
    if stride < 40 || !map.len().is_multiple_of(stride) || base == 0 || offset >= len {
        return None;
    }
    let end = base.checked_add(len as u64)?;
    let mut found = false;
    for d in map.chunks_exact(stride) {
        let first = u64_at(d, 8);
        let pages = u64_at(d, 24);
        if !first.is_multiple_of(4096) || pages == 0 {
            return None;
        }
        let limit = first.checked_add(pages.checked_mul(4096)?)?;
        if first >= end || limit <= base {
            continue;
        }
        if found || first > base || limit < end || u32_at(d, 0) != 10 {
            return None;
        }
        found = true;
    }
    found.then_some(base + offset as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(kind: u32, base: u64, pages: u64) -> Vec<u8> {
        let mut d = vec![0; 48];
        d[..4].copy_from_slice(&kind.to_le_bytes());
        d[8..16].copy_from_slice(&base.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d
    }

    #[test]
    fn requires_a_unique_and_complete_nvs_descriptor() {
        let nvs = region(10, 0x2000, 2);
        let m = [region(7, 0, 2), nvs.clone(), region(11, 0x4000, 1)].concat();
        let addr = |buf: &[u8], stride, base, off| nvs_byte_address(buf, stride, base, 44, off);
        assert_eq!(addr(&m, 48, 0x2000, 13), Some(0x200d));
        assert_eq!(addr(&m, 48, 0x4000 - 44, 43), Some(0x3fff));
        assert_eq!(addr(&nvs[..40], 40, 0x2ff0, 17), Some(0x3001));
        for base in [0, 0x1fff, 0x4000 - 43, 0x4000, u64::MAX] {
            assert_eq!(addr(&m, 48, base, 13), None);
        }
        for stride in [0, 1, 39, 47, 145, usize::MAX] {
            assert_eq!(addr(&m, stride, 0x2000, 13), None);
        }
        assert_eq!(addr(&m[..143], 48, 0x2000, 13), None);
        assert_eq!(addr(&m, 48, 0x2000, 44), None);
        assert_eq!(nvs_byte_address(&m, 48, 0x2000, 0, 0), None);
        for bad in [
            region(9, 0x2000, 2),
            region(11, 0x2000, 2),
            region(10, 0x2001, 1),
            region(10, 0x2000, 0),
            region(10, 0x2000, u64::MAX),
            region(10, 0x2000, (1 << 52) - 1),
            [nvs.clone(), nvs.clone()].concat(),
            [nvs.clone(), region(11, 0x2000, 1)].concat(),
            [region(7, 0x2000, 1), nvs.clone()].concat(),
        ] {
            assert_eq!(addr(&bad, 48, 0x2100, 13), None);
        }
    }

    #[test]
    fn fuzz_nvs_descriptors() {
        let seeds = [
            region(10, 0x2000, 1),
            [region(7, 0, 2), region(10, 0x2000, 2)].concat(),
            vec![0; 8],
        ];
        aid_mutfuzz::run("acpi-nvs", &seeds, 2000, aid_mutfuzz::as_is, |data| {
            for stride in [48, data.len()] {
                if let Some(addr) = nvs_byte_address(data, stride, 0x2000, 44, 13) {
                    assert_eq!(addr, 0x200d);
                    assert!(stride >= 40 && data.len().is_multiple_of(stride));
                    let touches = data
                        .chunks_exact(stride)
                        .filter(|d| {
                            let start = u64_at(d, 8) as u128;
                            start < 0x202c && start + 4096 * u64_at(d, 24) as u128 > 0x2000
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(touches.len(), 1);
                    assert_eq!(u32_at(touches[0], 0), 10);
                }
            }
        });
    }
}
