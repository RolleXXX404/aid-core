// SPDX-License-Identifier: Apache-2.0
//! Раскладка виртуальной памяти ядра (раздел 7.6, веха M1). Все области лежат
//! в верхней половине (TTBR1) и годятся и для VA 47 бит (16K), и для 48 бит (4K).

use crate::physmap::align_up;

/// Линейное отображение всей физической памяти (RW, XN).
pub const LINEAR_BASE: u64 = 0xffff_8000_0000_0000;
pub const LINEAR_SIZE: u64 = 1 << 45;
/// Адрес связывания ядра (linker.ld) и начало окна KASLR.
pub const IMAGE_BASE: u64 = 0xffff_c000_0000_0000;
pub const IMAGE_SPAN: u64 = 1 << 38;
pub const KASLR_ALIGN: u64 = 2 << 20;
/// Окно стеков ЦП-ядер (ADR 039): у каждого ЦП-ядра слот `STACK_SLOT` байт.
pub const STACKS_BASE: u64 = 0xffff_e000_0000_0000;
pub const STACKS_SIZE: u64 = 1 << 32;
/// Окно отображений MMIO (ioremap).
pub const MMIO_BASE: u64 = 0xffff_f000_0000_0000;
pub const MMIO_SIZE: u64 = 1 << 42;

/// Зарезервировать VA в окне ioremap. PA и VA совпадают по модулю наибольшего
/// допустимого блока, который помещается в область. У окна PCIe на сотни ГиБ
/// это блок 1 ГиБ (4K) или 32 МиБ (16K). Малые области занимают только страницы.
pub fn mmio_range(
    granule: crate::Granule,
    next: u64,
    pa: u64,
    size: u64,
    pa_limit: u64,
) -> Option<(u64, crate::Range)> {
    let g = granule.size();
    let start = crate::physmap::align_down(pa, g);
    let end = crate::physmap::checked_align_up(pa.checked_add(size)?, g)?;
    if size == 0 || end > pa_limit || next < MMIO_BASE || !next.is_multiple_of(g) {
        return None;
    }
    let phys = crate::Range { start, end };
    let block = (1..=2)
        .find(|&l| granule.block_allowed(l) && granule.level_size(l) <= phys.size())
        .map_or(g, |l| granule.level_size(l));
    let va = next.checked_add(start.wrapping_sub(next) & (block - 1))?;
    (va.checked_add(phys.size())? <= MMIO_BASE + MMIO_SIZE).then_some((va, phys))
}

/// Стек ЦП-ядра: 2^`STACK_SHIFT` байт в верхней половине блока, выровненного на удвоенный
/// размер; нижняя половина — защитная, не отображена. У указателя стека внутри стека бит
/// `STACK_SHIFT` — 1, а ушедшего в защитную половину — 0: вход в исключение проверяет
/// переполнение одной инструкцией, не трогая память.
pub const STACK_SHIFT: u32 = 16;
pub const STACK_SIZE: u64 = 1 << STACK_SHIFT;
/// Слот окна: защитная половина, стек и столько же неотображённого сверху.
pub const STACK_SLOT: u64 = 4 * STACK_SIZE;

/// Границы стека ЦП-ядра `index` в окне стеков: `[низ, верх)`.
pub const fn stack_slot(index: u64) -> (u64, u64) {
    let lo = STACKS_BASE + index * STACK_SLOT + STACK_SIZE;
    (lo, lo + STACK_SIZE)
}

/// Сдвиг образа внутри окна KASLR: кратен 2 МиБ, образ целиком помещается.
pub const fn kaslr_offset(seed: u64, image_size: u64) -> u64 {
    let slots = (IMAGE_SPAN - align_up(image_size, KASLR_ALIGN)) / KASLR_ALIGN;
    (seed % slots) * KASLR_ALIGN
}

/// Сдвиг линейного отображения: VA = PA + linear_offset(phys_base).
pub const fn linear_offset(phys_base: u64) -> u64 {
    LINEAR_BASE.wrapping_sub(phys_base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_fit_47_bit_ttbr1_and_do_not_overlap() {
        let ttbr1_47 = 0u64.wrapping_sub(1 << 47);
        let regions = [
            (LINEAR_BASE, LINEAR_SIZE),
            (IMAGE_BASE, IMAGE_SPAN),
            (STACKS_BASE, STACKS_SIZE),
            (MMIO_BASE, MMIO_SIZE),
        ];
        for (i, (base, size)) in regions.iter().enumerate() {
            assert!(*base >= ttbr1_47);
            assert!(base.checked_add(*size).is_some());
            for (b2, _) in &regions[i + 1..] {
                assert!(base + size <= *b2);
            }
        }
    }

    #[test]
    fn pci_high_window_uses_the_largest_supported_blocks() {
        let pa = 1u64 << 39;
        for g in [crate::Granule::K4, crate::Granule::K16] {
            let next = MMIO_BASE + (1 << 30) + g.size();
            let block = if g == crate::Granule::K4 { 1 << 30 } else { 32 << 20 };
            let (va, r) = mmio_range(g, next, pa, pa, 1 << 40).unwrap();
            assert_eq!(va, next.next_multiple_of(block));
            assert_eq!((r.start, r.end), (pa, 1 << 40));
            let (va, r) = mmio_range(g, next, pa + 3 * g.size() + 1, block, 1 << 40).unwrap();
            assert!(va >= next && va - next < block);
            assert_eq!(va % block, r.start % block);
            assert_eq!(r.size(), block + g.size());
            assert!(mmio_range(g, next, pa, pa + 1, 1 << 40).is_none());
            assert!(mmio_range(g, next, u64::MAX - 1, 1, u64::MAX).is_none());
            assert!(mmio_range(g, next, u64::MAX - 1, 4, u64::MAX).is_none());
            assert!(mmio_range(g, next, 0, 0, 1 << 48).is_none());
            let last = MMIO_BASE + MMIO_SIZE - g.size();
            assert_eq!(mmio_range(g, last, 3, 5, 1 << 40).unwrap().0, last);
            assert!(mmio_range(g, last, 3, g.size(), 1 << 40).is_none());
        }
    }

    #[test]
    fn stack_bit_tells_stack_from_guard() {
        let bit = |a: u64| a & STACK_SIZE != 0;
        for index in [0u64, 1, 127] {
            let (lo, hi) = stack_slot(index);
            assert_eq!(lo % (2 * STACK_SIZE), STACK_SIZE, "верхняя половина блока");
            assert!(hi <= STACKS_BASE + STACKS_SIZE);
            // Внутри стека бит — 1, во всей защитной половине под ним — 0.
            assert!(bit(lo) && bit(hi - 16));
            assert!(!bit(lo - 16) && !bit(lo - STACK_SIZE));
        }
        assert_eq!(stack_slot(1).0 - stack_slot(0).1, STACK_SLOT - STACK_SIZE);
    }

    #[test]
    fn kaslr_is_aligned_and_bounded() {
        for seed in [0u64, 1, 12345, u64::MAX] {
            let off = kaslr_offset(seed, 0x60000);
            assert_eq!(off % KASLR_ALIGN, 0);
            assert!(off + 0x60000 <= IMAGE_SPAN);
        }
        assert_eq!(kaslr_offset(0, 0x60000), 0);
        assert_eq!(
            linear_offset(0x4000_0000).wrapping_add(0x4000_0000),
            LINEAR_BASE
        );
    }
}
