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
/// Окно отображений MMIO (ioremap).
pub const MMIO_BASE: u64 = 0xffff_f000_0000_0000;
pub const MMIO_SIZE: u64 = 1 << 36;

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
