// SPDX-License-Identifier: Apache-2.0
//! Линии прерываний устройств из DT (AUD2-01). DT — недоверенный ввод: два устройства с одним
//! SPI или устройство на линии, которую уже держит ядро (очереди событий SMMU, консоль), дали
//! бы драйверу чужие прерывания — привязка забрала бы линию, а её снятие выключило бы её и у
//! владельца. Такие устройства драйверам не отдаются.

/// SPI начинаются с 32: меньшие — SGI и PPI ЦП-ядер, у устройства это «линии нет».
pub const SPI_BASE: u32 = 32;

/// Устройства, чьи линии отвергнуты: SPI совпадает с линией ядра (`kernel`) или с SPI
/// устройства раньше по списку (первое — остаётся). Ответ — маска: бит `i` — устройство `i`
/// (устройств не больше 64, дальше — отвергаются все: по построению их столько не бывает).
pub fn conflicts(lines: &[u32], kernel: &[u32]) -> u64 {
    let mut rejected = 0u64;
    for (i, &line) in lines.iter().enumerate() {
        if i >= 64 {
            break;
        }
        if line < SPI_BASE {
            continue;
        }
        let earlier = lines[..i]
            .iter()
            .enumerate()
            .any(|(j, &l)| l == line && rejected & (1 << j) == 0);
        if kernel.contains(&line) || earlier {
            rejected |= 1 << i;
        }
    }
    rejected
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prove-It (AUD2-01): второе устройство с тем же SPI отвергнуто, первое — нет; линия ядра
    /// (SMMU) никому из устройств не отдаётся.
    #[test]
    fn shared_spi_keeps_the_first_device() {
        assert_eq!(conflicts(&[48, 49, 48, 50], &[]), 0b0100);
    }

    #[test]
    fn kernel_line_is_never_given_to_a_device() {
        assert_eq!(conflicts(&[48, 106, 49], &[106, 107]), 0b010);
    }

    /// Третье с тем же SPI сравнивается с принятым первым, а не с отвергнутым вторым.
    #[test]
    fn three_way_share() {
        assert_eq!(conflicts(&[60, 60, 60], &[]), 0b110);
    }

    #[test]
    fn devices_without_a_line_never_conflict() {
        assert_eq!(conflicts(&[0, 0, 5, 5], &[0]), 0);
    }
}
