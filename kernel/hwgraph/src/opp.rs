// SPDX-License-Identifier: Apache-2.0
//! Заявленные ёмкость и динамическая мощность одного ЦП на OPP (ADR 138).
//! Частоты в Гц. Калибровка загрузки использует свою шкалу (ADR 052).

/// Декларация одного ЦП. Несколько ЦП могут делить частоту, но иметь разные DMIPS/МГц.
#[derive(Clone, Copy, Debug)]
pub struct CpuPeak {
    pub dmips: u32,
    pub max_hz: u64,
}

impl CpuPeak {
    fn score(self) -> u128 {
        u128::from(self.dmips) * u128::from(self.max_hz)
    }
}

/// Общий максимум произведения capacity-dmips-mhz на частоту.
#[derive(Clone, Copy, Debug)]
pub struct CapacityScale(u128);

impl CapacityScale {
    /// Шкала определена, только если известны максимумы всех ЦП.
    pub fn new(peaks: impl IntoIterator<Item = CpuPeak>) -> Option<Self> {
        let mut best = 0;
        for cpu in peaks {
            let score = cpu.score();
            if score == 0 {
                return None;
            }
            best = best.max(score);
        }
        (best > 0).then_some(Self(best))
    }

    /// Ёмкость OPP на шкале 0..=1024. Округление только после масштабирования
    /// частотой. Произведение u32 × u64 × 1024 занимает до 106 бит.
    pub fn capacity(self, cpu: CpuPeak, hz: u64) -> Option<u16> {
        if hz == 0 || hz > cpu.max_hz || cpu.dmips == 0 || cpu.score() > self.0 {
            return None;
        }
        let score = u128::from(cpu.dmips) * u128::from(hz);
        Some(((score * 1024 + self.0 / 2) / self.0) as u16)
    }
}

/// P ≈ C × V² × f. В DT коэффициент C задан в мкВт/(МГц·В²).
/// Три перевода из Гц и мкВ дают общий делитель 10¹⁸.
pub fn dynamic_microwatts(coefficient: u32, microvolts: u32, hz: u64) -> Option<u64> {
    const DIVISOR: u128 = 1_000_000_000_000_000_000;
    if coefficient == 0 || microvolts == 0 || hz == 0 {
        return None;
    }
    let cv2 = u128::from(coefficient) * u128::from(microvolts).pow(2);
    let scaled = cv2.checked_mul(u128::from(hz))?.checked_add(DIVISOR / 2)?;
    (scaled / DIVISOR).try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scale_uses_all_peaks_and_rounds_once() {
        let little = CpuPeak {
            dmips: 530,
            max_hz: 1_800_000_000,
        };
        let big = CpuPeak {
            dmips: 1024,
            max_hz: 2_400_000_000,
        };
        let s = CapacityScale::new([little, big]).unwrap();
        assert_eq!(s.capacity(little, little.max_hz), Some(398));
        // Если заранее округлить 397,5 до 398, при 1608 МГц получится 356.
        assert_eq!(s.capacity(little, 1_608_000_000), Some(355));
        assert_eq!(s.capacity(big, big.max_hz), Some(1024));
        // По общей шкале такая ёмкость допустима, по частоте малого ЦП — нет.
        assert_eq!(s.capacity(little, little.max_hz + 1), None);
        assert_eq!(s.capacity(big, 0), None);
        let widest = CpuPeak {
            dmips: u32::MAX,
            max_hz: u64::MAX,
        };
        assert_eq!(s.capacity(widest, 1), None);
        let s = CapacityScale::new([widest]).unwrap();
        assert_eq!(s.capacity(widest, u64::MAX), Some(1024));
        assert!(CapacityScale::new([]).is_none());
        assert!(CapacityScale::new([big, CpuPeak { dmips: 0, ..little }]).is_none());
        assert!(CapacityScale::new([CpuPeak { max_hz: 0, ..big }]).is_none());
    }

    #[test]
    fn microwatts_use_hz_and_target_voltage_without_truncation() {
        assert_eq!(
            dynamic_microwatts(228, 950_000, 1_800_000_000),
            Some(370_386)
        );
        assert_eq!(dynamic_microwatts(1, 1_000_000, 1_500_000), Some(2));
        assert_eq!(dynamic_microwatts(1, 1_000_000, 1_499_999), Some(1));
        assert_eq!(dynamic_microwatts(0, 1, 1), None);
        assert_eq!(dynamic_microwatts(u32::MAX, u32::MAX, u64::MAX), None);
        assert_eq!(dynamic_microwatts(u32::MAX, u32::MAX, 1_000_000_000), None);
    }
}
