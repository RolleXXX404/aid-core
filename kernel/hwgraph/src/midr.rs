// SPDX-License-Identifier: Apache-2.0
//! MIDR_EL1: производитель, модель и ревизия ЦП-ядра.

use core::fmt;

/// Значение MIDR_EL1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Midr(pub u64);

impl Midr {
    pub const fn implementer(self) -> u8 {
        (self.0 >> 24) as u8
    }

    pub const fn variant(self) -> u8 {
        ((self.0 >> 20) & 0xf) as u8
    }

    pub const fn part(self) -> u16 {
        ((self.0 >> 4) & 0xfff) as u16
    }

    pub const fn revision(self) -> u8 {
        (self.0 & 0xf) as u8
    }

    /// Модель без variant/revision — ключ для классов и таблиц эррат.
    pub const fn model(self) -> u32 {
        (self.0 as u32) & 0xff00_fff0
    }

    /// Название производителя по полю Implementer.
    pub const fn implementer_name(self) -> &'static str {
        match self.implementer() {
            0x00 => "программная модель",
            0x41 => "Arm",
            0x42 => "Broadcom",
            0x43 => "Cavium",
            0x46 => "Fujitsu",
            0x48 => "HiSilicon",
            0x4e => "NVIDIA",
            0x50 => "APM",
            0x51 => "Qualcomm",
            0x53 => "Samsung",
            0x61 => "Apple",
            0x6d => "Microsoft",
            0xc0 => "Ampere",
            _ => "неизвестный производитель",
        }
    }

    /// Название модели, если она есть в таблице.
    pub const fn part_name(self) -> Option<&'static str> {
        let name = match (self.implementer(), self.part()) {
            (0x41, 0xd03) => "Cortex-A53",
            (0x41, 0xd04) => "Cortex-A35",
            (0x41, 0xd05) => "Cortex-A55",
            (0x41, 0xd07) => "Cortex-A57",
            (0x41, 0xd08) => "Cortex-A72",
            (0x41, 0xd09) => "Cortex-A73",
            (0x41, 0xd0a) => "Cortex-A75",
            (0x41, 0xd0b) => "Cortex-A76",
            (0x41, 0xd0c) => "Neoverse-N1",
            (0x41, 0xd0d) => "Cortex-A77",
            (0x41, 0xd0e) => "Cortex-A76AE",
            (0x41, 0xd40) => "Neoverse-V1",
            (0x41, 0xd41) => "Cortex-A78",
            (0x41, 0xd42) => "Cortex-A78AE",
            (0x41, 0xd44) => "Cortex-X1",
            (0x41, 0xd46) => "Cortex-A510",
            (0x41, 0xd47) => "Cortex-A710",
            (0x41, 0xd48) => "Cortex-X2",
            (0x41, 0xd49) => "Neoverse-N2",
            (0x41, 0xd4a) => "Neoverse-E1",
            (0x41, 0xd4b) => "Cortex-A78C",
            (0x41, 0xd4c) => "Cortex-X1C",
            (0x41, 0xd4d) => "Cortex-A715",
            (0x41, 0xd4e) => "Cortex-X3",
            (0x41, 0xd4f) => "Neoverse-V2",
            (0x41, 0xd80) => "Cortex-A520",
            (0x41, 0xd81) => "Cortex-A720",
            (0x41, 0xd82) => "Cortex-X4",
            (0x41, 0xd84) => "Neoverse-V3",
            (0x41, 0xd85) => "Cortex-X925",
            (0x41, 0xd87) => "Cortex-A725",
            (0x41, 0xd8e) => "Neoverse-N3",
            (0x61, 0x022) => "Apple M1 Icestorm",
            (0x61, 0x023) => "Apple M1 Firestorm",
            (0x61, 0x032) => "Apple M2 Blizzard",
            (0x61, 0x033) => "Apple M2 Avalanche",
            (0x51, 0x001) => "Qualcomm Oryon",
            (0xc0, 0xac3) => "AmpereOne",
            (0x48, 0xd01) => "HiSilicon TSV110",
            (0x46, 0x001) => "Fujitsu A64FX",
            (0x4e, 0x004) => "NVIDIA Carmel",
            (0x6d, 0xd49) => "Azure Cobalt 100",
            // QEMU `-cpu max`: Implementer 0 («для ПО»), PartNum 'Q'.
            (0x00, 0x051) => "QEMU max",
            _ => return None,
        };
        Some(name)
    }
}

impl fmt::Display for Midr {
    /// `Cortex-A53 r0p4`, а для неизвестной модели — `Arm 0xd99 r1p0`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.part_name() {
            Some(name) => f.write_str(name)?,
            None => write!(f, "{} {:#05x}", self.implementer_name(), self.part())?,
        }
        write!(f, " r{}p{}", self.variant(), self.revision())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_cortex_a53() {
        let m = Midr(0x410f_d034);
        assert_eq!(m.implementer(), 0x41);
        assert_eq!(m.part(), 0xd03);
        assert_eq!((m.variant(), m.revision()), (0, 4));
        assert_eq!(m.to_string(), "Cortex-A53 r0p4");
    }

    #[test]
    fn unknown_part_and_qemu_max() {
        assert_eq!(Midr(0x411f_d991).to_string(), "Arm 0xd99 r1p1");
        assert_eq!(Midr(0x000f_0510).to_string(), "QEMU max r0p0");
    }

    #[test]
    fn model_ignores_revision() {
        assert_eq!(Midr(0x410f_d034).model(), Midr(0x412f_d031).model());
    }
}
