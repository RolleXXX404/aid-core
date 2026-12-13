// SPDX-License-Identifier: Apache-2.0
//! Случайность для KASLR (раздел 5.5): RNDRRS → `/chosen/kaslr-seed` и
//! `/chosen/rng-seed` из DT → счётчик (слабый источник, его видно в сводке).

#![forbid(unsafe_code)]
use aid_fdt::Fdt;
use aid_hwgraph::{Feature, FeatureSet};

use crate::{arch, bootargs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Rndr,
    Loader,
    Dt,
    Counter,
    Off,
}

impl Source {
    pub const fn name(self) -> &'static str {
        match self {
            Source::Rndr => "rndr",
            Source::Loader => "loader",
            Source::Dt => "dt",
            Source::Counter => "counter",
            Source::Off => "off",
        }
    }
}

/// SplitMix64: перемешивание, чтобы и слабые источники давали равномерный сдвиг.
const fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Зерно сдвига и его источник; `aid.kaslr=0` — без сдвига.
pub fn seed(fdt: &Fdt<'_>, features: FeatureSet, loader: Option<[u8; 32]>) -> (u64, Source) {
    if !bootargs::kaslr_enabled() {
        return (0, Source::Off);
    }
    let mut acc = mix(arch::counter());
    if features.contains(Feature::Rng) {
        for _ in 0..8 {
            if let Some(r) = arch::random() {
                return (mix(acc ^ r), Source::Rndr);
            }
        }
    }
    // Зерно загрузчика (`EFI_RNG_PROTOCOL`, раздел 5.5) — после RNDR.
    if let Some(seed) = loader {
        for chunk in seed.chunks(8) {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(chunk);
            acc = mix(acc ^ u64::from_le_bytes(bytes));
        }
        return (acc, Source::Loader);
    }
    let mut found = false;
    if let Some(chosen) = fdt.find_node("/chosen") {
        if let Some(v) = chosen.property("kaslr-seed").and_then(|p| p.as_u64()) {
            acc = mix(acc ^ v);
            found = true;
        }
        if let Some(p) = chosen.property("rng-seed") {
            for chunk in p.value.chunks(8) {
                let mut bytes = [0u8; 8];
                bytes[..chunk.len()].copy_from_slice(chunk);
                acc = mix(acc ^ u64::from_le_bytes(bytes));
                found = true;
            }
        }
    }
    (acc, if found { Source::Dt } else { Source::Counter })
}
