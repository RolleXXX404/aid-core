// SPDX-License-Identifier: Apache-2.0
//! Учёт всех SMMUv3 из дерева, включая занятые прошивкой.
#![forbid(unsafe_code)]
use aid_fdt::Fdt;

/// SMMUv3 из DT (`arm,smmu-v3`, раздел 12.5).
#[derive(Clone, Copy, Debug, Default)]
pub struct Smmu {
    pub base: u64,
    pub size: u64,
    pub phandle: u32,
    /// Другой клиент использует контроллер или формат маршрута
    /// неизвестен. Регистры остаются за прошивкой.
    pub foreign: bool,
    /// `dma-coherent`: таблицы и очереди SMMU читает когерентно с кэшами ЦП.
    pub coherent: bool,
    /// INTID линий `eventq` и `gerror` (SPI, фронт); 0 — нет в DT.
    pub eventq: u32,
    pub gerror: u32,
}

pub const MAX_SMMUS: usize = 4;

/// SPI из тройки ячеек GIC (тип, номер, флаги): INTID; иное (недоверенный DT) — `None`.
fn spi(kind: u32, num: u32) -> Option<u32> {
    (kind == 0)
        .then(|| num.checked_add(32))
        .flatten()
        .filter(|&i| i < 1020)
}

/// SMMUv3 из DT: регистры, когерентность, линии событий и глобальных ошибок.
pub fn find_smmus(fdt: &Fdt<'_>) -> ([Smmu; MAX_SMMUS], usize) {
    let mut out = [Smmu::default(); MAX_SMMUS];
    let mut n = 0;
    for node in fdt.nodes().map(|e| e.node) {
        let firmware = node.is_compatible("aid,firmware-smmu-v3");
        if !firmware && !node.is_compatible("arm,smmu-v3") {
            continue;
        }
        if n == MAX_SMMUS {
            for u in &mut out {
                u.foreign = true;
            }
            break;
        }
        let Some((base, size)) = node.reg().next().filter(|&(_, size)| size != 0) else {
            continue;
        };
        let phandle = node.phandle().unwrap_or(0);
        // Если есть другие потребители или неизвестная раскладка,
        // изменение CR0 могло бы оборвать их действующую трансляцию.
        let foreign = firmware
            || !node.is_enabled()
            || node.property("#iommu-cells").and_then(|v| v.as_u32()) != Some(1)
            || fdt.nodes().map(|e| e.node).any(|d| {
                d.property("iommus")
                    .is_some_and(|p| p.cells().any(|v| v == phandle))
                    || (!d.is_compatible("pci-host-ecam-generic")
                        && d.property("iommu-map")
                            .is_some_and(|p| p.cells().any(|v| v == phandle)))
            });
        let mut s = Smmu {
            base,
            size,
            phandle,
            foreign,
            coherent: node.property("dma-coherent").is_some(),
            ..Smmu::default()
        };
        if let (Some(names), Some(irqs)) = (
            node.property("interrupt-names"),
            node.property("interrupts"),
        ) {
            let mut cells = irqs.cells();
            for name in names.strings() {
                let (Some(kind), Some(num), Some(_flags)) =
                    (cells.next(), cells.next(), cells.next())
                else {
                    break;
                };
                match name {
                    "eventq" => s.eventq = spi(kind, num).unwrap_or(0),
                    "gerror" => s.gerror = spi(kind, num).unwrap_or(0),
                    _ => {}
                }
            }
        }
        out[n] = s;
        n += 1;
    }
    (out, n)
}
