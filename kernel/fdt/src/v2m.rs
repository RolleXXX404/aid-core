// SPDX-License-Identifier: Apache-2.0
//! Стандартное окно GICv2m под корневым GICv2 с тождественным ranges.
#![forbid(unsafe_code)]

use super::{Fdt, Node};

pub const SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub base: u64,
    pub phandle: u32,
}

fn enabled(n: Node<'_>) -> bool {
    n.property("status")
        .is_none_or(|p| matches!(p.value, b"ok\0" | b"okay\0"))
}

/// Без трансляции шины адрес относится к физическому пространству.
/// Не принимаем несовпадающие или неполные описания регистров.
pub fn discover(fdt: &Fdt<'_>) -> Option<Frame> {
    let v2 = [
        "arm,gic-400",
        "arm,cortex-a15-gic",
        "arm,cortex-a9-gic",
        "arm,gic-v2",
    ];
    let mut parents = fdt
        .root()
        .children()
        .filter(|n| enabled(*n) && v2.iter().any(|name| n.is_compatible(name)));
    let gic = parents.next()?;
    if parents.next().is_some()
        || !gic.property("ranges")?.value.is_empty()
        || !gic.property("interrupt-controller")?.value.is_empty()
    {
        return None;
    }
    let mut list = gic
        .children()
        .filter(|n| enabled(*n) && n.is_compatible("arm,gic-v2m-frame"));
    let n = list.next()?;
    if list.next().is_some()
        || !n.property("msi-controller")?.value.is_empty()
        || n.property("arm,msi-base-spi").is_some()
        || n.property("arm,msi-num-spis").is_some()
    {
        return None;
    }
    let cells = gic.cells();
    if !(1..=2).contains(&cells.address)
        || !(1..=2).contains(&cells.size)
        || n.property("reg")?.value.len() != 4 * (cells.address + cells.size) as usize
    {
        return None;
    }
    let (base, size) = n.reg().next()?;
    let end = base.checked_add(size)?;
    let phandle = n.phandle()?;
    if size != SIZE
        || base == 0
        || !base.is_multiple_of(SIZE)
        || matches!(phandle, 0 | u32::MAX)
        || gic
            .reg()
            .any(|(a, len)| a.checked_add(len).is_none_or(|b| base < b && a < end))
        || fdt
            .nodes()
            .filter(|e| e.node.phandle() == Some(phandle))
            .count()
            != 1
    {
        return None;
    }
    Some(Frame { base, phandle })
}
