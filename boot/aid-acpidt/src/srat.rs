// SPDX-License-Identifier: Apache-2.0
//! SRAT (ACPI 6.6 §5.2.16). Порядок записей не связан с порядком ЦП и ITS в MADT.
//! https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html

use super::{MAX_CPUS, MAX_ITS, Name, Writer, u32_at, u64_at};

const MAX_RANGES: usize = 64;

#[derive(Clone, Copy, Default)]
struct Range {
    base: u64,
    size: u64,
    domain: u32,
}

pub(super) struct Affinity {
    pub(super) cpus: [Option<u32>; MAX_CPUS],
    pub(super) its: [Option<u32>; MAX_ITS],
    memory: [Range; MAX_RANGES],
    count: usize,
}

fn assign(ids: &[u32], slots: &mut [Option<u32>], id: u32, domain: u32) -> Option<()> {
    let Some(i) = ids.iter().position(|v| *v == id) else {
        // Например, отключённое в MADT ядро.
        return Some(());
    };
    if ids[i + 1..].contains(&id) || slots[i].replace(domain).is_some() {
        return None;
    }
    Some(())
}

impl Affinity {
    pub(super) fn read(t: &[u8], uids: &[u32], its_ids: &[u32]) -> Option<Self> {
        let mut a = Self {
            cpus: [None; MAX_CPUS],
            its: [None; MAX_ITS],
            memory: [Range::default(); MAX_RANGES],
            count: 0,
        };
        let mut entries = t.get(48..)?;
        while !entries.is_empty() {
            let len = usize::from(*entries.get(1)?);
            if len < 2 {
                return None;
            }
            let e = entries.split_off(..len)?;
            match e[0] {
                1 if len >= 40 => {
                    // Только включённая обычная память. Постоянная память и участки
                    // горячего подключения требуют отдельного учёта.
                    if u32_at(e, 28) & 7 != 1 {
                        continue;
                    }
                    let (base, size) = (u64_at(e, 8), u64_at(e, 16));
                    let end = base.checked_add(size)?;
                    if size == 0
                        || a.memory[..a.count]
                            .iter()
                            .any(|r| r.base < end && base < r.base + r.size)
                    {
                        return None;
                    }
                    *a.memory.get_mut(a.count)? = Range {
                        base,
                        size,
                        domain: u32_at(e, 2),
                    };
                    a.count += 1;
                }
                3 if len >= 18 => {
                    if u32_at(e, 10) & 1 != 0 {
                        assign(uids, &mut a.cpus, u32_at(e, 6), u32_at(e, 2))?;
                    }
                }
                4 if len >= 12 => assign(its_ids, &mut a.its, u32_at(e, 8), u32_at(e, 2))?,
                1 | 3 | 4 => return None,
                _ => {}
            }
        }
        // Противоречивая или неполная карта не должна мешать запуску без NUMA.
        a.cpus[..uids.len()]
            .iter()
            .all(Option::is_some)
            .then_some(a)
    }

    /// Отдельные участки нужны для топологии. Для аллокатора ядро по-прежнему
    /// использует только свободные участки из карты UEFI (Platform::apply_boot_info).
    pub(super) fn write_memory(&self, w: &mut Writer<'_>) {
        for r in &self.memory[..self.count] {
            w.begin(Name::new().at("memory@", r.base).as_str());
            w.strs("device_type", &["memory"]);
            w.reg(&[(r.base, r.size)]);
            w.cells("numa-node-id", &[r.domain]);
            w.end();
        }
    }
}
