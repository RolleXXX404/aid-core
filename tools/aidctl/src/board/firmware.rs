// SPDX-License-Identifier: Apache-2.0
//! Сопоставление клиентов SMMUv3 и резервов прошивки в двух деревьях.
//! Читаем только описания из файлов. Значения из IORT не доказывают,
//! что контроллер сейчас включён или что поток обращается к памяти.
use super::{Fdt, Json, Report};
use aid_fdt::Node;

const COMPAT: &str = "aid,firmware-smmu-v3";
type Span = (u64, u64);

#[derive(Debug, PartialEq, Eq)]
struct Client {
    ids: Vec<[u32; 2]>,
    path: Option<String>,
    flags: Option<u32>,
    memory: Vec<(u32, Span)>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Unit {
    phandle: u32,
    regs: Span,
    clients: Vec<Client>,
}

fn span(n: Node<'_>) -> Result<Span, &'static str> {
    let mut regs = n.reg();
    let (base, size) = regs.next().ok_or("нет reg в описании SMMU или резерва")?;
    if size == 0
        || base.checked_add(size).is_none()
        || regs.next().is_some()
        || n.property("reg").is_none_or(|p| p.value.len() != 16)
    {
        return Err("некорректный диапазон SMMU или резерва");
    }
    Ok((base, size))
}

fn client(n: Node<'_>, reserved: &[(u32, Span)]) -> Result<Client, &'static str> {
    let ranges = n
        .property("aid,stream-ranges")
        .ok_or("нет диапазонов SID")?;
    if ranges.value.len() > 64 * 8 {
        return Err("слишком много диапазонов SID");
    }
    let cells = ranges.cells().collect::<Vec<_>>();
    let (ids, tail) = cells.as_chunks::<2>();
    if !(1..=64).contains(&ids.len())
        || !tail.is_empty()
        || ranges.value.len() != 8 * ids.len()
        || ids
            .iter()
            .any(|&[sid, len]| len == 0 || u64::from(sid) + u64::from(len) > 1 << 32)
    {
        return Err("некорректные диапазоны SID");
    }
    let mut memory = Vec::new();
    let (path, flags) = match (
        n.property("aid,acpi-path"),
        n.property("memory-region"),
        n.property("aid,rmr-flags"),
    ) {
        (Some(p), None, None) => {
            let path = p.as_str().ok_or("нет пути ACPI")?;
            if !path.starts_with('\\')
                || p.value.len() != path.len() + 1
                || p.value.last() != Some(&0)
            {
                return Err("некорректный путь ACPI");
            }
            (Some(path.to_owned()), None)
        }
        (None, Some(refs), Some(flags)) => {
            if !(4..=64).contains(&refs.value.len()) || !refs.value.len().is_multiple_of(4) {
                return Err("некорректный список ссылок RMR");
            }
            for ph in refs.cells() {
                let item = reserved
                    .iter()
                    .find(|r| r.0 == ph)
                    .ok_or("нет соответствующего резерва RMR")?;
                memory.push(*item);
            }
            (None, Some(flags.as_u32().ok_or("некорректные флаги RMR")?))
        }
        _ => return Err("неоднозначный владелец потока SMMU"),
    };
    Ok(Client {
        ids: ids.to_vec(),
        path,
        flags,
        memory,
    })
}

pub(super) fn units(dtb: &[u8]) -> Result<Vec<Unit>, &'static str> {
    let f = Fdt::new(dtb).map_err(|_| "неверное дерево устройств")?;
    if f.find_compatible(COMPAT).is_none() {
        return Ok(Vec::new());
    }
    let mut reserved = Vec::new();
    if let Some(parent) = f.find_node("/reserved-memory") {
        for n in parent.children() {
            if let Some(ph) = n.phandle() {
                if matches!(ph, 0 | u32::MAX)
                    || reserved.len() >= 16
                    || reserved.iter().any(|&(id, _)| id == ph)
                {
                    return Err("неоднозначные ссылки RMR");
                }
                reserved.push((ph, span(n)?));
            }
        }
    }
    let mut found = Vec::new();
    for n in f
        .nodes()
        .map(|e| e.node)
        .filter(|n| n.is_compatible(COMPAT))
    {
        let phandle = n.phandle().ok_or("нет phandle SMMU")?;
        let regs = span(n)?;
        if n.is_compatible("arm,smmu-v3")
            || n.property("status").map(|p| p.value) != Some(b"reserved\0".as_slice())
            || matches!(phandle, 0 | u32::MAX)
            || found.len() >= 4
            || found
                .iter()
                .any(|u: &Unit| u.phandle == phandle || u.regs.0 == regs.0)
            || reserved.iter().any(|&(id, _)| id == phandle)
            || regs.1 != 0x2_0000
        {
            return Err("неоднозначное владение SMMU");
        }
        let mut clients = Vec::new();
        for c in n.children() {
            if clients.len() >= 128 {
                return Err("слишком много клиентов SMMU");
            }
            clients.push(client(c, &reserved)?);
        }
        if clients.is_empty() {
            return Err("нет клиентов SMMU прошивки");
        }
        found.push(Unit {
            phandle,
            regs,
            clients,
        });
    }
    Ok(found)
}

impl Unit {
    pub(super) fn report(&self, r: &mut Report) -> Json {
        let mut components = 0;
        let mut rmr = 0;
        let mut clients = Vec::new();
        for c in &self.clients {
            if c.path.is_some() {
                components += 1;
            } else {
                rmr += 1;
            }
            let streams = c
                .ids
                .iter()
                .map(|&[sid, count]| Json::obj().with("first", sid).with("count", count))
                .collect::<Vec<_>>();
            let memory = c
                .memory
                .iter()
                .map(|&(ph, (base, size))| {
                    Json::obj()
                        .with("phandle", ph)
                        .with("base", base)
                        .with("size", size)
                })
                .collect::<Vec<_>>();
            clients.push(
                Json::obj()
                    .with("acpi", c.path.as_deref())
                    .with("streams", streams)
                    .with("rmr_flags", c.flags)
                    .with("memory", memory),
            );
        }
        r.ok(
            "SMMU прошивки",
            format!(
                "{:#x}, компонентов {components}, узлов RMR {rmr}",
                self.regs.0
            ),
        );
        Json::obj()
            .with("base", self.regs.0)
            .with("size", self.regs.1)
            .with("phandle", self.phandle)
            .with("clients", clients)
    }
}

#[cfg(test)]
#[path = "../../../../kernel/fdt/src/builder.rs"]
mod dt;

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(status: &str, region: u32, range: &[u32]) -> Vec<u8> {
        dt::Builder::new()
            .reserve(0x8480_0000, 0x80_0000)
            .begin("")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("reserved-memory")
            .cells("#address-cells", &[2])
            .cells("#size-cells", &[2])
            .begin("rmr@84800000")
            .cells("reg", &[0, 0x8480_0000, 0, 0x80_0000])
            .cells("phandle", &[512])
            .end()
            .end()
            .nop()
            .begin("iommu@b1b0000")
            .strs("compatible", &[COMPAT])
            .strs("status", &[status])
            .cells("phandle", &[33])
            .cells("reg", &[0, 0x0b1b_0000, 0, 0x2_0000])
            .begin("client-1")
            .strs("aid,acpi-path", &["\\_SB_.DPU1"])
            .cells("aid,stream-ranges", &[6, 2])
            .end()
            .begin("client-2")
            .cells("memory-region", &[region])
            .cells("aid,rmr-flags", &[0x11])
            .cells("aid,stream-ranges", range)
            .end()
            .end()
            .end()
            .finish()
    }

    #[test]
    fn only_reserved_units_and_resolved_memory() {
        assert!(units(&dt::qemu_virt_like()).unwrap().is_empty());
        let valid = tree("reserved", 512, &[6, 1, 7, 1]);
        let got = units(&valid).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].clients[0].ids, [[6, 2]]);
        assert_eq!(got[0].clients[1].memory, [(512, (0x8480_0000, 0x80_0000))]);
        for bad in [
            tree("okay", 512, &[6, 2]),
            tree("reserved", 33, &[6, 2]),
            tree("reserved", 513, &[6, 2]),
            tree("reserved", 512, &[6]),
            tree("reserved", 512, &[6, 0]),
            tree("reserved", 512, &[u32::MAX, 2]),
        ] {
            assert!(units(&bad).is_err());
        }
        aid_mutfuzz::run(
            "board-firmware",
            &[valid],
            2000,
            aid_mutfuzz::as_is,
            |data| {
                let Ok(found) = units(data) else {
                    return;
                };
                assert!(found.len() <= 4);
                for u in &found {
                    assert!(u.regs.0.checked_add(u.regs.1).is_some());
                    for c in &u.clients {
                        assert_eq!(c.flags.is_some(), !c.memory.is_empty());
                        assert_eq!(c.path.is_some(), c.memory.is_empty());
                        assert!(
                            c.ids
                                .iter()
                                .all(|&[a, n]| n != 0 && u64::from(a) + u64::from(n) <= 1 << 32)
                        );
                    }
                }
            },
        );
    }
}
