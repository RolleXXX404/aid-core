// SPDX-License-Identifier: Apache-2.0
//! У одного хоста PCI и устройств платформы свои SMMU, как на CIX P1.
use super::*;

const AUX: u32 = 236;
const NAMED: usize = AUX as usize + 68;
const RMR: usize = NAMED + 60;

fn shared_table() -> Vec<u8> {
    let mut t = iort();
    t[8] = 5;
    t[36] = 6;
    assert_eq!(t.len(), AUX as usize);
    // Отдельная SMMU без маршрутов MSI.
    t.extend_from_within(72..140);
    let s = &mut t[AUX as usize..];
    s[1] = 68;
    s[4] = 3;
    s[8..16].fill(0);
    s[16..24].copy_from_slice(&0x0b1b_0000u64.to_le_bytes());
    // Named Component, выход к SMMU по Single Mapping.
    let mut dev = [0; 60];
    dev[..2].copy_from_slice(&[1, 60]);
    dev[4] = 4;
    dev[8] = 1;
    dev[12] = 40;
    dev[29..40].copy_from_slice(b"\\_SB_.DPU0\0");
    dev[52..56].copy_from_slice(&AUX.to_le_bytes());
    dev[56] = 1;
    t.extend_from_slice(&dev);
    // RMR с одним ID и одним 20-байтным описателем диапазона.
    let mut r = [0; 68];
    r[..5].copy_from_slice(&[6, 68, 0, 3, 5]);
    r[8] = 1;
    r[12] = 28;
    r[16] = 0x11;
    r[20] = 1;
    r[24] = 48;
    r[40..44].copy_from_slice(&AUX.to_le_bytes());
    r[44] = 1;
    r[48..56].copy_from_slice(&0x8480_0000u64.to_le_bytes());
    r[56..64].copy_from_slice(&0x80_0000u64.to_le_bytes());
    t.extend_from_slice(&r);
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    fix_sum(&mut t, 9);
    t
}

pub(super) fn reserved(fdt: &Fdt<'_>) -> Vec<(u64, u64)> {
    fdt.find_node("/reserved-memory")
        .unwrap()
        .children()
        .flat_map(|n| n.reg())
        .collect()
}

#[test]
fn rmr_survives_even_without_pci_enumeration() {
    for include_mcfg in [false, true] {
        let mut tables = pci_tables();
        tables[0] = shared_table();
        if !include_mcfg {
            tables.retain(|t| !t.starts_with(b"MCFG"));
        }
        let blob = dt(&firmware(&tables));
        let fdt = Fdt::new(&blob).unwrap();
        assert_eq!(reserved(&fdt), [(0x8480_0000, 0x80_0000)]);
        let aux = fdt.find_compatible("aid,firmware-smmu-v3").unwrap();
        assert!(!aux.is_enabled());
        assert_eq!(aux.reg().next(), Some((0x0b1b_0000, 0x2_0000)));
        assert!(aux.property("interrupts").is_none());
        let clients = aux.children().collect::<Vec<_>>();
        assert_eq!(clients.len(), 2);
        assert_eq!(
            clients[0].property("aid,acpi-path").unwrap().as_str(),
            Some("\\_SB_.DPU0")
        );
        for n in &clients {
            assert!(n.property("aid,stream-ranges").unwrap().cells().eq([0, 1]));
        }
        let region = clients[1]
            .property("memory-region")
            .unwrap()
            .as_u32()
            .unwrap();
        assert_eq!(
            fdt.node_by_phandle(region).unwrap().reg().next(),
            Some((0x8480_0000, 0x80_0000))
        );
        assert_eq!(
            clients[1].property("aid,rmr-flags").unwrap().as_u32(),
            Some(0x11)
        );
        let smmus: Vec<_> = fdt
            .nodes()
            .map(|e| e.node)
            .filter(|n| n.is_compatible("arm,smmu-v3"))
            .map(|n| n.reg().next().unwrap().0)
            .collect();
        assert_eq!(
            smmus,
            if include_mcfg {
                vec![0x905_0000]
            } else {
                vec![]
            }
        );
        assert_eq!(
            fdt.find_compatible("pci-host-ecam-generic").is_some(),
            include_mcfg
        );
    }
}

#[test]
fn shared_controller_has_no_pci_route_and_keeps_each_clients_streams() {
    let mut t = shared_table();
    // Оба клиента первой SMMU исключают выдачу её корня PCI.
    for off in [NAMED + 52, RMR + 40] {
        t[off..off + 4].copy_from_slice(&72u32.to_le_bytes());
    }
    // Named Component использует 0x42..=0x44. RMR привязан только к 0x43.
    t[NAMED + 44] = 2;
    t[NAMED + 48] = 0x42;
    t[NAMED + 56] = 0;
    t[RMR + 36] = 0x43;
    fix_sum(&mut t, 9);
    let mut tables = pci_tables();
    tables[0] = t;
    let blob = dt(&firmware(&tables));
    let fdt = Fdt::new(&blob).unwrap();
    assert!(fdt.find_compatible("pci-host-ecam-generic").is_none());
    assert!(fdt.find_compatible("arm,smmu-v3").is_none());
    let aux = fdt.find_compatible("aid,firmware-smmu-v3").unwrap();
    assert_eq!(aux.reg().next(), Some((0x905_0000, 0x2_0000)));
    let list = aux
        .children()
        .map(|n| {
            n.property("aid,stream-ranges")
                .unwrap()
                .cells()
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert_eq!(list, [vec![0x42, 3], vec![0x43, 1]]);
}

#[test]
fn shared_smmu_or_ambiguous_link_excludes_pci_but_preserves_rmr() {
    for (off, val) in [
        (NAMED + 52, 72),
        (RMR + 40, 72),
        (NAMED + 52, AUX + 1),
        (RMR + 40, 48),
        (NAMED + 12, 24),
        (RMR + 44, 2),
        (AUX as usize + 16, 0x905_0000),
        (AUX as usize + 16, 0x906_0000),
    ] {
        let mut tables = pci_tables();
        let mut t = shared_table();
        t[off..off + 4].copy_from_slice(&val.to_le_bytes());
        fix_sum(&mut t, 9);
        tables[0] = t;
        let blob = dt(&firmware(&tables));
        let fdt = Fdt::new(&blob).unwrap();
        assert_eq!(reserved(&fdt), [(0x8480_0000, 0x80_0000)]);
        assert!(
            fdt.find_compatible("pci-host-ecam-generic").is_none(),
            "{off}"
        );
        assert!(fdt.find_compatible("arm,smmu-v3").is_none());
    }
}

#[test]
fn malformed_rmr_ranges_do_not_produce_a_partial_tree() {
    for (off, val) in [
        (20, 0u32),
        (20, 2),
        (24, 8),
        (24, 49),
        (24, u32::MAX),
        (24, 28),
        (52, u32::MAX),
        (56, 0),
        (60, u32::MAX),
    ] {
        let mut tables = pci_tables();
        let mut t = shared_table();
        t[RMR + off..RMR + off + 4].copy_from_slice(&val.to_le_bytes());
        if off == 52 {
            t[RMR + 48..RMR + 52].copy_from_slice(&0xfff0_0000u32.to_le_bytes());
        }
        fix_sum(&mut t, 9);
        tables[0] = t;
        let mem = firmware(&tables);
        let a = parse(&mem.phys(), RSDP_AT).unwrap();
        assert!(a.build_dt(&mut [0; 16 << 10]).is_err(), "{off}");
    }
}

#[test]
fn fuzz_rmr_offsets_and_reservations() {
    let a = parse(&firmware(&pci_tables()).phys(), RSDP_AT).unwrap();
    let (m, orig) = (mcfg(), shared_table());
    let seeds = [orig[RMR..].to_vec(), orig[RMR..RMR + 16].to_vec()];
    // Меняем именно последний узел, сохраняя внешние границы IORT.
    aid_mutfuzz::run("acpi-iort-rmr", &seeds, 2500, aid_mutfuzz::as_is, |data| {
        if !(16..=512).contains(&data.len()) {
            return;
        }
        let mut t = orig[..RMR].to_vec();
        t.extend_from_slice(data);
        t[RMR] = 6;
        t[RMR + 1..RMR + 3].copy_from_slice(&(data.len() as u16).to_le_bytes());
        let mut out = [0; 16 << 10];
        let mut w = Writer::new(&mut out);
        w.begin("");
        w.cells("#address-cells", &[2]);
        w.cells("#size-cells", &[2]);
        if pci::write(&mut w, &a.devices.roots, &m, &t, &[42]).is_err() {
            return;
        }
        w.end();
        let n = w.finish().unwrap();
        let fdt = Fdt::new(&out[..n]).unwrap();
        let ranges = reserved(&fdt);
        assert!(!ranges.is_empty());
        for n in fdt
            .nodes()
            .map(|e| e.node)
            .filter(|n| n.is_compatible("aid,firmware-smmu-v3"))
        {
            assert!(!n.is_enabled());
            assert!(!n.is_compatible("arm,smmu-v3"));
            for c in n.children() {
                let mut ids = c.property("aid,stream-ranges").unwrap().cells();
                while let Some(sid) = ids.next() {
                    let len = ids.next().unwrap();
                    assert!(len > 0 && u64::from(sid) + u64::from(len) <= 1 << 32);
                }
                if let Some(regions) = c.property("memory-region") {
                    for handle in regions.cells() {
                        assert!(
                            ranges.contains(
                                &fdt.node_by_phandle(handle).unwrap().reg().next().unwrap()
                            )
                        );
                    }
                }
            }
        }
        for (base, len) in ranges {
            assert!(len != 0 && base.checked_add(len).is_some_and(|end| end <= 1 << 52));
        }
        for node in fdt
            .nodes()
            .map(|e| e.node)
            .filter(|n| n.is_compatible("arm,smmu-v3"))
        {
            assert_eq!(node.reg().next(), Some((0x905_0000, 0x2_0000)));
        }
    });
}

#[test]
fn pci_config_and_bar_windows_must_leave_firmware_regions_alone() {
    for (at, base) in [
        (RMR + 48, 0x40_1020_0000u64), // ECAM
        (RMR + 48, 0x2ff0_0000),       // край окна в адресах ЦП
        (RMR + 48, 0x80_0000_0000),    // старшее окно
        (RMR + 48, 0x905_0000),        // регистры самой SMMU
        (AUX as usize + 16, 0x40_1020_0000),
        (AUX as usize + 16, 0x3000_0000),
        (AUX as usize + 16, 0x80_0000_0000),
    ] {
        let mut tables = pci_tables();
        let mut t = shared_table();
        t[at..at + 8].copy_from_slice(&base.to_le_bytes());
        fix_sum(&mut t, 9);
        tables[0] = t;
        let blob = dt(&firmware(&tables));
        let f = Fdt::new(&blob).unwrap();
        assert_eq!(reserved(&f).len(), 1);
        assert!(
            f.find_compatible("pci-host-ecam-generic").is_none(),
            "{at}: {base:#x}"
        );
        assert!(f.find_compatible("arm,smmu-v3").is_none());
    }
}

#[test]
fn missing_checksum_or_two_iorts_cannot_hide_an_rmr() {
    let mut tables = pci_tables();
    tables.push(shared_table());
    assert!(parse(&firmware(&tables).phys(), RSDP_AT).is_err());
    tables.remove(0);
    tables.last_mut().unwrap()[9] ^= 1;
    assert!(parse(&firmware(&tables).phys(), RSDP_AT).is_err());
}
