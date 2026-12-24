// SPDX-License-Identifier: Apache-2.0
use super::*;

mod cix;
mod computed;
mod sky1;

/// Пакеты AML с тем же представлением длины, что у QEMU virt.
fn package(op: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = op.to_vec();
    if body.len() < 63 {
        out.push((body.len() + 1) as u8);
    } else {
        let n = body.len() + 2;
        assert!(n <= 4095);
        out.extend_from_slice(&[0x40 | (n as u8 & 15), (n >> 4) as u8]);
    }
    out.extend_from_slice(body);
    out
}

fn dsdt(devices: &[u8]) -> Vec<u8> {
    sdt(
        b"DSDT",
        &package(&[0x10], &[b"\\_SB_".as_slice(), devices].concat()),
    )
}

fn device(name: &[u8; 4], hid: &[u8], other: &[u8], resources: &[u8]) -> Vec<u8> {
    let mut dev = name.to_vec();
    dev.extend_from_slice(b"\x08_HID\x0d");
    dev.extend_from_slice(hid);
    dev.push(0);
    dev.extend_from_slice(other);
    dev.extend_from_slice(b"\x08_CRS");
    let mut buf = vec![0x0a, resources.len() as u8];
    buf.extend_from_slice(resources);
    dev.extend_from_slice(&package(&[0x11], &buf));
    package(&[0x5b, 0x82], &dev)
}

fn mmio(base: u32, irq: u32, flags: u8) -> Vec<u8> {
    let mut res = vec![0x86, 9, 0, 1];
    res.extend_from_slice(&base.to_le_bytes());
    res.extend_from_slice(&0x200u32.to_le_bytes());
    res.extend_from_slice(&[0x89, 6, 0, flags, 1]);
    res.extend_from_slice(&irq.to_le_bytes());
    res.extend_from_slice(&[0x79, 0]);
    res
}

pub(super) fn virtio_tables() -> Vec<Vec<u8>> {
    let mut t = qemu_like();
    let mut list = device(
        b"VR00",
        b"LNRO0005",
        b"\x08_UID\x00\x08_CCA\x01",
        &mmio(0xa00_0000, 48, 1),
    );
    list.extend(device(b"VR01", b"LNRO0005", b"", &mmio(0xa00_0200, 49, 3)));
    t.push(dsdt(&list));
    t
}

#[test]
fn dsdt_keeps_mmio_spi_and_explicit_coherency() {
    let blob = dt(&firmware(&virtio_tables()));
    let fdt = Fdt::new(&blob).unwrap();
    let nodes: Vec<_> = fdt
        .nodes()
        .map(|e| e.node)
        .filter(|n| n.is_compatible("virtio,mmio"))
        .collect();
    assert_eq!(nodes.len(), 2);
    for (i, n) in nodes.iter().enumerate() {
        assert_eq!(n.reg().next(), Some((0xa00_0000 + i as u64 * 0x200, 0x200)));
        let irq: Vec<_> = n.property("interrupts").unwrap().cells().collect();
        assert_eq!(irq, [0, 16 + i as u32, if i == 0 { 4 } else { 1 }]);
        assert_eq!(n.property("dma-coherent").is_some(), i == 0);
    }
}

#[test]
fn pl011_irq_requires_matching_port_and_respects_overrides() {
    let mut t = qemu_like();
    let port = 0x40d_0000;
    t.push(dsdt(&device(
        b"COM2",
        b"ARMH0011",
        b"",
        &mmio(port, 330, 1),
    )));
    let mut a = parse(&firmware(&t).phys(), RSDP_AT).unwrap();
    assert_eq!(a.uart_irq(), Some(33));
    a.set_uart(port.into());
    assert_eq!(a.uart_irq(), Some(330));
    a.set_uart_irq(331);
    assert_eq!(a.uart_irq(), Some(331));
    a.set_uart(0x40e_0000);
    assert_eq!(a.uart_irq(), None);
    t[2] = dbg2(port.into());
    let a = parse(&firmware(&t).phys(), RSDP_AT).unwrap();
    assert_eq!(a.uart_irq(), Some(330));
}

#[test]
fn pl011_conditional_status_and_pin_group_are_both_checked() {
    let port = 0x40d_0000;
    let mut res = mmio(port, 330, 1);
    res.truncate(res.len() - 2);
    res.extend_from_slice(b"\x55\x00\x00\x02\x00\x02");
    let group = res.len();
    res.extend_from_slice(
        b"\x91\x2a\0\x01\x02\0\0\0\0\x11\0\x1b\0\x2d\0\0\0\\_SB.MUX0\0pinctrl_fch_uart2\0\x79\0",
    );
    let status = b"\x14\x10_STA\0\xa0\x05\x01\xa4\x0a\x0f\xa1\x03\xa4\0";
    let irq = |sta: &[u8], r: &[u8]| {
        let mut t = qemu_like();
        t[2] = dbg2(port.into());
        t.push(dsdt(&device(b"COM2", b"ARMH0011", sta, r)));
        parse(&firmware(&t).phys(), RSDP_AT).unwrap().uart_irq()
    };
    assert_eq!(irq(status, &res), Some(330));
    for (i, v) in [(6, 1), (9, 0), (9, 0x60), (13, 0xa0), (15, 0x70)] {
        let mut bad = *status;
        bad[i] = v;
        assert_eq!(irq(&bad, &res), None, "status {i}");
    }
    for i in [1, 3, 9, 11, 13, 15, 26, 44] {
        let mut bad = res.clone();
        bad[group + i] = 0xff;
        assert_eq!(irq(status, &bad), None, "descriptor {i}");
    }
    let mut other = qemu_like();
    other.push(dsdt(&device(b"VR00", b"LNRO0005", status, &res)));
    let out = dt(&firmware(&other));
    assert!(
        Fdt::new(&out)
            .unwrap()
            .find_compatible("virtio,mmio")
            .is_none()
    );
}

#[test]
fn no_devices_from_opaque_aml_disabled_nodes_or_bad_resources() {
    let res = mmio(0xa00_0000, 48, 1);
    let vr = |flags: &[u8], r: &[u8]| device(b"VR00", b"LNRO0005", flags, r);
    let fake = vr(b"\x08_CCA\x01", &res);
    let mut bad = res.clone();
    bad[1] = 0xff;
    let mut no_end = res.clone();
    no_end.truncate(res.len() - 2);
    for case in [
        package(&[0x14], &[b"TEST\0".as_slice(), &fake].concat()),
        [
            b"\x08DATA".as_slice(),
            &package(&[0x11], &[&[0x0a, fake.len() as u8][..], &fake].concat()),
        ]
        .concat(),
        vr(b"\x08_STA\x00", &res),
        vr(b"\x14\x0b_STA\x00\xa4FUNC", &res),
        vr(b"", &bad),
        vr(b"", &no_end),
        vr(b"", &mmio(0xa00_0000, 31, 1)),
        vr(b"", &mmio(0xa00_0000, 1020, 1)),
        vr(b"", &mmio(0xa00_0000, 48, 5)),
        fake[..fake.len() - 1].to_vec(),
    ] {
        let mut t = qemu_like();
        t.push(dsdt(&case));
        let blob = dt(&firmware(&t));
        assert!(
            Fdt::new(&blob)
                .unwrap()
                .find_compatible("virtio,mmio")
                .is_none(),
            "{case:x?}"
        );
    }
}

/// Корень из DSDT. Шины 2…3 сегмента 7, непустое смещение адресов на выходе.
fn pci_resources() -> Vec<u8> {
    let mut res = vec![0x88, 13, 0, 2, 0x0c, 0];
    for v in [0u16, 2, 3, 0, 2] {
        res.extend_from_slice(&v.to_le_bytes());
    }
    res.extend_from_slice(&[0x87, 23, 0, 0, 0x0c, 1]);
    for v in [0u32, 0x1000_0000, 0x1fff_ffff, 0x2000_0000, 0x1000_0000] {
        res.extend_from_slice(&v.to_le_bytes());
    }
    res.extend_from_slice(&[0x8a, 43, 0, 0, 0x0c, 1]);
    for v in [0u64, 0x80_0000_0000, 0xff_ffff_ffff, 0, 0x80_0000_0000] {
        res.extend_from_slice(&v.to_le_bytes());
    }
    res.extend_from_slice(&[0x79, 0]);
    res
}

fn pci_dsdt() -> Vec<u8> {
    dsdt(&device(
        b"PCI0",
        b"PNP0A08",
        b"\x08_SEG\x0a\x07\x08_BBN\x0a\x02\x08_CCA\x01",
        &pci_resources(),
    ))
}

fn mcfg() -> Vec<u8> {
    let mut body = vec![0; 8];
    body.extend_from_slice(&0x40_1000_0000u64.to_le_bytes());
    body.extend_from_slice(&[7, 0, 2, 3, 0, 0, 0, 0]);
    sdt(b"MCFG", &body)
}

fn iort() -> Vec<u8> {
    let mut body = vec![];
    let mut words = |v: &[u32]| {
        for x in v {
            body.extend_from_slice(&x.to_le_bytes());
        }
    };
    // Узлы ITS 42 (смещение 48), SMMUv3 (72), корневой комплекс (160).
    words(&[3, 48, 0]);
    words(&[0x0100_1800, 0, 0, 0, 1, 42]);
    words(&[
        0x0400_5804,
        1,
        1,
        68,
        0x905_0000,
        0,
        1,
        0,
        0,
        0,
        0,
        106,
        107,
        109,
        108,
        0,
        0,
    ]);
    words(&[0x700, 0xff, 0x500, 48, 0]);
    words(&[0x0300_4c02, 2, 2, 36, 1, 0x0300_0000, 0, 7, 64]);
    // RID 0x200…0x2ff → SID 0x700…0x7ff → DeviceID 0x500…0x5ff.
    words(&[0x200, 0xff, 0x700, 72, 0]);
    // RID 0x300…0x3ff → ITS напрямую.
    words(&[0x300, 0xff, 0x300, 48, 0]);
    let mut t = sdt(b"IORT", &body);
    t[8] = 3;
    fix_sum(&mut t, 9);
    t
}

pub(super) fn pci_tables() -> Vec<Vec<u8>> {
    let mut t = qemu_like();
    t[0] = madt(&[
        gicd(0x800_0000, 3),
        gicr(0x80a_0000, 0xf6_0000),
        gicc(0, 0, 0),
        its(0x808_0000, 42),
    ]);
    t.insert(0, iort());
    t.extend([pci_dsdt(), mcfg()]);
    t
}

#[test]
fn acpi_pci_joins_segment_buses_windows_and_id_mappings() {
    let blob = dt(&firmware(&pci_tables()));
    let fdt = Fdt::new(&blob).unwrap();
    let host = fdt.find_compatible("pci-host-ecam-generic").expect("ECAM");
    assert_eq!(host.reg().next(), Some((0x40_1020_0000, 0x20_0000)));
    let cells = |name| host.property(name).unwrap().cells().collect::<Vec<_>>();
    assert_eq!(cells("bus-range"), [2, 3]);
    assert!(host.property("dma-coherent").is_some());
    assert_eq!(
        cells("ranges"),
        [
            0x0200_0000,
            0,
            0x1000_0000,
            0,
            0x3000_0000,
            0,
            0x1000_0000,
            0x0300_0000,
            0x80,
            0,
            0x80,
            0,
            0x80,
            0,
        ]
    );
    let s = fdt.find_compatible("arm,smmu-v3").expect("SMMU");
    assert_eq!(s.reg().next(), Some((0x905_0000, 0x2_0000)));
    assert!(s.property("dma-coherent").is_some());
    assert_eq!(
        s.property("interrupts")
            .unwrap()
            .cells()
            .collect::<Vec<_>>(),
        [0, 74, 1, 0, 75, 1, 0, 76, 1, 0, 77, 1]
    );
    let its = fdt
        .find_compatible("arm,gic-v3-its")
        .unwrap()
        .phandle()
        .unwrap();
    assert_eq!(
        cells("iommu-map"),
        [0x200, s.phandle().unwrap(), 0x700, 0x100]
    );
    assert_eq!(
        cells("msi-map"),
        [0x200, its, 0x500, 0x100, 0x300, its, 0x300, 0x100]
    );
}

#[test]
fn pci_route_follows_its_group_instead_of_madt_order() {
    let mut t = pci_tables();
    let m = t.iter_mut().find(|t| t.starts_with(b"APIC")).unwrap();
    *m = madt(&[
        gicd(0x800_0000, 3),
        gicr(0x80a_0000, 0xf6_0000),
        gicc(0, 0, 0),
        its(0x806_0000, 41),
        its(0x808_0000, 42),
    ]);
    let out = dt(&firmware(&t));
    let tree = Fdt::new(&out).unwrap();
    let p = tree.find_compatible("pci-host-ecam-generic").unwrap();
    let map: Vec<_> = p.property("msi-map").unwrap().cells().collect();
    assert_eq!(
        map,
        [
            0x200,
            ITS_PHANDLE + 1,
            0x500,
            0x100,
            0x300,
            ITS_PHANDLE + 1,
            0x300,
            0x100
        ]
    );
    let i = t.iter_mut().find(|t| t.starts_with(b"IORT")).unwrap();
    // Вторая группа ITS отдельным узлом в конце таблицы.
    let off = i.len() as u32;
    for v in [0x0100_1800u32, 3, 0, 0, 1, 41] {
        i.extend(v.to_le_bytes());
    }
    i[36..40].copy_from_slice(&4u32.to_le_bytes());
    i[228..232].copy_from_slice(&off.to_le_bytes());
    let len = i.len() as u32;
    i[4..8].copy_from_slice(&len.to_le_bytes());
    fix_sum(i, 9);
    let out = dt(&firmware(&t));
    let tree = Fdt::new(&out).unwrap();
    let p = tree.find_compatible("pci-host-ecam-generic").unwrap();
    let map: Vec<_> = p.property("msi-map").unwrap().cells().collect();
    assert_eq!(
        map,
        [
            0x200,
            ITS_PHANDLE + 1,
            0x500,
            0x100,
            0x300,
            ITS_PHANDLE,
            0x300,
            0x100
        ]
    );
    // У второй группы два участника. Порядок задаёт IORT. Неизвестный
    // или повторный идентификатор делает группу неоднозначной.
    for (second, valid) in [(42u32, true), (41, false), (99, false)] {
        let mut extra = t.clone();
        let i = extra.iter_mut().find(|t| t.starts_with(b"IORT")).unwrap();
        i[off as usize + 1] = 28;
        i[off as usize + 16] = 2;
        i.extend(second.to_le_bytes());
        let len = i.len() as u32;
        i[4..8].copy_from_slice(&len.to_le_bytes());
        fix_sum(i, 9);
        let out = dt(&firmware(&extra));
        let tree = Fdt::new(&out).unwrap();
        let host = tree.find_compatible("pci-host-ecam-generic");
        assert_eq!(host.is_some(), valid);
        if let Some(h) = host {
            assert_eq!(
                h.property("msi-map").unwrap().cells().collect::<Vec<_>>(),
                map
            );
        }
    }
}

#[test]
fn repeated_madt_id_or_overlap_keeps_the_gic_without_pci_routes() {
    for duplicate in [
        its(0x806_0000, 42),
        its(0x807_0000, 41),
        its(0x808_0000, 41),
    ] {
        let mut t = pci_tables();
        let m = t.iter_mut().find(|t| t.starts_with(b"APIC")).unwrap();
        *m = madt(&[
            gicd(0x800_0000, 3),
            gicr(0x80a_0000, 0xf6_0000),
            gicc(0, 0, 0),
            its(0x808_0000, 42),
            duplicate,
        ]);
        let out = dt(&firmware(&t));
        let tree = Fdt::new(&out).unwrap();
        assert!(tree.find_compatible("arm,gic-v3").is_some());
        assert!(tree.find_compatible("arm,gic-v3-its").is_none());
        assert!(tree.find_compatible("pci-host-ecam-generic").is_none());
    }
}

#[test]
fn no_pci_when_resources_or_dma_routes_are_ambiguous() {
    // Два сегмента не смешиваются. Повреждение сведений о DMA не превращает
    // устройство за SMMU в устройство с прямым доступом к памяти.
    for (sig, off, value) in [
        (b"MCFG", 52, 8),
        (b"MCFG", 55, 2),
        (b"MCFG", 44, 1),
        (b"IORT", 36, 4),
        (b"IORT", 188, 9),
        (b"IORT", 208, 73),
        (b"IORT", 208, 160),
        (b"IORT", 208, 0),
        (b"IORT", 212, 1),
        (b"IORT", 173, 255),
        (b"IORT", 200, 0),
    ] {
        let mut t = pci_tables();
        let bad = t.iter_mut().find(|t| t.starts_with(sig)).unwrap();
        bad[off] = value;
        fix_sum(bad, 9);
        let blob = dt(&firmware(&t));
        let fdt = Fdt::new(&blob).unwrap();
        assert!(
            fdt.find_compatible("pci-host-ecam-generic").is_none(),
            "{sig:?} + {off}"
        );
        assert!(fdt.find_compatible("arm,gic-v3").is_some());
    }
}

#[test]
fn fuzz_aml_devices() {
    let v = virtio_tables();
    let seeds = [
        v.last().unwrap()[HEADER..].to_vec(),
        pci_dsdt()[HEADER..].to_vec(),
    ];
    let mem = firmware(&qemu_like());
    aid_mutfuzz::run("acpi-aml", &seeds, 2500, aid_mutfuzz::as_is, |aml| {
        let mut a = parse(&mem.phys(), RSDP_AT).unwrap();
        let mut out = [0; 16 << 10];
        a.devices.read(aml);
        let n = a.build_dt(&mut out).unwrap();
        let fdt = Fdt::new(&out[..n]).unwrap();
        for v in fdt
            .nodes()
            .map(|e| e.node)
            .filter(|n| n.is_compatible("virtio,mmio"))
        {
            let (base, size) = v.reg().next().unwrap();
            assert!(base > 0 && base.checked_add(size).is_some());
            let irq = v
                .property("interrupts")
                .unwrap()
                .cells()
                .collect::<Vec<_>>();
            assert_eq!(irq[0], 0);
            assert!(irq[1] < 988 && matches!(irq[2], 1 | 4));
        }
    });
}

#[test]
fn fuzz_pci_tables() {
    let a = parse(&firmware(&pci_tables()).phys(), RSDP_AT).unwrap();
    let (m, i) = (mcfg(), iort());
    // Отдельно меняем каждую таблицу после проверки её заголовка мостом.
    aid_mutfuzz::run(
        "acpi-pci",
        &[m.clone(), i.clone()],
        3000,
        aid_mutfuzz::as_is,
        |t| {
            let mut out = [0; 16 << 10];
            let mut w = Writer::new(&mut out);
            w.begin("");
            let (mcfg, iort) = if t.starts_with(b"MCFG") {
                (t, &i[..])
            } else {
                (&m[..], t)
            };
            if pci::write(&mut w, &a.devices.roots, mcfg, iort, &[42]).is_err() {
                return;
            }
            w.end();
            let n = w.finish().unwrap();
            let fdt = Fdt::new(&out[..n]).unwrap();
            if let Some(h) = fdt.find_compatible("pci-host-ecam-generic") {
                let map: Vec<_> = h.property("msi-map").unwrap().cells().collect();
                let (routes, tail) = map.as_chunks::<4>();
                assert!(tail.is_empty());
                assert_eq!(routes.iter().map(|r| r[3]).sum::<u32>(), 512);
                for &[rid, _, output, len] in routes {
                    assert!(rid >= 512 && rid + len <= 1024 && output.checked_add(len).is_some());
                }
            }
        },
    );
}
