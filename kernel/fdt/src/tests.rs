// SPDX-License-Identifier: Apache-2.0
use crate::builder::{Builder, qemu_virt_like};
use crate::{CellSizes, Error, Fdt, PciRange, pci_ranges};

#[test]
fn header_checks() {
    assert_eq!(Fdt::new(&[0u8; 64]).err(), Some(Error::BadMagic));
    let blob = qemu_virt_like();
    assert_eq!(
        Fdt::new(&blob[..blob.len() - 8]).err(),
        Some(Error::Truncated)
    );
    let mut old = blob.clone();
    old[20..24].copy_from_slice(&16u32.to_be_bytes());
    assert_eq!(Fdt::new(&old).err(), Some(Error::BadVersion(16)));
    assert!(Fdt::new(&blob).is_ok());
}

#[test]
fn find_nodes_and_properties() {
    let blob = qemu_virt_like();
    let fdt = Fdt::new(&blob).unwrap();
    let root = fdt.root();
    assert_eq!(root.name(), "");
    assert_eq!(
        root.property("model").unwrap().as_str(),
        Some("linux,dummy-virt")
    );
    let psci = fdt.find_node("/psci").unwrap();
    assert_eq!(psci.property("method").unwrap().as_str(), Some("smc"));
    assert!(psci.is_compatible("arm,psci-0.2"));
    assert_eq!(psci.compatible().count(), 3);
    // Адрес узла можно опустить.
    let mem = fdt.find_node("/memory").unwrap();
    assert_eq!(mem.name(), "memory@40000000");
    assert_eq!(mem.unit_address(), Some("40000000"));
    assert_eq!(mem.device_type(), Some("memory"));
    assert!(fdt.find_node("/nope").is_none());
}

#[test]
fn reg_uses_parent_cells() {
    let blob = qemu_virt_like();
    let fdt = Fdt::new(&blob).unwrap();
    let mem = fdt.find_node("/memory@40000000").unwrap();
    assert_eq!(mem.reg().collect::<Vec<_>>(), [(0x4000_0000, 0x2000_0000)]);
    let gic = fdt.find_compatible("arm,gic-v3").unwrap();
    assert_eq!(
        gic.reg().collect::<Vec<_>>(),
        [(0x0800_0000, 0x1_0000), (0x080a_0000, 0xf6_0000)]
    );
    let cpus = fdt.find_node("/cpus").unwrap();
    assert_eq!(
        cpus.cells(),
        CellSizes {
            address: 1,
            size: 0
        }
    );
    let mpidrs: Vec<u64> = cpus
        .children()
        .filter(|c| c.device_type() == Some("cpu"))
        .flat_map(|c| c.reg().next().map(|(a, _)| a))
        .collect();
    assert_eq!(mpidrs, [0, 1]);
}

#[test]
fn nodes_walk_depths_and_cells() {
    let blob = qemu_virt_like();
    let fdt = Fdt::new(&blob).unwrap();
    let its = fdt
        .nodes()
        .find(|e| e.node.is_compatible("arm,gic-v3-its"))
        .unwrap();
    assert_eq!(its.depth, 2);
    assert_eq!(its.node.reg().next(), Some((0x0808_0000, 0x2_0000)));
    let core1 = fdt.nodes().find(|e| e.node.name() == "core1").unwrap();
    assert_eq!(core1.depth, 5);
    let mut walk = fdt.nodes();
    assert!(!walk.is_complete());
    assert_eq!(walk.by_ref().count(), 17);
    assert!(walk.is_complete());
}

#[test]
fn traversal_stopped_by_depth_is_incomplete() {
    let mut b = Builder::new();
    b.begin("");
    for _ in 0..40 {
        b.begin("deep");
    }
    for _ in 0..40 {
        b.end();
    }
    let blob = b.end().finish();
    let mut walk = Fdt::new(&blob).unwrap().nodes();
    assert!(walk.by_ref().count() < 41);
    assert!(!walk.is_complete());
}

#[test]
fn phandles_aliases_status() {
    let blob = qemu_virt_like();
    let fdt = Fdt::new(&blob).unwrap();
    let core0 = fdt
        .find_node("/cpus/cpu-map/socket0/cluster0/core0")
        .unwrap();
    let ph = core0.property("cpu").unwrap().as_u32().unwrap();
    assert_eq!(fdt.node_by_phandle(ph).unwrap().name(), "cpu@0");
    assert_eq!(
        fdt.resolve("serial0:115200n8").unwrap().name(),
        "pl011@9000000"
    );
    let stdout = fdt
        .find_node("/chosen")
        .unwrap()
        .property("stdout-path")
        .unwrap();
    assert_eq!(
        fdt.resolve(stdout.as_str().unwrap()).unwrap().reg().next(),
        Some((0x0900_0000, 0x1000))
    );
    assert!(!fdt.find_node("/disabled").unwrap().is_enabled());
    assert!(fdt.find_node("/psci").unwrap().is_enabled());
    let args: Vec<_> = fdt
        .find_node("/chosen")
        .unwrap()
        .property("bootargs")
        .unwrap()
        .as_str()
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(args, ["aid.selftest=brk,panic", "aid.halt=0"]);
}

#[test]
fn rejects_malformed_structure() {
    // Свойство после дочернего узла.
    let mut b = Builder::new();
    b.begin("").begin("a").end().cells("late", &[1]).end();
    assert_eq!(Fdt::new(&b.finish()).err(), Some(Error::BadLayout));
    // Несбалансированный узел.
    let mut b = Builder::new();
    b.begin("").begin("a").end();
    assert_eq!(Fdt::new(&b.finish()).err(), Some(Error::BadLayout));
    // Корень с именем.
    let mut b = Builder::new();
    b.begin("root").end();
    assert_eq!(Fdt::new(&b.finish()).err(), Some(Error::BadLayout));
    // Второй корень.
    let mut b = Builder::new();
    b.begin("").end().begin("").end();
    assert_eq!(Fdt::new(&b.finish()).err(), Some(Error::BadLayout));
}

#[test]
fn garbage_never_panics() {
    let blob = qemu_virt_like();
    // Портим каждый байт структуры по очереди: разбор не должен паниковать.
    for i in 40..blob.len() {
        let mut bad = blob.clone();
        bad[i] ^= 0xa5;
        if let Ok(fdt) = Fdt::new(&bad) {
            for e in fdt.nodes() {
                let _ = e.node.reg().count();
                let _ = e.node.compatible().count();
                let _ = e.node.children().count();
            }
        }
    }
}

#[test]
fn from_raw_reads_header_length() {
    let blob = qemu_virt_like();
    let mut padded = blob.clone();
    padded.resize(blob.len().next_multiple_of(4), 0);
    let words: Vec<u32> = padded
        .chunks(4)
        .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
        .collect();
    // SAFETY: буфер выровнен по 4 и содержит весь блоб.
    let fdt = unsafe { Fdt::from_raw(words.as_ptr().cast()) }.unwrap();
    assert_eq!(fdt.total_size(), blob.len());
}

#[test]
fn memory_reservations() {
    let blob = qemu_virt_like();
    assert_eq!(Fdt::new(&blob).unwrap().mem_reservations().count(), 0);
    let mut b = Builder::new();
    b.reserve(0x4000_0000, 0x1_0000)
        .reserve(0x5000_0000, 0x20_0000);
    b.begin("").end();
    let blob = b.finish();
    let fdt = Fdt::new(&blob).unwrap();
    assert_eq!(
        fdt.mem_reservations().collect::<Vec<_>>(),
        [(0x4000_0000, 0x1_0000), (0x5000_0000, 0x20_0000)]
    );
}

/// `ranges` моста PCI: годная запись разбирается; ячейки вне 1..=2 и обрывок записи —
/// ни паники, ни мусора (MDI-07).
#[test]
fn pci_ranges_parse_and_refuse_hostile_cells() {
    let mut v = Vec::new();
    for w in [0x0200_0000u32, 0, 0x1000_0000, 0, 0x1000_0000, 0, 0x2000_0000] {
        v.extend_from_slice(&w.to_be_bytes());
    }
    let r: Vec<_> = pci_ranges(&v, 2, 2).collect();
    assert_eq!(
        r,
        [PciRange { flags: 0x0200_0000, pci: 0x1000_0000, cpu: 0x1000_0000, size: 0x2000_0000 }]
    );
    // Огромные ячейки из DT (раньше — переполнение суммы и паника при загрузке).
    assert_eq!(pci_ranges(&v, u32::MAX, u32::MAX).count(), 0);
    // Ячеек 3 — отказ, хотя данных хватило бы на запись (32 байта).
    let mut long = v.clone();
    long.extend_from_slice(&[0; 8]);
    assert_eq!(pci_ranges(&long, 3, 2).count(), 0);
    assert_eq!(pci_ranges(&v, 2, 0).count(), 0);
    // Окно с переполнением конца или нулевого размера — пропуск.
    let mut wrap = v.clone();
    wrap[20..28].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(pci_ranges(&wrap, 2, 2).count(), 0);
    let mut empty = v.clone();
    empty[20..28].fill(0);
    assert_eq!(pci_ranges(&empty, 2, 2).count(), 0);
    // Обрывок записи не читается.
    assert_eq!(pci_ranges(&v[..20], 2, 2).count(), 0);
}

/// Деревья QEMU virt (`-machine …,dumpdtb=`): GICv3 с ITS и 4 ЦП-ядрами, GICv2, с SMMUv3 и
/// PCIe — богаче синтетики и такие, какие ядро разбирает на деле.
const QEMU_DTBS: [&[u8]; 3] = [
    include_bytes!("../testdata/virt-gicv3.dtb"),
    include_bytes!("../testdata/virt-gicv2.dtb"),
    include_bytes!("../testdata/virt-smmu.dtb"),
];

#[test]
fn v2m_needs_one_distinct_page_of_a_gicv2() {
    let standard = crate::v2m::discover(&Fdt::new(QEMU_DTBS[1]).unwrap()).unwrap();
    assert_eq!(standard.base, 0x0802_0000);
    assert!(crate::v2m::discover(&Fdt::new(QEMU_DTBS[0]).unwrap()).is_none());
    let build = |base: u32, size: u32, phandle: u32, count: u32| {
        let mut b = Builder::new();
        b.begin("")
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .begin("gic")
            .strs("compatible", &["arm,gic-400"])
            .prop("interrupt-controller", &[])
            .prop("ranges", &[])
            .cells("reg", &[0x10000, 0x1000, 0x20000, 0x2000])
            .cells("#address-cells", &[1])
            .cells("#size-cells", &[1])
            .cells("phandle", &[1]);
        for i in 0..count {
            b.begin("frame")
                .strs("compatible", &["arm,gic-v2m-frame"])
                .prop("msi-controller", &[])
                .cells("phandle", &[phandle])
                .cells("reg", &[base + i * 0x1000, size])
                .end();
        }
        b.end().end().finish()
    };
    for (a, n, h, count, ok) in [
        (0x30000, 4096, 2, 1, true),
        (0x10000, 4096, 2, 1, false),
        (0x21000, 4096, 2, 1, false),
        (0x30001, 4096, 2, 1, false),
        (0x30000, 4095, 2, 1, false),
        (0x30000, 4096, 1, 1, false),
        (0x30000, 4096, 2, 2, false),
    ] {
        let dtb = build(a, n, h, count);
        assert_eq!(crate::v2m::discover(&Fdt::new(&dtb).unwrap()).is_some(), ok);
    }
    // Направленные изменения reg. В большом DT случайное изменение
    // редко затрагивает адрес именно этого дочернего узла.
    let seeds = [
        [0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00].to_vec(),
        [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00].to_vec(),
    ];
    aid_mutfuzz::run("v2m-reg", &seeds, 2000, aid_mutfuzz::as_is, |data| {
        let Some(pair) = data.first_chunk::<8>() else {
            return;
        };
        let base = u32::from_be_bytes(pair[..4].try_into().unwrap());
        let size = u32::from_be_bytes(pair[4..].try_into().unwrap());
        let blob = build(base, size, 2, 1);
        let got = crate::v2m::discover(&Fdt::new(&blob).unwrap());
        let expected = size == 4096
            && base != 0
            && base & 4095 == 0
            && !matches!(base, 0x10000 | 0x20000 | 0x21000);
        assert_eq!(got.is_some(), expected, "base={base:#x} size={size:#x}");
    });
}

/// Обойти дерево целиком — всё, что ядро может спросить у недоверенного DT.
fn walk(blob: &[u8]) {
    let Ok(fdt) = Fdt::new(blob) else {
        return;
    };
    let _ = (fdt.boot_cpuid(), fdt.total_size(), fdt.mem_reservations().count());
    for e in fdt.nodes() {
        let n = e.node;
        let _ = (n.name(), n.base_name(), n.unit_address(), n.phandle(), n.is_enabled(), n.device_type());
        let _ = (n.cells(), n.parent_cells(), n.reg().count(), n.compatible().count(), n.children().count());
        for p in n.properties() {
            let _ = (p.as_u32(), p.as_u64(), p.as_str(), p.strings().count(), p.cells().count());
        }
    }
    let _ = (fdt.find_node("/cpus"), fdt.resolve("serial0"), fdt.find_compatible("arm,gic-v3"));
    let _ = fdt.node_by_phandle(1);
    if let Some(frame) = crate::v2m::discover(&fdt) {
        assert!(frame.base != 0 && frame.base.is_multiple_of(4096));
        assert!(!matches!(frame.phandle, 0 | u32::MAX));
        assert!(frame.base.checked_add(4096).is_some());
    }
}

/// Мутационный фаззер (S6): DT — недоверенный ввод, разбор и обход не паникуют ни на одной мутации.
/// `AID_DTB=<файл>` — ещё одно исходное дерево (с платы).
#[test]
fn mutational_fuzz_walks_without_panic() {
    let mut seeds = vec![qemu_virt_like()];
    seeds.extend(QEMU_DTBS.iter().map(|d| d.to_vec()));
    for d in QEMU_DTBS {
        assert!(Fdt::new(d).is_ok(), "дерево QEMU разбирается");
    }
    // Дерево с платы (`\\AID\\BOARD.DTB` — построенное мостом ACPI → DT), если дано.
    if let Ok(path) = std::env::var("AID_DTB") {
        seeds.push(std::fs::read(path).expect("AID_DTB"));
    }
    aid_mutfuzz::run("fdt", &seeds, 4000, aid_mutfuzz::as_is, walk);
}
