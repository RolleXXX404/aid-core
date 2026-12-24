// SPDX-License-Identifier: Apache-2.0
//! Разбор PCI из DSDT CIX Sky1. На хосте NVS заменяет проверяемая функция.
use super::*;
mod usb;

fn sky1() -> Vec<u8> {
    sky1_with(&[])
}

fn sky1_with(extra: &[u8]) -> Vec<u8> {
    let mut d = b"PCI0\x08_HID\x0dPNP0A08\0\x08_SEG\x0a\x07\x08_BBN\x0a\x02\x08_CCA\x01".to_vec();
    // If (GETV (13)) { Return (15) } Else { Return (0) }
    d.extend(package(
        &[0x14],
        b"_STA\x08\xa0\x0aGETV\x0a\x0d\xa4\x0a\x0f\xa1\x03\xa4\x00",
    ));
    let mut crs = b"_CRS\x08\x08RBUF".to_vec();
    let mut buf = vec![0x0a, 0];
    buf.extend(pci_resources());
    buf[1] = (buf.len() - 2) as u8;
    crs.extend(package(&[0x11], &buf));
    crs.extend_from_slice(b"\xa4RBUF");
    d.extend(package(&[0x14], &crs));

    let mut scope = b"\\_SB_\x5b\x01LOCK\x00\x5b\x80REG0\x00\x0a\x10\x01".to_vec();
    scope.extend(package(&[0x5b, 0x81], b"REG0\x01FLD0\x08"));
    scope.extend(package(&[0x5b, 0x85], b"THM0"));
    scope.extend(package(&[0x5b, 0x82], &d));
    scope.extend_from_slice(extra);
    scope.extend_from_slice(b"\x08GNVA\x0c\x00\x10\x34\x12\x08GNVL\x0b\x2c\x00");
    scope.extend(package(&[0x14], b"GETV\x09\xa0\x08\x92\x95h\x0a\x2c\xa4\0rhGNVA\x60\x5b\x80GPNV\0\x60\x01\x5b\x81\x0bGPNV\x01VARV\x08\x99VARV\x60\xa4\x60"));
    let mut outer = package(&[0xa0], b"\x00\x15TEST\x08\x00");
    outer.extend(package(&[0x10], &scope));
    let mut t = sdt(b"DSDT", &outer);
    t[10..24].copy_from_slice(b"CIXTEKSKY1EDK2");
    fix_sum(&mut t, 9);
    t
}

fn with_table(t: Vec<u8>) -> Mem {
    let mut tables = pci_tables();
    *tables.iter_mut().find(|s| s.starts_with(b"DSDT")).unwrap() = t;
    firmware(&tables)
}

#[test]
fn static_crs_requires_confirmed_getv_status() {
    let mem = with_table(sky1());
    let plain = dt(&mem);
    assert!(
        Fdt::new(&plain)
            .unwrap()
            .find_compatible("pci-host-ecam-generic")
            .is_none()
    );
    for flag in [None, Some(0), Some(1), Some(2)] {
        let mut reads = vec![];
        let a = parse_with_nvs(&mem.phys(), RSDP_AT, |base, len, off| {
            reads.push((base, len, off));
            flag
        })
        .unwrap();
        assert_eq!(reads, [(0x1234_1000, 44, 13)]);
        let mut out = [0; 16 << 10];
        let n = a.build_dt(&mut out).unwrap();
        let fdt = Fdt::new(&out[..n]).unwrap();
        let host = fdt.find_compatible("pci-host-ecam-generic");
        assert_eq!(host.is_some(), flag.is_some_and(|f| f != 0));
        if let Some(h) = host {
            assert_eq!(h.reg().next(), Some((0x40_1020_0000, 0x20_0000)));
        }
    }
}

/// Сверка конфигурации Orange Pi 6 Plus с четырьмя активными корнями.
/// Linux сообщает результат _STA. Таблицы с диска не содержат данных NVS.
#[test]
#[ignore]
fn real_board_sky1_linux_status() {
    let Ok(root) = std::env::var("AID_CIX_SYSFS") else {
        return;
    };
    let blob = std::fs::read(std::env::var("AID_ACPI_BIN").expect("AID_ACPI_BIN")).unwrap();
    let mem = board_firmware(&blob);
    let plain = dt(&mem);
    let fdt = Fdt::new(&plain).unwrap();
    let rmr = [(0x8480_0000, 0x80_0000)];
    assert_eq!(super::cix::reserved(&fdt), rmr);
    assert!(fdt.find_compatible("pci-host-ecam-generic").is_none());
    assert!(fdt.find_compatible("arm,smmu-v3").is_none());

    let mut flags = [None; 5];
    for entry in std::fs::read_dir(root).unwrap() {
        let dir = entry.unwrap().path();
        if !dir
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("PNP0A08:")
        {
            continue;
        }
        let name = std::fs::read_to_string(dir.join("path")).unwrap();
        let index: usize = name
            .trim()
            .strip_prefix("\\_SB_.PCI")
            .unwrap()
            .parse()
            .unwrap();
        let status: u8 = std::fs::read_to_string(dir.join("status"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(matches!(status, 0 | 15));
        assert!(flags[index].replace(u8::from(status == 15)).is_none());
    }
    println!("Linux _STA, PCI0…PCI4 = {flags:?}");
    assert_eq!(flags, [1, 0, 1, 1, 1].map(Some));

    let mut reads = Vec::new();
    let a = parse_with_nvs(&mem.phys(), RSDP_AT, |base, len, off| {
        assert_eq!(len, 44);
        assert_ne!(base, 0);
        if off > 17 {
            return None;
        }
        reads.push(off);
        flags[off - 13]
    })
    .unwrap();
    assert_eq!(reads, [13, 14, 15, 16, 17]);
    let mut out = [0; 64 << 10];
    let n = a.build_dt(&mut out).unwrap();
    let fdt = Fdt::new(&out[..n]).unwrap();
    assert_eq!(super::cix::reserved(&fdt), rmr);
    let nodes = |kind| {
        fdt.nodes()
            .map(|e| e.node)
            .filter(move |n| n.is_compatible(kind))
            .collect::<Vec<_>>()
    };
    let smmus = nodes("arm,smmu-v3");
    assert_eq!(smmus.len(), 1);
    assert_eq!(smmus[0].reg().next(), Some((0x0b01_0000, 0x2_0000)));
    let smmu = smmus[0].phandle().unwrap();
    let its = fdt
        .find_compatible("arm,gic-v3-its")
        .unwrap()
        .phandle()
        .unwrap();
    let hosts = nodes("pci-host-ecam-generic");
    assert_eq!(hosts.len(), 4);
    for (h, (first, last, low, size, high)) in hosts.iter().zip([
        (0xc0, 0xff, 0x6000_0000, 0x2000_0000, 0x18),
        (0x60, 0x7f, 0x4000_0000, 0x1000_0000, 0x10),
        (0x30, 0x4f, 0x3800_0000, 0x0800_0000, 0x0c),
        (0x00, 0x1f, 0x3000_0000, 0x0800_0000, 0x08),
    ]) {
        let cells = |name| h.property(name).unwrap().cells().collect::<Vec<_>>();
        let count = last - first + 1;
        assert_eq!(cells("bus-range"), [first, last]);
        assert_eq!(cells("linux,pci-domain"), [0]);
        let ecam = 0x2000_0000 + (u64::from(first) << 20);
        assert_eq!(h.reg().next(), Some((ecam, u64::from(count) << 20)));
        assert!(h.property("dma-coherent").is_some());
        assert_eq!(
            cells("iommu-map"),
            [first << 8, smmu, first << 8, count << 8]
        );
        assert_eq!(cells("msi-map"), [first << 8, its, first << 8, count << 8]);
        assert_eq!(
            cells("ranges"),
            [
                0x0200_0000,
                0,
                low,
                0,
                low,
                0,
                size,
                0x0300_0000,
                high,
                0,
                high,
                0,
                4,
                0,
            ]
        );
        println!("PCI {first:02x}…{last:02x} ECAM {ecam:#x}, окна {low:#x}, 0x{high:x}00000000");
    }
}

#[test]
fn unrecognized_sky1_methods_never_read_nvs() {
    for (needle, i, value) in [
        (&b"CIXTEK"[..], 0, b'X'),
        (b"PCI0", 3, b'1'),
        (b"\x5b\x80REG0", 1, 0x83),
        (b"_STA\x08", 1, b'B'),
        (b"_STA\x08", 4, 0x09),
        (b"GETV\x0a\x0d", 5, 14),
        (b"\xa1\x03\xa4\x00", 3, 1),
        (b"_CRS\x08", 4, 0x09),
        (b"\xa4RBUF", 2, b'X'),
        (b"GETV\x09", 4, 8),
        (b"\x92\x95h", 1, 0x94),
        (b"GNVA\x0c", 3, b'B'),
        (b"GNVL\x0b\x2c", 5, 43),
        (b"GPNV\x00", 4, 1),
        (b"VARV\x08", 4, 32),
    ] {
        let mut t = sky1();
        let off = t.windows(needle.len()).position(|x| x == needle).unwrap();
        t[off + i] = value;
        fix_sum(&mut t, 9);
        let mem = with_table(t);
        let a = parse_with_nvs(&mem.phys(), RSDP_AT, |_, _, _| {
            panic!("чтение после изменения {needle:?}")
        })
        .unwrap();
        assert!(a.devices.roots.iter().all(Option::is_none), "{needle:?}");
    }
}

#[test]
fn fuzz_sky1_methods_and_status() {
    let table = sky1();
    let body = &table[HEADER..];
    let seeds = [
        body.to_vec(),
        body[..4].to_vec(),
        body[..body.len() - 1].to_vec(),
    ];
    aid_mutfuzz::run("acpi-sky1", &seeds, 3000, aid_mutfuzz::as_is, |data| {
        let mut denied = aml::Devices::default();
        denied.read_sky1(data, |_, _, _| None);
        assert!(denied.roots.iter().all(Option::is_none));
        let mut live = aml::Devices::default();
        let mut reads = 0;
        live.read_sky1(data, |base, len, i| {
            assert_ne!(base, 0);
            assert!(base + len as u64 <= 1 << 32);
            assert_eq!(len, 44);
            assert!((13..=17).contains(&i));
            reads += 1;
            Some(1)
        });
        assert!(live.roots.iter().flatten().count() <= reads);
    });
}
