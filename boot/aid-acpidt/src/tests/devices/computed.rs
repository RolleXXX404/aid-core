// SPDX-License-Identifier: Apache-2.0
use super::*;

fn program() -> Vec<u8> {
    let mut res = mmio(0, 0, 1);
    let mut data = vec![0x0a, res.len() as u8];
    data.append(&mut res);
    let mut body = b"\x08RBUF".to_vec();
    body.extend(package(&[0x11], &data));
    body.extend_from_slice(b"\x8aRBUF\x0a\x04BASE\x8aRBUF\x0a\x11INTR");
    body.extend_from_slice(b"\x70\x0c\0\0\0\x0a\x60\x72\x60\x0b\0\x02BASE");
    body.extend_from_slice(b"\x70\x0a\x20\x61\x70\x72\x61\x0a\x11\0INTR\xa4RBUF");
    body
}

fn table(body: &[u8]) -> Vec<u8> {
    let mut dev = b"VR00\x08_HID\x0dLNRO0005\0\x08_CCA\x01".to_vec();
    dev.extend(package(&[0x14], b"_STA\0\xa4\x7d\x0a\x03\x0a\x0c\0"));
    dev.extend(package(&[0x14], &[b"_CRS\x08".as_slice(), body].concat()));
    dsdt(&package(&[0x5b, 0x82], &dev))
}

fn read(t: Vec<u8>) -> Option<(u64, u32)> {
    let mut tables = qemu_like();
    tables.push(t);
    let bytes = dt(&firmware(&tables));
    let f = Fdt::new(&bytes).unwrap();
    let n = f.find_compatible("virtio,mmio")?;
    Some((
        n.reg().next()?.0,
        n.property("interrupts")?.cells().nth(1)? + 32,
    ))
}

#[test]
fn computed_crs_matches_acpica() {
    let mut t = table(&program());
    if let Some(path) = std::env::var_os("AID_EXAMPLE_AML") {
        let compiled = std::fs::read(path).unwrap();
        assert_eq!(&compiled[HEADER..], &t[HEADER..]);
        assert_eq!(read(compiled), Some((0x0a00_0200, 49)));
    }
    assert_eq!(read(t.clone()), Some((0x0a00_0200, 49)));
    t[8] = 1;
    fix_sum(&mut t, 9);
    assert_eq!(read(t), None);
    let b = program();
    let want = mmio(0x0a00_0200, 49, 1);
    let mut scratch = [0; aml::calc::BUFFER];
    assert_eq!(aml::calc::resources(&b, &mut scratch, &[]), Some(&want[..]));
    for scope in [b"\x08BASE\x00", b"\x08RBUF\x00"] {
        assert_eq!(aml::calc::resources(&b, &mut scratch, scope), None);
    }
    for i in 0..b.len() {
        assert!(aml::calc::resources(&b[..i], &mut scratch, &[]).is_none());
    }
}

#[test]
fn computed_crs_rejects_non_local_or_partial_results() {
    let b = program();
    for (needle, place, new) in [
        (b"\x8aRBUF".as_slice(), 1, b'T'),
        (b"\x8aRBUF\x0a\x04", 6, 22),
        (b"\x8aRBUF\x0a\x11", 6, 6),
        (b"\x72\x60", 1, 0x67),
        (b"\x02BASE", 1, b'G'),
        (b"\x11\0INTR", 2, b'X'),
        (b"\xa4RBUF", 2, b'G'),
        (b"\x70\x0c", 0, 0xa2),
        (b"\x8aRBUF", 0, 0x8c),
    ] {
        let mut bad = b.clone();
        let start = bad.windows(needle.len()).position(|v| v == needle).unwrap();
        bad[start + place] = new;
        assert!(read(table(&bad)).is_none(), "{needle:?}, offset {place}");
    }
    let mut extra = b.clone();
    extra.push(0xa3);
    assert!(read(table(&extra)).is_none());
    let mut collision = b.clone();
    let i = collision.windows(4).position(|v| v == b"INTR").unwrap();
    collision[i..i + 4].copy_from_slice(b"BASE");
    assert!(read(table(&collision)).is_none());
}

#[test]
fn computed_pci_configuration_agrees_with_mcfg() {
    let mut t = pci_tables();
    let mut dev = b"PCI0\x08_HID\x0dPNP0A08\0\x08_CCA\x01".to_vec();
    dev.extend(package(
        &[0x14],
        b"_SEG\0\x70\x0a\x09\x60\xa4\x74\x60\x0a\x02\0",
    ));
    dev.extend(package(&[0x14], b"_BBN\x08\xa4\x79\x01\x01\0"));
    let mut buf = vec![0x0a, pci_resources().len() as u8];
    buf.extend(pci_resources());
    let mut crs = b"_CRS\x08\x08RBUF".to_vec();
    crs.extend(package(&[0x11], &buf));
    crs.extend_from_slice(b"\x8bRBUF\x0a\x08BUS0\x79\x01\x01BUS0\xa4RBUF");
    dev.extend(package(&[0x14], &crs));
    *t.iter_mut().find(|t| t.starts_with(b"DSDT")).unwrap() = dsdt(&package(&[0x5b, 0x82], &dev));
    let out = dt(&firmware(&t));
    let f = Fdt::new(&out).unwrap();
    let host = f.find_compatible("pci-host-ecam-generic").unwrap();
    assert_eq!(host.reg().next(), Some((0x40_1020_0000, 0x20_0000)));
}

#[test]
fn limits_locals_field_reads_and_arithmetic() {
    let calc = aml::calc::scalar;
    for (op, result) in [
        (0x72, 15),
        (0x74, 9),
        (0x77, 36),
        (0x79, 96),
        (0x7a, 1),
        (0x7b, 0),
        (0x7d, 15),
        (0x7f, 15),
    ] {
        assert_eq!(calc(&[0xa4, op, 0x0a, 12, 0x0a, 3, 0]), Some(result));
    }
    for bad in [
        b"\xa4\x72\xff\x01\0".as_slice(),
        b"\xa4\x74\0\x01\0",
        b"\xa4\x77\xff\x0a\x02\0",
        b"\xa4\x79\xff\x01\0",
        b"\xa4\x7a\x01\x0a\x40\0",
        b"\xa4\x60",
        b"\xa4\x01\xa3",
        b"\x70\x01GNVA\xa4\x01",
    ] {
        assert_eq!(calc(bad), None);
    }
    let mut many = b"\x70\x01\x60".repeat(65);
    many.extend_from_slice(b"\xa4\x60");
    assert_eq!(calc(&many), None);
    let mut deep = vec![0xa4];
    deep.extend([0x72; 9]);
    deep.extend([0; 19]);
    assert_eq!(calc(&deep), None);
    // Store(Add(BASE, 1), BASE) перед возвратом буфера.
    let mut b = program();
    b.truncate(b.len() - 5);
    b.extend_from_slice(b"\x70\x72BASE\x01\0BASE\xa4RBUF");
    let mut scratch = [0; aml::calc::BUFFER];
    let out = aml::calc::resources(&b, &mut scratch, &[]).unwrap();
    assert_eq!(out, mmio(0x0a00_0201, 49, 1));
    // Итоговое невыровненное окно отсекается тем же проверяющим кодом.
    assert_eq!(read(table(&b)), None);
}

#[test]
fn fuzz_calculated_resources() {
    aid_mutfuzz::run(
        "acpi-computed",
        &[program(), b"\xa4\x79\x01\x01\0".to_vec()],
        5000,
        aid_mutfuzz::as_is,
        |v| {
            let mut buf = [0; aml::calc::BUFFER];
            if let Some(data) = aml::calc::resources(v, &mut buf, &[]) {
                assert!(data.len() <= aml::calc::BUFFER);
            }
            let _ = aml::calc::scalar(v);
        },
    );
}
