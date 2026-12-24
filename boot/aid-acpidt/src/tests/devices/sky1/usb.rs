// SPDX-License-Identifier: Apache-2.0
use super::*;

fn xhc0() -> Vec<u8> {
    let mut res = mmio(0x901_8000, 294, 1);
    res[8..12].copy_from_slice(&0x8000u32.to_le_bytes());
    let status=b"\x08_UID\x00\x08_CCA\x00\x14\x1e_STA\x00\xa0\x13\x90GETV\x0a\x12\x93GETV\x0a\x1c\x00\xa4\x0a\x0f\xa1\x03\xa4\x00";
    device(b"XHC0", b"PNP0D10", status, &res)
}

#[test]
fn role_and_enable_are_independent_and_getv_is_exact() {
    let x = xhc0();
    for (on, role, want) in [(1, 0, true), (0, 0, false), (1, 1, false)] {
        let m = with_table(sky1_with(&x));
        let mut offsets = vec![];
        let a = parse_with_nvs(&m.phys(), RSDP_AT, |_, _, off| {
            offsets.push(off);
            match off {
                18 => Some(on),
                28 => Some(role),
                _ => None,
            }
        })
        .unwrap();
        assert_eq!(offsets, [13, 18, 28]);
        let u = a.usb().next().unwrap();
        assert_eq!(
            (u.uid, u.enabled, u.on, u.other_role),
            (0, Some(want), 18, Some(28))
        );
    }
    for (marker, pos) in [
        (b"GETV\x0a\x12".as_slice(), 5),
        (b"GETV\x0a\x1c", 5),
        (b"_UID\0", 4),
        (b"PNP0D10", 6),
        (b"XHC0", 3),
    ] {
        let mut bad = x.clone();
        let i = bad.windows(marker.len()).position(|v| v == marker).unwrap();
        bad[i + pos] ^= 1;
        let m = with_table(sky1_with(&bad));
        let a = parse_with_nvs(&m.phys(), RSDP_AT, |_, _, off| {
            assert_eq!(off, 13);
            None
        })
        .unwrap();
        assert_eq!(a.usb().count(), 0);
    }
    let m = with_table(sky1_with(&[x.as_slice(), &x].concat()));
    let a = parse_with_nvs(&m.phys(), RSDP_AT, |_, _, _| panic!("повторный XHC0")).unwrap();
    assert!(a.usb().all(|u| u.enabled.is_none()));
}

#[test]
fn usb_queries_never_leave_the_approved_fields() {
    let t = sky1_with(&xhc0());
    aid_mutfuzz::run(
        "acpi-sky1-usb",
        &[t[HEADER..].to_vec()],
        2000,
        aid_mutfuzz::as_is,
        |data| {
            let mut d = aml::Devices::default();
            let mut seen = [false; 44];
            d.read_sky1(data, |_, len, i| {
                assert_eq!(len, 44);
                assert!((13..=30).contains(&i));
                assert!(!core::mem::replace(&mut seen[i], true));
                Some(1)
            });
        },
    );
}

const CONTROLLERS: [(u32, u32); 10] = [
    (0x0901_8000, 294),
    (0x0908_8000, 300),
    (0x090f_8000, 306),
    (0x0916_8000, 312),
    (0x091d_8000, 284),
    (0x091e_8000, 289),
    (0x0926_8000, 272),
    (0x0929_8000, 275),
    (0x092c_8000, 278),
    (0x092f_8000, 281),
];

#[test]
fn archived_usb_resources_and_nvs_requests() {
    let Ok(path) = std::env::var("AID_ACPI_BIN") else {
        return;
    };
    let b = std::fs::read(path).unwrap();
    let a = parse_dump(&b, |_, _, _| None).unwrap();
    if a.oem() != b"CIXTEKSKY1EDK2" {
        return;
    }
    assert_eq!(a.usb().count(), 10);
    for (i, u) in a.usb().enumerate() {
        assert_eq!(u.uid as usize, i);
        assert_eq!((u.base, u.irq), CONTROLLERS[i]);
        assert_eq!(u.size, 0x8000);
        assert!(!u.coherent);
        assert_eq!(u.enabled, None);
    }
    let mut seen = Vec::new();
    let a = parse_dump(&b, |base, len, off| {
        assert_ne!(base, 0);
        assert_eq!(len, 44);
        seen.push(off);
        Some(u8::from(off < 28))
    })
    .unwrap();
    seen.sort_unstable();
    assert_eq!(seen, (13..=30).collect::<Vec<_>>());
    assert!(a.usb().all(|u| u.enabled == Some(true)));
    let mixed = parse_dump(&b, |_, _, i| match i {
        28 => None,
        23 | 30 => Some(1),
        _ => Some(0),
    })
    .unwrap();
    let states = mixed.usb().map(|u| u.enabled).collect::<Vec<_>>();
    assert_eq!(states[0], None);
    assert_eq!(states[4], Some(true));
    assert_eq!(states[5], Some(false));
    assert_eq!(states.iter().filter(|v| **v == Some(true)).count(), 1);
}
