// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::vec::Vec;

// Одна конфигурация, интерфейс 2, клавиатура Boot, EP3 IN.
const GOOD: [u8; 34] = [
    9, 2, 34, 0, 1, 4, 0, 128, 50, 9, 4, 2, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0,
    7, 5, 0x83, 3, 8, 0, 10,
];

#[test]
fn keyboard_interface_and_period() {
    let k = Keyboard {
        configuration: 4,
        interface: 2,
        dci: 7,
        max_packet: 8,
        interval: 6,
    };
    assert_eq!(config_size(&GOOD[..9]), Some(GOOD.len()));
    assert_eq!(boot_keyboard(&GOOD, Speed::Full), Some(k));
    assert_eq!(boot_keyboard(&GOOD, Speed::Low), Some(k));
    assert_eq!(
        boot_keyboard(&GOOD, Speed::High),
        Some(Keyboard { interval: 9, ..k })
    );
    for n in 0..GOOD.len() {
        assert!(boot_keyboard(&GOOD[..n], Speed::Full).is_none());
    }
    for (i, v) in [
        (0, 8),
        (2, 33),
        (3, 4),
        (5, 0),
        (9, 0),
        (12, 1),
        (13, 0),
        (14, 8),
        (15, 0),
        (16, 2),
        (18, 8),
        (23, 0),
        (24, 1),
        (27, 8),
        (29, 0x80),
        (29, 3),
        (30, 2),
        (31, 7),
        (32, 0x10),
        (33, 0),
    ] {
        let mut b = GOOD;
        b[i] = v;
        assert_eq!(boot_keyboard(&b, Speed::Full), None, "байт {i} = {v}");
    }
    let mut b = GOOD.to_vec();
    b.extend_from_slice(&[0, 1]);
    b[2] = b.len() as u8;
    assert!(boot_keyboard(&b, Speed::Full).is_none());
    b.truncate(27);
    b.extend_from_slice(&[9, 4, 3, 0, 1, 3, 1, 2, 0]);
    b.extend_from_slice(&GOOD[27..]);
    b[2] = b.len() as u8;
    assert!(boot_keyboard(&b, Speed::Full).is_none());
}

#[test]
fn reports_are_sets_and_errors_leave_previous_state() {
    let mut keys = hid::Keys::default();
    let mut out = Vec::new();
    let mut report = |b: &[u8]| {
        out.clear();
        let ok = keys.report(b, |code, down| out.push((code, down)));
        (ok, out.clone())
    };
    assert_eq!(
        report(&[2, 0, 4, 5, 0, 0, 0, 0]),
        (true, std::vec![(42, true), (30, true), (48, true)])
    );
    assert_eq!(report(&[2, 0, 5, 4, 0, 0, 0, 0]), (true, Vec::new()));
    for b in [
        &[0, 0, 4, 4, 0, 0, 0, 0][..],
        &[0, 0, 1, 1, 1, 1, 1, 1],
        &[0, 1, 0, 0, 0, 0, 0, 0],
        &[0; 7],
    ] {
        assert_eq!(report(b), (false, Vec::new()));
    }
    assert_eq!(
        report(&[0, 0, 5, 0, 0, 0, 0, 0]),
        (true, std::vec![(30, false), (42, false)])
    );
    assert_eq!(
        report(&[5, 0, 41, 0, 0, 0, 0, 0]),
        (
            true,
            std::vec![(48, false), (29, true), (56, true), (1, true)]
        )
    );
}

#[test]
fn mutated_usb_descriptors_and_reports_are_bounded() {
    let mut seeds = std::vec![
        GOOD.to_vec(),
        GOOD[..9].to_vec(),
        std::vec![4, 0, 0x04, 0x52, 0, 0, 0, 0],
        std::vec![0, 0, 1, 1, 1, 1, 1, 1],
        std::vec![18, 1, 0, 2, 0, 0, 0, 8]
    ];
    seeds.push([0; 8].to_vec());
    aid_mutfuzz::run("usb-boot", &seeds, 4000, aid_mutfuzz::as_is, |b| {
        if let Some(size) = config_size(b) {
            assert!(b.len() >= 9 && (9..=CONFIG_MAX).contains(&size));
        }
        for speed in [Speed::Low, Speed::Full, Speed::High] {
            if let Some(k) = boot_keyboard(b, speed) {
                assert_eq!(config_size(b), Some(b.len()));
                assert!(k.configuration != 0 && (3..=31).contains(&k.dci) && k.dci & 1 == 1);
                assert!((8..=1024).contains(&k.max_packet) && k.interval <= 15);
            }
            if let Some(n) = speed.packet_size(b) {
                assert!(matches!(n, 8 | 16 | 32 | 64));
            }
        }
        let mut keys = hid::Keys::default();
        let mut down = 0u128;
        for data in b.chunks(8) {
            let prev = down;
            let good = keys.report(data, |code, pressed| {
                assert!((1..128).contains(&code));
                let mask = 1u128 << code;
                assert_eq!(pressed, down & mask == 0);
                down ^= mask;
            });
            if good {
                assert_eq!(data.len(), 8);
                assert!(down.count_ones() <= 12);
            } else {
                assert_eq!(prev, down);
            }
            assert_eq!(
                keys.report(data, |_, _| panic!("повтор того же набора")),
                good
            );
        }
    });
}
