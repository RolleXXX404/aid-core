// SPDX-License-Identifier: Apache-2.0
use super::*;
use aid_abi::term::device::{self, FromDriver};

fn ev(code: u16, value: u32) -> [u8; 8] {
    let [a, b] = code.to_le_bytes();
    let [c, d, e, f] = value.to_le_bytes();
    [1, 0, a, b, c, d, e, f]
}

fn press(k: &mut Keyboard, code: u16) -> Option<Press> {
    let p = k.event(&ev(code, 1));
    assert_eq!(k.event(&ev(code, 0)), None);
    p
}

fn sym(c: char, mods: u8) -> Option<Press> {
    Some(Press::Key(Key {
        code: key::CHAR,
        mods,
        ch: c as u32,
    }))
}

#[test]
fn layout_case_and_control_are_independent() {
    let mut kb = Keyboard::default();
    assert_eq!(press(&mut kb, 16), sym('q', 0));
    kb.event(&ev(29, 1));
    assert_eq!(kb.event(&ev(57, 1)), sym(' ', key::CTRL));
    assert_eq!(kb.event(&ev(57, 2)), None);
    kb.event(&ev(57, 0));
    assert_eq!(press(&mut kb, 46), sym('c', key::CTRL));
    assert_eq!(press(&mut kb, 32), sym('d', key::CTRL));
    kb.event(&ev(29, 0));
    assert_eq!(press(&mut kb, 16), sym('й', 0));
    assert_eq!(press(&mut kb, 41), sym('ё', 0));
    press(&mut kb, 58);
    assert_eq!(press(&mut kb, 41), sym('Ё', 0));
    kb.event(&ev(42, 1));
    kb.event(&ev(54, 1));
    kb.event(&ev(42, 0));
    assert_eq!(press(&mut kb, 16), sym('й', key::SHIFT));
    assert_eq!(press(&mut kb, 4), sym('№', key::SHIFT));
    assert_eq!(press(&mut kb, 53), sym(',', key::SHIFT));
    kb.event(&ev(54, 0));
    assert_eq!(press(&mut kb, 53), sym('.', 0));
    kb.event(&ev(97, 1));
    kb.event(&ev(100, 1));
    assert_eq!(press(&mut kb, 1), Some(Press::Break));
    assert_eq!(press(&mut kb, 41), sym('`', 0));
}

#[test]
fn releases_repeats_and_loss_of_sync() {
    let mut kb = Keyboard::default();
    assert_eq!(kb.event(&ev(30, 2)), None);
    assert_eq!(kb.event(&ev(30, 1)), sym('a', 0));
    assert_eq!(kb.event(&ev(30, 1)), None);
    assert_eq!(kb.event(&ev(30, 2)), sym('a', 0));
    kb.event(&ev(29, 1));
    assert_eq!(kb.event(&[0, 0, 3, 0, 0, 0, 0, 0]), None);
    assert_eq!(kb.event(&ev(30, 2)), None);
    assert_eq!(press(&mut kb, 30), sym('a', 0));
    for n in 0..12 {
        let v = if n < 10 { 59 + n } else { 87 + n - 10 };
        assert_eq!(
            press(&mut kb, v),
            Some(Press::Key(Key {
                code: key::F1 + n,
                mods: 0,
                ch: 0
            }))
        );
    }
}

#[test]
fn leds_are_optional_and_toggle_on_the_first_press_only() {
    assert_eq!(led_mask(&[SELECT, EV_LED, 1, 0, 0, 0, 0, 0, 0xff]), 7);
    assert_eq!(led_mask(&[SELECT, EV_LED, 2, 0, 0, 0, 0, 0, 0xff]), 0);
    assert_eq!(led_mask(&[SELECT, EV_LED, 0, 0, 0, 0, 0, 0, 0xff]), 0);
    assert_eq!(led_mask(&[SELECT, SUBSEL, 1, 0, 0, 0, 0, 0, 7]), 0);
    let mut kb = Keyboard::default();
    assert_eq!(
        press(&mut kb, 79),
        Some(Press::Key(Key {
            code: key::END,
            mods: 0,
            ch: 0
        }))
    );
    for (code, led) in [(69, NUM), (58, CAPS), (70, SCROLL)] {
        let old = kb.indicators();
        for action in [1, 1, 2, 2, 0, 0] {
            assert_eq!(kb.event(&ev(code, action)), None);
            assert_eq!(kb.indicators(), old | led);
        }
    }
    assert_eq!(press(&mut kb, 79), sym('1', 0));
    assert_eq!(press(&mut kb, 30), sym('A', 0));
    kb.press(29, 1);
    kb.press(56, 1);
    assert_eq!(kb.press(1, 1), Some(Press::Break));
    assert_eq!(kb.indicators(), 0);
    assert_eq!(press(&mut kb, 30), sym('a', 0));
}

#[test]
fn mutated_reports_and_config_are_bounded() {
    let mut bitmap = vec![0xff; CONFIG_BYTES];
    bitmap[..3].copy_from_slice(&[0x11, 1, 128]);
    assert!(is_keyboard(&bitmap));
    let mut short = vec![0xff; 15];
    short[..3].copy_from_slice(&[0x11, 1, 7]);
    assert!(!is_keyboard(&short));
    let mut leds = bitmap.clone();
    leds[1] = EV_LED;
    aid_mutfuzz::run(
        "virtio-input-leds",
        &[leds, short.clone()],
        2000,
        aid_mutfuzz::as_is,
        |b| {
            let mask = led_mask(b);
            assert!(mask <= 7);
            if mask != 0 {
                assert!(
                    b.starts_with(&[SELECT, EV_LED])
                        && (1..=128).contains(&b[2])
                        && b.len() >= 8 + usize::from(b[2])
                );
                assert_eq!(mask, b[8] & 7);
            }
        },
    );
    let mut combination = Vec::new();
    for code in [29, 57, 57, 29, 42, 16, 16, 42, 103, 103, 28, 28, 128] {
        combination.extend_from_slice(&ev(code, 1));
        combination.extend_from_slice(&ev(code, 2));
        combination.extend_from_slice(&ev(code, 0));
    }
    let seeds = [
        bitmap,
        short,
        combination,
        ev(127, 1).to_vec(),
        ev(128, 1).to_vec(),
        ev(u16::MAX, 1).to_vec(),
    ];
    aid_mutfuzz::run("term-input", &seeds, 8000, aid_mutfuzz::as_is, |b| {
        let matches = b.len() >= 16
            && b[0] == 0x11
            && b[1] == 1
            && (8..=128).contains(&b[2])
            && usize::from(b[2]) + 8 <= b.len()
            && b[10] & 1 != 0
            && b[11] & 0x50 == 0x50
            && b[13] & 0x14 == 0x14
            && b[15] & 2 != 0;
        assert_eq!(is_keyboard(b), matches);
        let mut kb = Keyboard::default();
        for packet in b.chunks(8) {
            let Some(p) = kb.event(packet) else { continue };
            assert_eq!(packet.len(), 8);
            assert_eq!(&packet[..2], &[1, 0]);
            assert!(packet[2] < 128 && packet[3] == 0);
            assert!(matches!(packet[4], 1 | 2) && packet[5..] == [0; 3]);
            let Press::Key(k) = p else {
                assert_eq!((packet[2], packet[4]), (1, 1));
                continue;
            };
            let mut raw = [0; 12];
            let message = FromDriver::Keys(k);
            assert_eq!(message.encode(&mut raw), Some(12));
            assert_eq!(device::parse_from_driver(&raw, 0), Ok(message));
        }
    })
}
