// SPDX-License-Identifier: Apache-2.0
use super::*;
use core::cell::Cell;
extern crate std;
use std::vec::Vec;

const BASE: u64 = 0x1000_0000;
const TOP: u64 = 1 << 39;

#[test]
fn scan_records_keep_the_wire_format_and_check_the_host_range() {
    let b = [37, 0, 0, 0, 0x11, 0x30, 0, 0, 0x34, 0x12, 0xe8, 0x11];
    let function = ScanRecord::Function {
        index: 37,
        rid: 0x3011,
        ids: 0x11e8_1234,
    };
    assert_eq!(function.to_bytes(), b);
    assert_eq!(ScanRecord::parse(&b, 0x30, 0x30), Some(function));
    assert_eq!(ScanRecord::parse(&b, 0x31, 0x4f), None);
    assert_eq!(ScanRecord::parse(&b, 0, 0x2f), None);
    let mut invalid = b;
    invalid[6] = 1;
    assert_eq!(ScanRecord::parse(&invalid, 0, 255), None);
    invalid = b;
    invalid[8..10].fill(0xff);
    assert_eq!(ScanRecord::parse(&invalid, 0, 255), None);
    assert_eq!(ScanRecord::parse(&b[..11], 0, 255), None);
    assert_eq!(ScanRecord::parse(&[0; 13], 0, 255), None);
    let mut end = [255, 255, 255, 255, 19, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(ScanRecord::End(19).to_bytes(), end);
    assert_eq!(
        ScanRecord::parse(&end, 0xc0, 0xff),
        Some(ScanRecord::End(19))
    );
    end[8] = 1;
    assert_eq!(ScanRecord::parse(&end, 0, 255), None);
}

#[test]
fn fuzz_scan_records() {
    let msg = ScanRecord::Function {
        index: 63,
        rid: 0x4fff,
        ids: 0x0005_1b36,
    };
    let seeds = [
        msg.to_bytes().to_vec(),
        ScanRecord::End(0).to_bytes().to_vec(),
    ];
    aid_mutfuzz::run("pci-report", &seeds, 2400, aid_mutfuzz::as_is, |b| {
        if let Some(record) = ScanRecord::parse(b, 0x30, 0x4f) {
            assert_eq!(record.to_bytes().as_slice(), b);
            if let ScanRecord::Function { index, rid, ids } = record {
                assert_ne!(index, u32::MAX);
                assert!((0x3000..=0x4fff).contains(&rid));
                assert_ne!(ids & 0xffff, 0xffff);
            }
        }
    });
}

fn windows() -> Windows {
    Windows {
        low: Window::new(BASE, 0x2000_0000, 0).unwrap(),
        high: Window::new(TOP, TOP, 0).unwrap(),
    }
}

/// Макет конфигурации. Чтение маски пары допустимо только когда оба
/// регистра одновременно содержат все единицы.
struct Device {
    raw: Cell<[u32; BARS]>,
    masks: [u32; BARS],
    reject: Cell<Option<(usize, u32)>>,
    truncate: Cell<bool>,
}

impl Device {
    fn new() -> Self {
        Self {
            raw: Cell::new([0x2000, 1, 0x0c, 2, 0x8004, 0]),
            masks: [
                0xffff_f000,
                0xffff_ff01,
                0x0c,
                0xffff_fffe,
                0xffff_c004,
                u32::MAX,
            ],
            reject: Cell::new(None),
            truncate: Cell::new(false),
        }
    }
}

impl BarIo for Device {
    fn read(&self, i: usize) -> Option<u32> {
        let v = self.raw.get();
        if v[i] == u32::MAX {
            if i >= 2 && v[i ^ 1] != u32::MAX {
                return None;
            }
            return Some(self.masks[i]);
        }
        Some(v[i])
    }

    fn write(&self, i: usize, value: u32) -> bool {
        assert_ne!(i, 1, "порт не меряем и не переписываем");
        if self.reject.get() == Some((i, value)) {
            return false;
        }
        let mut v = self.raw.get();
        v[i] = if value == u32::MAX || i == 3 || i == 5 {
            value
        } else {
            (value & !15) | (self.masks[i] & 15)
        };
        if self.truncate.get() && i == 3 && value == (TOP >> 32) as u32 {
            v[i] = 0;
        }
        self.raw.set(v);
        true
    }
}

#[test]
fn wide_bar_spans_two_words_and_rollback_restores_both_windows() {
    let d = Device::new();
    let old = d.raw.get();
    let probe = Probe::read(&d).unwrap();
    assert_eq!(d.raw.get(), old);
    assert_eq!(
        probe.bars[2],
        Bar {
            size: 8 << 30,
            wide: true
        }
    );
    assert_eq!(probe.address(2), Some(2 << 32));
    assert_eq!(probe.address(3), None);
    assert_eq!(probe.address(5), None);
    let initial = windows();
    let (at, after) = probe.place(initial).unwrap();
    assert_eq!(at, [BASE, 0, TOP, 0, TOP + (8 << 30), 0]);
    assert_eq!(after.low.base, BASE + 4096);
    assert_eq!(after.high.base, TOP + (8 << 30) + 16384);
    assert!(probe.program(&d, &at));
    let now = Probe::read(&d).unwrap();
    assert_eq!(now.address(2), Some(TOP));
    assert_eq!(now.address(4), Some(at[4]));
    assert!(probe.restore(&d));
    assert_eq!(d.raw.get(), old);
    assert_eq!(probe.place(initial).unwrap(), (at, after));
}

#[test]
fn failed_probe_or_short_write_never_publishes_truncated_addresses() {
    let d = Device::new();
    let old = d.raw.get();
    for i in [0, 2, 3, 4, 5] {
        d.reject.set(Some((i, u32::MAX)));
        assert!(Probe::read(&d).is_none());
        assert_eq!(d.raw.get(), old);
    }
    d.reject.set(None);
    let probe = Probe::read(&d).unwrap();
    let (at, _) = probe.place(windows()).unwrap();
    d.reject.set(Some((5, (at[4] >> 32) as u32)));
    assert!(!probe.program(&d, &at));
    assert!(probe.restore(&d));
    assert_eq!(d.raw.get(), old);
    d.reject.set(None);
    d.truncate.set(true);
    assert!(!probe.program(&d, &at));
    assert!(probe.restore(&d));
    assert_eq!(d.raw.get(), old);
}

#[test]
fn fallback_and_prefetch_rules() {
    let d = Device::new();
    let probe = Probe::read(&d).unwrap();
    let mut w = windows();
    w.high = Window::new(TOP, TOP, PREFETCH_ONLY).unwrap();
    let (at, _) = probe.place(w).unwrap();
    assert_eq!((at[2], at[4]), (TOP, BASE + 16384));
    assert_eq!(w.offset(TOP, probe.bars[4], false), None);
    assert_eq!(w.offset(TOP, probe.bars[2], true), Some((true, 0)));
    w.high = Window::new(TOP, 8 << 30, 0).unwrap();
    assert_eq!(probe.place(w).unwrap().0, at);
    w.high = Window::default();
    assert_eq!(probe.place(w), None, "8 ГиБ не помещаются в 32 бита");
    assert!(Window::new(u64::MAX, 1, 0).is_none());
    assert!(Window::new(0, 4096, 2).is_none());
    let mut w = windows();
    let small = Bar {
        size: 4096,
        wide: false,
    };
    assert_eq!(w.offset(TOP, small, true), None);
    assert_eq!(w.offset(BASE + 1, small, true), None);
    w.low = Window::new(0xffff_f000, 8192, 0).unwrap();
    assert_eq!(w.offset(0xffff_f000, small, false), Some((false, 0)));
    assert_eq!(w.offset(1 << 32, small, false), None);
    assert_eq!(
        w.offset(
            1 << 32,
            Bar {
                wide: true,
                ..small
            },
            true
        ),
        None
    );
}

#[test]
fn malformed_masks_and_pairs_are_rejected() {
    let mut d = Device::new();
    d.masks[0] = 0xffff_e800;
    assert!(Probe::read(&d).is_none());
    let mut d = Device::new();
    d.masks[3] = 0;
    assert!(Probe::read(&d).is_none());
    let mut bars = [Bar::default(); BARS];
    bars[0] = Bar {
        size: 16,
        wide: true,
    };
    bars[1] = Bar {
        size: 16,
        wide: false,
    };
    assert!(place_bars(&bars, 0, 64).is_none());
    let mut raw = [0; BARS];
    raw[BARS - 1] = 4;
    assert!(Probe::decode(raw, raw).is_none());
    for kind in [2, 6, 10, 14] {
        raw = [0; BARS];
        raw[1] = kind;
        assert!(Probe::decode(raw, raw).is_none());
    }
}

#[test]
fn mutated_bar_masks_never_escape_windows() {
    let d = Device::new();
    let mut last = [0u32; BARS];
    last[5] = 4;
    let seeds: Vec<Vec<u8>> = [
        (d.raw.get(), d.masks),
        ([0; BARS], [0xffff_f000; BARS]),
        ([4, 0, 0, 0, 0, 0], [4, 0xffff_fffc, 0, 0, 0, 0]),
        ([0; BARS], [0; BARS]),
        (last, last),
    ]
    .into_iter()
    .map(|(raw, masks)| {
        raw.into_iter()
            .chain(masks)
            .flat_map(u32::to_le_bytes)
            .collect()
    })
    .collect();
    aid_mutfuzz::run("pci-bars", &seeds, 6000, aid_mutfuzz::as_is, |buf| {
        let Some(words) = buf.as_chunks::<4>().0.first_chunk::<{ 2 * BARS }>() else {
            return;
        };
        let raw = core::array::from_fn(|i| u32::from_le_bytes(words[i]));
        let masks = core::array::from_fn(|i| u32::from_le_bytes(words[i + BARS]));
        let Some(probe) = Probe::decode(raw, masks) else {
            return;
        };
        for (i, b) in probe.bars.iter().enumerate() {
            if b.size == 0 {
                continue;
            }
            assert!(b.size >= 16 && b.size.is_power_of_two());
            assert_eq!(raw[i] & 7, if b.wide { 4 } else { 0 });
            if b.wide {
                assert!(i + 1 < BARS && probe.bars[i + 1] == Bar::default());
            }
        }
        for high in [
            windows().high,
            Window::new(TOP, TOP, PREFETCH_ONLY).unwrap(),
            Window::default(),
        ] {
            let w = Windows { high, ..windows() };
            let Some((at, after)) = probe.place(w) else {
                continue;
            };
            let mut cursor = [w.low.base, high.base];
            for (i, b) in probe.bars.iter().enumerate() {
                let addr = at[i];
                if b.size == 0 {
                    assert_eq!(addr, 0);
                    continue;
                }
                let up = addr >= TOP;
                let k = usize::from(up);
                let which = if up { high } else { w.low };
                assert!(!up || b.wide);
                assert!(!which.prefetch_only || raw[i] & 8 != 0);
                assert_eq!(addr % b.size, 0);
                assert!(addr >= cursor[k]);
                assert!(u128::from(addr) + u128::from(b.size) <= u128::from(which.end));
                assert_eq!(
                    w.offset(addr, *b, raw[i] & 8 != 0),
                    Some((up, addr - which.base))
                );
                cursor[k] = addr + b.size;
            }
            assert_eq!(cursor, [after.low.base, after.high.base]);
        }
    });
}
