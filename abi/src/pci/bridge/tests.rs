// SPDX-License-Identifier: Apache-2.0
use super::super::BarIo;
use super::*;
use core::cell::Cell;
extern crate std;
use std::vec;

const M: u64 = 1 << 20;
const L: u64 = 0x1000_0000;
const H: u64 = 0x80_0000_0000;

fn host() -> Windows {
    Windows {
        low: Window::new(L, 8 * M, 0).unwrap(),
        high: Window::new(H, H, 0).unwrap(),
    }
}

fn one(addr: u64, size: u64, flags: u32) -> Probe {
    let mask = size.wrapping_neg();
    let mut saved = [0; BARS];
    let mut masks = [0; BARS];
    saved[0] = addr as u32 | flags;
    masks[0] = mask as u32 | flags;
    if flags & 4 != 0 {
        saved[1] = (addr >> 32) as u32;
        masks[1] = (mask >> 32) as u32;
    }
    Probe::decode(saved, masks).unwrap()
}

fn port(at: u64) -> Probe {
    let mut p = one(at, 4096, 0);
    p.count = 2;
    p
}

#[test]
fn secondary_numbers_are_unique_and_respect_firmware_ranges() {
    let mut busy = BusMap::EMPTY;
    assert_eq!(busy.next(0xff, 0xff), None);
    assert_eq!(busy.next(0xc0, 0xc3), Some(0xc1));
    let segment = Buses::decode(0xc0, 0xff, 0x88c3_c1c0).unwrap();
    assert!(busy.insert(segment));
    let before = busy;
    assert!(!busy.insert(Buses {
        secondary: 0xc3,
        subordinate: 0xff
    }));
    assert_eq!(busy, before);
    assert_eq!(busy.next(0xc0, 0xc3), None);
    assert_eq!(busy.next(0xc0, 0xff), Some(0xc4));
    assert_eq!(Buses::single(0xc0, 0xc4, 0x8800_0000), 0x88c4_c4c0);
    for reg in [
        0x00c1_c100,
        0x00c0_c0c0,
        0x00c1_c2c0,
        0x00c4_c1c0,
        0x00c1_00c0,
    ] {
        assert!(Buses::decode(0xc0, 0xc3, reg).is_none());
    }
    assert!(busy.insert(Buses::decode(0xc0, 0xff, 0).unwrap()));
    assert!(busy.insert(Buses::decode(0xc0, 0xff, 0x00ff_ffc0).unwrap()));
    assert_eq!(busy.next(0xfe, 0xff), None);
}

struct TwoWords {
    words: [Cell<u32>; 2],
}

impl BarIo for TwoWords {
    fn read(&self, i: usize) -> Option<u32> {
        Some(self.words[i].get())
    }
    fn write(&self, i: usize, v: u32) -> bool {
        self.words[i].set(if v == u32::MAX {
            if i == 0 { 0xffff_f000 } else { 0 }
        } else {
            v
        });
        true
    }
}

#[test]
fn port_probe_never_touches_bus_numbers() {
    let d = TwoWords {
        words: [Cell::new(0x1800_0000), Cell::new(0)],
    };
    let p = Probe::read_port(&d).unwrap();
    assert_eq!(p.address(0), Some(0x1800_0000));
    let (at, free) = p.place_port(host()).unwrap();
    assert_eq!(free.low.base, L);
    assert_eq!(free.low.end, L + 8 * M - 4096);
    assert_eq!(at[0], free.low.end);
    assert!(p.program(&d, &at));
    assert!(p.restore(&d));
    d.words[1].set(4);
    assert!(Probe::read_port(&d).is_none());
    assert_eq!(d.words[1].get(), 4);
}

#[test]
fn forwarded_addresses_include_padding_and_port_bars() {
    let own = port(L + 8 * M - 4096);
    let mut w = host();
    w.low.base += 4096;
    let (at, free) = one(0, 4096, 0).place_behind(w, true).unwrap();
    assert_eq!(at[0], L + M);
    assert_eq!(free.low.base, L + 2 * M);
    let f = Forward::checked(host(), &one(at[0], 4096, 0), &own, true).unwrap();
    assert_eq!(f.registers, [0x1010_1010, 0x0001_fff1, 0, 0]);
    for addr in [L + M, L + 2 * M - 4096, L + 8 * M - 4096] {
        let other = Resources::bars(&one(addr, 4096, 0), host()).unwrap();
        assert!(other.overlaps(&f.resources));
        assert!(f.resources.overlaps(&other));
    }
    let next = Resources::bars(&one(L + 2 * M, 4096, 0), host()).unwrap();
    assert!(!next.overlaps(&f.resources));
    assert_eq!(
        Forward::checked(host(), &one(L + 7 * M, 4096, 0), &own, true),
        Err(Error::Busy)
    );
    w.low.end = L + M + 4096;
    assert!(one(0, 4096, 0).place_behind(w, true).is_none());
    assert_eq!(
        Forward::checked(w, &one(L + M, 4096, 0), &port(L + 4096), true),
        Err(Error::OutOfRange)
    );
}

#[test]
fn only_wide_prefetchable_bars_can_use_the_upper_aperture() {
    let own = port(L + 8 * M - 4096);
    let wide = one(0, 8 << 30, 12);
    let (at, free) = wide.place_behind(host(), true).unwrap();
    assert_eq!(at[0], H);
    assert_eq!(free.high.base, H + (8 << 30));
    assert_eq!(free.low, host().low);
    assert!(wide.place_behind(host(), false).is_none());
    let f = Forward::checked(host(), &one(H, 8 << 30, 12), &own, true).unwrap();
    assert_eq!(f.registers, [0xfff0, 0xfff1_0001, 0x80, 0x81]);
    assert_eq!(
        Forward::checked(host(), &one(H, 4096, 4), &own, true),
        Err(Error::OutOfRange)
    );
    assert_eq!(
        Forward::checked(host(), &one(H, 4096, 12), &own, false),
        Err(Error::OutOfRange)
    );
    for (flags, wide) in [(4, true), (4, false), (12, false)] {
        let (at, free) = one(0, 4096, flags).place_behind(host(), wide).unwrap();
        assert_eq!(at[0], L);
        assert_eq!(free.low.base, L + M);
        assert_eq!(free.high, host().high);
    }
}

fn port_config() -> std::vec::Vec<u8> {
    let mut cfg = vec![0; 0x150];
    for (off, v) in [
        (4, 1u32 << 20),
        (8, 0x0604_0000),
        (0xc, 1 << 16),
        (0x24, 0x0001_fff1),
        (0x34, 0x54),
        (0x54, 0x0142_4810),
        (0x48, 0x4011),
        (0x40, 0x000d),
        (0x100, 0x1482_0001),
        (0x148, 0x0001_000d),
        (0x14c, 0x5f),
    ] {
        cfg[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    cfg
}

fn identify(data: &[u8]) -> Option<RootPort> {
    RootPort::inspect(|at| {
        assert!(at <= 0xffc && at % 4 == 0);
        Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
    })
}

#[test]
fn requires_native_port_and_acs_and_bounded_capability_lists() {
    let cfg = port_config();
    assert_eq!(
        identify(&cfg),
        Some(RootPort {
            acs: 0x14c,
            wide: true
        })
    );
    for (off, v) in [
        (0x54, 0x0162_4810u32),
        (0x54, 0x0142_5410),
        (0x34, 0x45),
        (0x100, 0x1002_0001),
        (0x100, 0xffc2_0001),
        (0x100, 0x1492_0001),
        (0x148, 0x1001_000d),
        (0x148, 0x14c1_000d),
        (0x14c, u32::MAX),
        (0x14c, 0x1e),
        (0x24, 0x0000_fff1),
        (0x48, 0x8000_4011),
        (0x38, 1),
        (0x3c, 0x0008_0000),
        (0x08, 0x0604_0100),
    ] {
        let mut bad = cfg.clone();
        bad[off..off + 4].copy_from_slice(&v.to_le_bytes());
        assert_eq!(identify(&bad), None, "register {off:x}");
    }
    assert!(single_endpoint(0x11e8_1234, 0, 0x00ff_0010));
    for (id, h, c) in [
        (0, 0, 0),
        (0xffff, 0, 0),
        (1, 1 << 16, 0),
        (1, 0x80 << 16, 0),
        (1, 0, 0x0300_0000),
    ] {
        assert!(!single_endpoint(id, h, c));
    }
}

fn cfg_word(cfg: &[u8], at: usize) -> Option<u32> {
    assert!(at <= 0xffc && at.is_multiple_of(4));
    Some(u32::from_le_bytes(cfg.get(at..at + 4)?.try_into().ok()?))
}

#[test]
fn rejects_ari_forwarding_before_numbering_the_bus() {
    for role in [4u32, 6] {
        let mut cfg = port_config();
        cfg[0x54..0x58].copy_from_slice(&((role << 20) | 0x0002_4810).to_le_bytes());
        assert!(Port::inspect(|at| cfg_word(&cfg, at)).is_some());
        cfg[0x7c] = 0x20;
        assert!(Port::inspect(|at| cfg_word(&cfg, at)).is_none());
        cfg[0x34] = 0xf0;
        cfg[0xf0..0xf4].copy_from_slice(&((role << 20) | 0x0002_0010).to_le_bytes());
        assert!(Port::inspect(|at| cfg_word(&cfg, at)).is_none());
    }
}

#[test]
fn legacy_config_end_differs_from_an_incomplete_pcie_list() {
    let run = |cfg: &[u8]| conventional_rids(|at| cfg_word(cfg, at));
    let mut cfg = port_config();
    assert!(run(&cfg));
    assert!(!run(&cfg[..0x14b]));
    for next in [0x102, 0x80, 0x100, 0x14c] {
        cfg[0x100..0x104].copy_from_slice(&((next << 20) | 0x0002_0001u32).to_le_bytes());
        assert!(!run(&cfg));
    }
    let mut cfg = port_config();
    for head in [0u32, u32::MAX, 0x0001_000e, 0x0001_0010, 0x0000_0001] {
        cfg[0x148..0x14c].copy_from_slice(&head.to_le_bytes());
        assert!(!run(&cfg));
    }
    cfg[0x100..0x104].fill(0);
    assert!(run(&cfg));
    cfg[0x100..0x104].fill(0xff);
    assert!(!run(&cfg));
    cfg[0x34] = 0x48;
    assert!(run(&cfg));
    cfg[0x41] = 0x48;
    assert!(!run(&cfg));
    cfg[6] = 0;
    assert!(run(&cfg));
}

#[test]
fn fuzz_rid_list() {
    let valid = port_config();
    let mut vf = valid.clone();
    vf[0x148] = 0x10;
    let mut partial = valid.clone();
    partial[0x102] = 0x90;
    let mut legacy = valid.clone();
    legacy[0x100..0x104].fill(0xff);
    legacy[0x34] = 0x48;
    aid_mutfuzz::run(
        "pci-rids",
        &[valid, vf, partial, legacy],
        2500,
        aid_mutfuzz::as_is,
        |data| {
            if !conventional_rids(|at| cfg_word(data, at)) {
                return;
            }
            let first = cfg_word(data, 0x100).unwrap();
            if first == 0 {
                return;
            }
            let legacy = first == u32::MAX;
            if legacy && cfg_word(data, 4).unwrap() & (1 << 20) == 0 {
                return;
            }
            let mut at = if legacy {
                (cfg_word(data, 0x34).unwrap() & 255) as usize
            } else {
                0x100
            };
            let mut seen = [false; 1024];
            while at != 0 {
                assert!(!seen[at / 4]);
                seen[at / 4] = true;
                let cap = cfg_word(data, at).unwrap();
                if legacy {
                    assert!((0x40..=0xfc).contains(&at) && cap & 255 != 0x10);
                    at = (cap >> 8 & 255) as usize;
                } else {
                    assert!(at >= 256 && cap >> 16 & 15 != 0);
                    assert!(![14, 16, 65535].contains(&(cap & 65535)));
                    at = (cap >> 20) as usize;
                }
            }
        },
    );
}

fn overlapping_acs() -> std::vec::Vec<u8> {
    // Указатель из заголовка по 0x14c ведёт назад на ACS. Без проверки
    // установка ACS переписала бы уже прочитанный заголовок.
    let mut cfg = port_config();
    cfg[0x100..0x104].copy_from_slice(&0x14c2_0001u32.to_le_bytes());
    cfg[0x14c..0x150].copy_from_slice(&0x1481_001fu32.to_le_bytes());
    cfg
}

#[test]
fn acs_control_cannot_also_be_an_extended_capability_header() {
    assert_eq!(identify(&overlapping_acs()), None);

    // Обратная ссылка без пересечения допустима, в том числе если
    // заголовок ACS и регистр управления попали в разные слова битовой карты.
    let mut cfg = port_config();
    cfg.resize(4096, 0);
    cfg[0x100..0x104].copy_from_slice(&0x3002_0001u32.to_le_bytes());
    cfg[0x300..0x304].copy_from_slice(&0x1fc1_001fu32.to_le_bytes());
    cfg[0x1fc..0x200].copy_from_slice(&0x0001_000du32.to_le_bytes());
    cfg[0x200..0x204].copy_from_slice(&0x0000_001fu32.to_le_bytes());
    assert_eq!(identify(&cfg).unwrap().acs, 0x200);
    cfg[0x300..0x304].copy_from_slice(&0xff81_001fu32.to_le_bytes());
    cfg[0xff8..0xffc].copy_from_slice(&0x0001_000du32.to_le_bytes());
    cfg[0xffc..].copy_from_slice(&0x0000_001fu32.to_le_bytes());
    assert_eq!(identify(&cfg).unwrap().acs, 0xffc);
}

#[test]
fn fuzz_port_config() {
    let cfg = port_config();
    let seeds = [
        cfg.clone(),
        cfg[..0x14c].to_vec(),
        overlapping_acs(),
        vec![0xff; 4096],
    ];
    aid_mutfuzz::run("pci-bridge", &seeds, 4000, aid_mutfuzz::as_is, |data| {
        if let Some(port) = identify(data) {
            assert!(port.acs <= 0xffc && port.acs >= 0x104);
            let reg = u32::from_le_bytes(data[port.acs..port.acs + 4].try_into().unwrap());
            assert_eq!(reg & ACS_REQUIRED, ACS_REQUIRED);
            let mut at = 0x100;
            for _ in 0..48 {
                assert_ne!(at, port.acs);
                let cap = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                at = (cap >> 20) as usize;
                if at == 0 {
                    break;
                }
            }
            assert_eq!(at, 0);
        }
    });
}

#[test]
fn failed_control_write_or_publication_restores_every_register() {
    let cap = RootPort {
        acs: 0x14c,
        wide: true,
    };
    let registers = [0x1040_1040, 0xfff1_0001, 0x80, 0x81];
    let before = [0x5f, 0xfff0, 0x0001_fff1, 0, 0];
    let index = |reg| {
        [
            cap.acs,
            MEMORY,
            PREFETCH,
            PREFETCH_BASE_HI,
            PREFETCH_LIMIT_HI,
        ]
        .iter()
        .position(|&v| v == reg)
        .unwrap()
    };
    for fail in 0..=5 {
        let state = Cell::new(before);
        let calls = Cell::new(0);
        let published = Cell::new(false);
        let result = cap.install(
            |reg| if reg == 4 { 0 } else { state.get()[index(reg)] },
            |reg, value| {
                let n = calls.get();
                calls.set(n + 1);
                if fail < 5 && n == fail {
                    return;
                }
                let mut v = state.get();
                v[index(reg)] = value | if reg == cap.acs { 0x5f } else { 0 };
                state.set(v);
            },
            registers,
            || {
                published.set(true);
                Err::<(), _>(Error::NoResources)
            },
        );
        let reason = if fail < 5 {
            Error::BadState
        } else {
            Error::NoResources
        };
        assert_eq!(result, Err(InstallError::Rejected(reason)));
        assert_eq!(state.get(), before);
        assert_eq!(published.get(), fail == 5);
    }
}

#[test]
fn unconfirmed_rollback_and_live_port_fail_closed() {
    let cap = RootPort {
        acs: 0x14c,
        wide: false,
    };
    let registers = [0x1040_1040, 0xfff0, 0, 0];
    let result = cap.install(
        |_| 6,
        |_, _| panic!("write to a live port"),
        registers,
        || Ok(()),
    );
    assert_eq!(result, Err(InstallError::Rejected(Error::BadState)));
    let memory = Cell::new(0xfff0);
    let control = Cell::new(0u32);
    let result = cap.install(
        |at| match at {
            4 => 0,
            MEMORY => memory.get(),
            PREFETCH => 0xfff0,
            0x14c => control.get() | 0x5f,
            _ => panic!("upper register of a 32-bit port"),
        },
        |at, value| match at {
            MEMORY if value != 0xfff0 => memory.set(value),
            MEMORY | PREFETCH => {}
            0x14c => control.set(value),
            _ => panic!("upper register of a 32-bit port"),
        },
        registers,
        || Err::<(), _>(Error::NoResources),
    );
    assert_eq!(result, Err(InstallError::Unconfirmed));
    assert_eq!(control.get(), 0);
    assert_eq!(memory.get(), registers[0]);
}

#[test]
fn forwarding_reserves_holes_and_both_windows() {
    // BAR0 и BAR1 на расстоянии двух МиБ, BAR2/3 — одно широкое окно.
    let mut saved = [0; BARS];
    saved[0] = L as u32;
    saved[1] = (L + 2 * M) as u32;
    saved[2] = 12;
    saved[3] = (H >> 32) as u32;
    let masks = [0xffff_f000, 0xffff_f000, 0xffff_f00c, u32::MAX, 0, 0];
    let child = Probe::decode(saved, masks).unwrap();
    let route = Forward::checked(host(), &child, &port(L + 7 * M), true).unwrap();
    assert_eq!(route.registers, [0x1020_1000, 0x0001_0001, 0x80, 0x80]);
    for addr in [L + M, H + M - 4096] {
        let flags = if addr >= H { 12 } else { 0 };
        let other = Resources::bars(&one(addr, 4096, flags), host()).unwrap();
        assert!(route.resources.overlaps(&other));
    }
    assert_eq!(
        Forward::checked(host(), &child, &port(L + M), true),
        Err(Error::Busy)
    );
    saved[1] = saved[0];
    let clash = Probe::decode(saved, masks).unwrap();
    assert_eq!(
        Forward::checked(host(), &clash, &port(L + 7 * M), true),
        Err(Error::Busy)
    );
}

#[test]
fn allocation_preserves_window_edges_and_checked_rounding() {
    let high_edge = Window::new(u64::MAX - 2 * M + 1, 2 * M - 1, 0).unwrap();
    let w = Windows {
        low: host().low,
        high: high_edge,
    };
    let near_wrap = one(u64::MAX - 4095 - 4096, 4096, 12);
    assert_eq!(
        Forward::checked(w, &near_wrap, &port(L + 7 * M), true),
        Err(Error::OutOfRange)
    );
    for left in [0, 4096, M - 4096, M, M + 4096] {
        for right in [0, 4096, M - 4096, M, M + 4096] {
            for size in [4096, M, 2 * M, 4 * M, 8 * M] {
                let w = Windows {
                    low: Window::new(L + left, 8 * M - left - right, 0).unwrap(),
                    high: Window::new(H + right, 8 * M - left - right, 0).unwrap(),
                };
                let (local, remaining) = port(0).place_port(w).unwrap();
                let own = port(local[0]);
                for wide in [false, true] {
                    for flags in [0, 4, 8, 12] {
                        let Some((at, next)) = one(0, size, flags).place_behind(remaining, wide)
                        else {
                            continue;
                        };
                        let child = one(at[0], size, flags);
                        let plan = Forward::checked(w, &child, &own, wide).unwrap();
                        let high = at[0] >= H;
                        let aperture = plan.resources.0[usize::from(high)];
                        if high {
                            assert!(wide && flags == 12);
                            assert_eq!(next.low, remaining.low);
                            assert_eq!(aperture.end, next.high.base);
                        } else {
                            assert_eq!(next.high, remaining.high);
                            assert_eq!(aperture.end, next.low.base);
                        }
                        assert_eq!(aperture.start % M, 0);
                        assert_eq!(aperture.end % M, 0);
                        assert!(aperture.start <= at[0] && at[0] + size <= aperture.end);
                        assert!(next.low.base <= next.low.end && next.high.base <= next.high.end);
                    }
                }
            }
        }
    }
}

/// Индекс и роль порта не дают разрешения на ACS там, где устройства
/// его не реализуют. Соседи переключаются как единая группа.
#[test]
fn switches_without_acs_use_only_window_registers() {
    use crate::pci::topology::Kind;
    for (role, kind) in [(5u32, Kind::Upstream), (6, Kind::Downstream)] {
        let mut cfg = port_config();
        cfg[0x54..0x58].copy_from_slice(&((role << 20) | 0x0002_4810).to_le_bytes());
        cfg[0x100..0x104].copy_from_slice(&0x0002_0001u32.to_le_bytes());
        let read = |at: usize| Some(u32::from_le_bytes(cfg.get(at..at + 4)?.try_into().ok()?));
        let p = Port::inspect(read).unwrap();
        assert_eq!(p.kind, kind);
        assert!(p.acs.is_none() && RootPort::inspect(read).is_none());
        let regs = Cell::new([0u32; 4]);
        let offsets = [MEMORY, PREFETCH, PREFETCH_BASE_HI, PREFETCH_LIMIT_HI];
        let index = |r| {
            offsets
                .iter()
                .position(|v| *v == r)
                .expect("access outside forwarding windows")
        };
        let desired = p.desired([0x1000_1000, 0x0001_fff1, 0, 0]);
        assert!(p.apply(
            |off| if off == 4 { 0 } else { regs.get()[index(off)] },
            |off, word| {
                let mut v = regs.get();
                v[index(off)] = word;
                regs.set(v);
            },
            desired,
        ));
    }
}

#[test]
fn parent_reserves_the_whole_subtree_including_child_port_bars() {
    let root = port(L + 8 * M - 4096);
    let internal = port(L + 4 * M);
    let leaf = one(L + M, 4096, 0);
    let lower = Forward::checked(host(), &leaf, &internal, true).unwrap();
    let top = Forward::extend(host(), None, lower.resources, &root, true).unwrap();
    assert_eq!(top.registers[0], 0x1040_1010);
    // В просвете нет ни BAR, ни дочернего окна, но он уже принадлежит ветви.
    let gap = Resources::bars(&one(L + 2 * M, 4096, 0), host()).unwrap();
    assert!(top.resources.overlaps(&gap));
    let sibling = Resources::child(&one(L + 6 * M, 4096, 0), host()).unwrap();
    let joined = Forward::extend(host(), Some(&top), sibling, &root, true).unwrap();
    assert_eq!(joined.registers[0], 0x1060_1010);
    assert_eq!(
        Forward::extend(host(), Some(&top), sibling, &port(L + 7 * M), true),
        Err(Error::BadState)
    );
    let high = Resources::child(&one(H, 8 << 30, 12), host()).unwrap();
    assert_eq!(
        Forward::extend(host(), Some(&top), high, &root, false),
        Err(Error::OutOfRange)
    );
    let over = Forward::extend(host(), Some(&top), high, &root, true).unwrap();
    assert_eq!(over.registers[0], top.registers[0]);
    assert_eq!(over.registers[2..], [0x80, 0x81]);
}

#[test]
fn multi_function_slot_is_distinct_from_single_endpoint() {
    assert!(endpoint(0x10d3_8086, 1 << 23, 0x0200_0000));
    assert!(!single_endpoint(0x10d3_8086, 1 << 23, 0x0200_0000));
    assert!(!endpoint(0x10d3_8086, 1 << 23, 0x0300_0000));
    assert!(!endpoint(0x10d3_8086, 1 << 23, 0x0604_0000));
    assert!(!endpoint(0x10d3_8086, 0x0081_0000, 0x0200_0000));
}
