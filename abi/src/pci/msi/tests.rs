// SPDX-License-Identifier: Apache-2.0
use super::*;

fn set(cfg: &mut [u8], at: usize, value: u32) {
    cfg[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn sample() -> [u8; 256] {
    let mut cfg = [0; 256];
    set(&mut cfg, 4, 1 << 20);
    set(&mut cfg, 0x34, 0xc0);
    set(&mut cfg, 0xc0, 0x0000_a010);
    set(&mut cfg, 0xa0, 0x0004_8011);
    set(&mut cfg, 0xa4, 0x1003);
    set(&mut cfg, 0xa8, 0x2003);
    set(&mut cfg, 0x80, 0x0180_0005);
    cfg
}

fn parse(cfg: &[u8]) -> Option<Interrupts> {
    Interrupts::read(|at| {
        assert!(at <= 252 && at.is_multiple_of(4));
        Some(u32::from_le_bytes(cfg.get(at..at + 4)?.try_into().ok()?))
    })
}

#[test]
fn separate_table_and_pending_spans() {
    let caps = parse(&sample()).unwrap();
    assert_eq!(
        caps.msi,
        Some(Msi {
            cap: 0x80,
            wide: true,
            masking: true
        })
    );
    let x = caps.msix.unwrap();
    assert_eq!(x.count, 5);
    assert_eq!(x.entry(4), Some((3, 0x1040)));
    assert_eq!(x.entry(5), None);
    assert!(x.valid(&[0, 0, 0, 0x2008, 0, 0]));
    assert!(!x.valid(&[0, 0, 0, 0x2007, 0, 0]));
    for (at, width, overlaps) in [
        (0xff8, 8, false),
        (0xfff, 2, true),
        (0x1000, 1, true),
        (0x104f, 1, true),
        (0x1050, 4, false),
        (0x1ffc, 8, true),
        (0x2007, 1, true),
        (0x2008, 1, false),
        (u64::MAX, 1, true),
    ] {
        assert_eq!(x.protected(3, at, width), overlaps);
    }
    assert!(!x.protected(2, 0x1000, 4));
}

#[test]
fn table_sizes_are_not_truncated() {
    for n in [1u32, 63, 64, 65, 2048] {
        let mut cfg = sample();
        set(&mut cfg, 0xa0, ((n - 1) << 16) | 0x11);
        set(&mut cfg, 0xa4, 0xffff_fff8);
        set(&mut cfg, 0xa8, 2);
        let x = parse(&cfg).unwrap().msix.unwrap();
        let limit = 0xffff_fff8u64 + u64::from(n) * 16;
        let pba = u64::from(n).div_ceil(64) * 8;
        assert_eq!(x.entry(n as u16 - 1), Some((0, limit - 16)));
        assert!(x.valid(&[limit, 0, pba, 0, 0, 0]));
        assert!(!x.valid(&[limit - 1, 0, pba, 0, 0, 0]));
        assert!(!x.valid(&[limit, 0, pba - 1, 0, 0, 0]));
    }
    for (reg, bad) in [(0xa4, 0x1006), (0xa8, 7), (0xa8, 0x104b), (0xa4, 0x2003)] {
        let mut cfg = sample();
        set(&mut cfg, reg, bad);
        assert!(!parse(&cfg).unwrap().msix.unwrap().valid(&[0x4000; 6]));
    }
}

#[test]
fn malformed_headers_never_reach_mmio() {
    for (reg, bad) in [
        (0x34, 0x3c),
        (0x34, 0x41),
        (0xc0, 0xa110),
        (0xc0, 0xc010),
        (0x80, 0xa005),
        (0x80, 0x11),
        (0xa0, 0xa811),
    ] {
        let mut cfg = sample();
        set(&mut cfg, reg, bad);
        assert!(parse(&cfg).is_none());
    }
    for (at, cap) in [
        (0xf8, 0x11),
        (0xf8, 5),
        (0xf4, 0x0080_0005),
        (0xec, 0x0180_0005),
    ] {
        let mut cfg = sample();
        set(&mut cfg, 0x34, at);
        set(&mut cfg, at as usize, cap);
        assert!(parse(&cfg).is_none());
    }
    let mut cfg = sample();
    set(&mut cfg, 0x34, 0xa8);
    set(&mut cfg, 0xa8, 0xa003);
    assert!(parse(&cfg).is_none());
    assert!(parse(&sample()[..0xa8]).is_none());
}

#[test]
fn fuzz_message_tables() {
    let cfg = sample();
    let seeds = [cfg.to_vec(), cfg[..0xc4].to_vec(), [0xff; 256].to_vec()];
    aid_mutfuzz::run("pci-msix", &seeds, 5000, aid_mutfuzz::as_is, |data| {
        let Some(caps) = parse(data) else { return };
        if let Some(m) = caps.msi {
            let bytes = 12 + usize::from(m.wide) * 4 + usize::from(m.masking) * 8;
            assert!(usize::from(m.cap) + bytes <= 256);
        }
        let Some(x) = caps.msix else { return };
        assert!((1..=2048).contains(&x.count));
        let sizes = [0x4000u64; BARS];
        if x.valid(&sizes) {
            let (bar, start) = x.entry(0).unwrap();
            let (_, last) = x.entry(x.count - 1).unwrap();
            assert!(last + 16 <= sizes[bar] && start % 8 == 0);
            assert!(x.protected(bar, start, 4) && x.protected(bar, last + 15, 1));
            let p = x.pending.start();
            let end = p + (u64::from(x.count - 1) / 64 + 1) * 8;
            assert!(end <= sizes[x.pending.bar()]);
            assert!(x.pending.bar() != bar || p >= last + 16 || end <= start);
            assert!(x.protected(x.pending.bar(), end - 1, 1));
        }
    });
}
