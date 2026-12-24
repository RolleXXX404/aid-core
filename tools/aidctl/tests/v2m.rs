// SPDX-License-Identifier: Apache-2.0
//! Модель банков GICv2 и окна v2m. Порядок масок интерфейсов специально
//! отличается от порядка ЦП. Отдельно проверяется реальная доставка в QEMU.
#![forbid(unsafe_code)]

use aid_abi::Error;
use aid_fdt::v2m::Frame;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

const LPI_MAX: usize = 64;
const DRIVER_PRIORITY: u8 = 0xa0;
static CONFIG: Mutex<()> = Mutex::new(());
static CPU: AtomicUsize = AtomicUsize::new(0);
static TYPER: AtomicU32 = AtomicU32::new(0);
static IIDR: AtomicU32 = AtomicU32::new(0);
static STUCK: AtomicBool = AtomicBool::new(false);
static BLOCK_MOVE: AtomicU32 = AtomicU32::new(0);
static MASKS: Mutex<[u8; 160]> = Mutex::new([0; 160]);
static ENABLED: Mutex<[u32; 5]> = Mutex::new([0; 5]);

mod mmio {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Window(pub u8);
    impl Window {
        pub fn map(pa: u64, len: u64) -> Option<Self> {
            (pa == 0x8020000 && len == 4096).then_some(Self(2))
        }
        pub fn read32(self, off: usize) -> u32 {
            match (self.0, off) {
                (2, 8) => TYPER.load(Ordering::Relaxed),
                (2, 0xfcc) => IIDR.load(Ordering::Relaxed),
                (0, 4) => 4,
                (0, 0x100..0x114) => ENABLED.lock().unwrap()[(off - 0x100) / 4],
                (0, 0x300..0x314) if STUCK.load(Ordering::Relaxed) => u32::MAX,
                (0, _) | (1, _) => 0,
                _ => panic!("вне модели {off:x}"),
            }
        }
        pub fn write32(self, off: usize, v: u32) {
            assert_ne!(self.0, 2);
            if self.0 != 0 {
                return;
            }
            match off {
                0x100..0x114 => ENABLED.lock().unwrap()[(off - 0x100) / 4] |= v,
                0x180..0x194 => ENABLED.lock().unwrap()[(off - 0x180) / 4] &= !v,
                _ => (),
            }
        }
        pub fn read8(self, off: usize) -> u8 {
            assert_eq!(self.0, 0);
            if off == 0x800 {
                [4, 1][CPU.load(Ordering::Relaxed)]
            } else {
                MASKS.lock().unwrap()[off - 0x800]
            }
        }
        pub fn write8(self, off: usize, v: u8) {
            assert_eq!(self.0, 0);
            if off >= 0x800 {
                let left = BLOCK_MOVE.load(Ordering::Relaxed);
                if left != 0 {
                    BLOCK_MOVE.store(left - 1, Ordering::Relaxed);
                }
                MASKS.lock().unwrap()[off - 0x800] = if left != 0 { 0x80 } else { v };
            }
        }
    }
}

mod arch {
    pub fn store_barrier() {}
    pub fn dsb_sy() {}
}
mod smp {
    pub const MAX_CORES: usize = 4;
}
mod racy {
    pub type InitCell<T> = std::sync::OnceLock<T>;
}
mod percore {
    use super::*;
    pub struct Core {
        pub online: AtomicU32,
    }
    static HERE: Core = Core {
        online: AtomicU32::new(1),
    };
    pub fn get(index: usize) -> Option<&'static Core> {
        (index < 2).then_some(&HERE)
    }
    pub fn current_index() -> Option<usize> {
        Some(CPU.load(Ordering::Relaxed))
    }
}

#[allow(dead_code)]
#[path = "../../../kernel/nucleus/src/irq/gicv2.rs"]
mod gicv2;
#[allow(dead_code)]
enum Driver {
    V2(gicv2::GicV2),
    V3,
}
struct Irq {
    driver: Driver,
}
static IRQ: OnceLock<Irq> = OnceLock::new();
fn irq() -> Option<&'static Irq> {
    IRQ.get()
}
fn kernel_line(_: &Irq, intid: u32) -> bool {
    intid == 99
}

#[path = "../../../kernel/nucleus/src/irq/v2m.rs"]
mod v2m;

#[test]
fn one_owner_until_dma_and_irq_are_both_released() {
    let g = gicv2::GicV2::new(mmio::Window(0), mmio::Window(1)).unwrap();
    CPU.store(1, Ordering::Relaxed);
    g.init_cpu();
    assert!(
        IRQ.set(Irq {
            driver: Driver::V2(g)
        })
        .is_ok()
    );
    let f = Frame {
        base: 0x8020000,
        phandle: 31,
    };
    for (first, count) in [(0, 2), (31, 1), (96, 8), (112, 0), (155, 6)] {
        TYPER.store((first << 16) | count, Ordering::Relaxed);
        assert!(v2m::probe(f).and_then(|p| p.publish(&[])).is_err());
    }
    TYPER.store((112 << 16) | 4, Ordering::Relaxed);
    IIDR.store(0x13f, Ordering::Relaxed);
    assert!(v2m::probe(f).is_err());
    IIDR.store(0, Ordering::Relaxed);
    assert!(v2m::probe(f).unwrap().publish(&[113]).is_err());
    let mut ctl = v2m::probe(f).unwrap();
    ctl.reserve(114);
    assert_eq!(ctl.publish(&[]), Ok((f.base, 112, 4, 2)));
    assert_eq!(v2m::doorbell(31), Some(f.base + 0x40));
    assert_eq!(v2m::doorbell(32), None);
    assert!(!v2m::contains(111) && v2m::contains(112) && v2m::contains(114) && !v2m::contains(116));
    assert!(v2m::Device::new(2, 5, Some(3)).is_err());
    let mut a = v2m::Device::new(2, 5, None).unwrap();
    assert!(v2m::owned_by(2));
    let x = a.add(0, Some(1)).unwrap();
    let y = a.add(4, Some(0)).unwrap();
    assert_eq!((x.intid, y.intid), (112, 113));
    assert_eq!(&MASKS.lock().unwrap()[112..114], &[1, 4]);
    a.start(x.intid).unwrap();
    assert!(matches!(a.add(2, None), Err(Error::NoResources)));
    assert!(matches!(v2m::Device::new(3, 1, None), Err(Error::Busy)));
    assert!(a.discard(y));
    let y = a.add(4, None).unwrap();
    assert_eq!(y.intid, 113);
    BLOCK_MOVE.store(1, Ordering::Relaxed);
    assert_eq!(a.route(0, 0), Err(Error::BadState));
    assert!(!a.failed());
    assert_eq!(a.get(0).unwrap().cpu, 1);
    assert_eq!(MASKS.lock().unwrap()[112], 1);
    a.route(0, 0).unwrap();
    assert_eq!(MASKS.lock().unwrap()[112], 4);
    assert!(a.remove());
    v2m::release(3);
    assert!(matches!(v2m::Device::new(3, 1, None), Err(Error::Busy)));
    v2m::release(2);
    let mut b = v2m::Device::new(3, 1, None).unwrap();
    assert_eq!(b.add(0, None).unwrap().intid, x.intid);
    b.start(x.intid).unwrap();
    STUCK.store(true, Ordering::Relaxed);
    assert!(!b.remove());
    assert!(v2m::owned_by(3));
    assert!(matches!(v2m::Device::new(2, 1, None), Err(Error::Busy)));
}
