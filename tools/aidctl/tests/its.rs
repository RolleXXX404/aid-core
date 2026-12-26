// SPDX-License-Identifier: Apache-2.0
//! Исполняем диспетчер ядра с двумя моделями регистров ITS. Проверяем
//! состав команд и разделение владения, доставку прерываний проверяет QEMU.
#![forbid(unsafe_code)]

use aid_hwgraph::msi::{Controllers, SIZE};
use std::collections::BTreeMap;
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicUsize, Ordering},
};

const LPI_BASE: u32 = 8192;
const LPI_MAX: usize = 64;
const BASE: [u64; 2] = [0x808_0000, 0x810_0000];
static CPU: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
struct Model {
    ram: BTreeMap<u64, Vec<u64>>,
    next: u64,
    ctl: [u32; 2],
    writer: [u64; 2],
    cbaser: [u64; 2],
    baser: [[u64; 8]; 2],
    commands: [Vec<[u64; 4]>; 2],
    redist: Vec<(u64, u64)>,
}
static BUS: LazyLock<Mutex<Model>> = LazyLock::new(|| Mutex::new(Model::default()));

mod frames {
    use super::*;
    pub struct Block(u64);
    impl Block {
        pub fn for_bytes(n: usize) -> Option<Self> {
            let mut m = BUS.lock().unwrap();
            m.next += 0x100_0000;
            let pa = m.next;
            m.ram.insert(pa, vec![0; n.div_ceil(8)]);
            Some(Self(pa))
        }
        pub fn pa(&self) -> u64 {
            self.0
        }
        pub fn read(&self, i: usize) -> u64 {
            BUS.lock().unwrap().ram[&self.0][i]
        }
        pub fn write(&mut self, i: usize, v: u64) {
            BUS.lock().unwrap().ram.get_mut(&self.0).unwrap()[i] = v;
        }
    }
    impl Drop for Block {
        fn drop(&mut self) {
            BUS.lock().unwrap().ram.remove(&self.0);
        }
    }
}

mod mmio {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Window(usize);
    impl Window {
        pub fn map(pa: u64, size: u64) -> Option<Self> {
            assert_eq!(size, SIZE);
            BASE.iter().position(|&b| b == pa).map(Self)
        }
        pub fn read32(self, off: usize) -> u32 {
            assert_eq!(off, 0);
            BUS.lock().unwrap().ctl[self.0] | (1 << 31)
        }
        pub fn write32(self, off: usize, v: u32) {
            assert_eq!(off, 0);
            BUS.lock().unwrap().ctl[self.0] = v;
        }
        pub fn read64(self, off: usize) -> u64 {
            let m = BUS.lock().unwrap();
            let j = self.0;
            match off {
                // Один ITS принимает адрес редистрибьютора, второй —
                // номер процессора, причём у него всего одна коллекция.
                8 => 1 | (7 << 4) | (15 << 8) | (15 << 13) | if j == 0 { 1 << 19 } else { 1 << 24 },
                0x80 => m.cbaser[j],
                0x90 => m.writer[j],
                0x100..=0x138 => {
                    let i = (off - 0x100) / 8;
                    match (m.baser[j][i], i) {
                        (0, 0) => (1 << 56) | (7 << 48),
                        (0, 1) => (4 << 56) | (7 << 48),
                        (v, _) => v,
                    }
                }
                _ => panic!("read {off:#x}"),
            }
        }
        pub fn write64(self, off: usize, v: u64) {
            let mut m = BUS.lock().unwrap();
            let j = self.0;
            match off {
                0x80 => m.cbaser[j] = v,
                0x88 => {
                    let old = m.writer[j];
                    if v != old {
                        assert_eq!(v, (old + 32) % 65536);
                        let q = m.cbaser[j] & 0x000f_ffff_ffff_f000;
                        let start = (old / 8) as usize;
                        let cmd = m.ram[&q][start..start + 4].try_into().unwrap();
                        m.commands[j].push(cmd);
                        m.writer[j] = v;
                    }
                }
                0x100..=0x138 => m.baser[j][(off - 0x100) / 8] = v,
                _ => panic!("write {off:#x}"),
            }
        }
    }
}

mod arch {
    pub fn dma_wmb() {}
}
mod bootargs {
    pub fn cmdline() -> &'static str {
        ""
    }
}
mod smp {
    pub const MAX_CORES: usize = 2;
    pub fn boot_index() -> usize {
        0
    }
}
mod timer {
    pub fn now_ns() -> u64 {
        static NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        NS.fetch_add(1_000_000, super::Ordering::Relaxed)
    }
}
mod racy {
    pub use std::sync::OnceLock as InitCell;
}
mod lock {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    pub mod rank {
        pub const ITS: u8 = 8;
    }
    impl<T> SpinLock<T> {
        pub const fn ranked(_: u8, t: T) -> Self {
            Self(std::sync::Mutex::new(t))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod percore {
    use std::sync::atomic::AtomicU32;
    pub struct Core {
        pub online: AtomicU32,
    }
    static ON: Core = Core {
        online: AtomicU32::new(1),
    };
    pub fn get(n: usize) -> Option<&'static Core> {
        (n < 2).then_some(&ON)
    }
    pub fn current_index() -> Option<usize> {
        Some(super::CPU.load(super::Ordering::Relaxed))
    }
}

fn lpi_idbits() -> Option<u32> {
    Some(15)
}
struct Target {
    pa: u64,
    processor: u64,
}
impl Target {
    fn enable(self) -> Result<(), &'static str> {
        Ok(())
    }
}
fn prepare_lpis(prop: u64, pend: u64, bits: u32) -> Result<Target, &'static str> {
    assert_eq!(bits, 13);
    let mut m = BUS.lock().unwrap();
    let cpu = CPU.load(Ordering::Relaxed) as u64;
    assert_eq!(m.redist.len(), cpu as usize);
    m.redist.push((prop, pend));
    Ok(Target {
        pa: 0x900_0000 + cpu * 0x2_0000,
        processor: cpu + 7,
    })
}
use std::println as kprintln;

#[allow(dead_code)]
#[path = "../../../kernel/nucleus/src/irq/its/mod.rs"]
mod its;

#[test]
fn two_controllers_share_only_the_property_table_and_lpi_numbers() {
    let mut units = Controllers::default();
    units.insert(Some((BASE[0], SIZE)), Some(16));
    units.insert(Some((BASE[1], SIZE)), Some(17));
    let info = its::init(&units).unwrap().unwrap();
    assert_eq!(info.count, 2);
    CPU.store(1, Ordering::Relaxed);
    its::join().unwrap();
    assert!(its::join().is_err());
    assert_eq!(its::count(), 2);
    assert!(its::available(16, 1));
    assert!(!its::available(17, 1));
    assert!(its::available(17, 0));
    assert_eq!(its::doorbell(16), Some(BASE[0] + 0x10040));
    assert_eq!(its::doorbell(17), Some(BASE[1] + 0x10040));
    assert!(its::doorbell(0xdead).is_none());
    assert!(its::Device::at(99, 7, 8).is_err());
    let mut a = its::Device::at(16, 7, 8).unwrap();
    let mut b = its::Device::at(17, 7, 8).unwrap();
    let x: its::Vector = a.add(4, Some(1)).unwrap();
    assert!(b.add(4, Some(1)).is_err());
    let y = b.add(4, None).unwrap();
    assert_ne!(x.lpi, y.lpi);
    assert_eq!((x.cpu, y.cpu), (1, 0));
    let z = a.add(6, Some(0)).unwrap();
    assert!(a.route(0, 0).is_err());
    assert!(a.route(8, 0).is_err());
    assert!(b.route(4, 1).is_err());
    let before = BUS.lock().unwrap().commands[0].len();
    a.route(4, 1).unwrap();
    assert_eq!(BUS.lock().unwrap().commands[0].len(), before);
    a.route(4, 0).unwrap();
    let moved = a.get(4).unwrap();
    assert_eq!((moved.cpu, moved.lpi), (0, x.lpi));
    assert_eq!(a.get(6).unwrap().lpi, z.lpi);
    assert_eq!(b.get(4).unwrap().cpu, 0);
    {
        let m = BUS.lock().unwrap();
        assert_eq!(
            &m.commands[0][before..],
            &[
                [1 | (7 << 32), 4, 0, 0],
                [5, 0, 0x902_0000, 0],
                [5, 0, 0x900_0000, 0],
            ]
        );
        assert!(!m.commands[1].iter().any(|cmd| cmd[0] & 0xff == 1));
    }
    #[cfg(debug_assertions)]
    {
        let before = BUS.lock().unwrap().commands[0].len();
        its::inject_failures(1);
        assert!(a.route(4, 1).is_err());
        assert!(!a.failed());
        assert_eq!(a.get(4).unwrap().cpu, 0);
        let m = BUS.lock().unwrap();
        assert_eq!(
            &m.commands[0][before..],
            &[
                [1 | (7 << 32), 4, 1, 0],
                [5, 0, 0x900_0000, 0],
                [5, 0, 0x902_0000, 0],
                [1 | (7 << 32), 4, 0, 0],
                [5, 0, 0x902_0000, 0],
                [5, 0, 0x900_0000, 0],
            ]
        );
    }
    a.route(4, 1).unwrap();
    assert_eq!(a.get(4).unwrap().cpu, 1);
    assert!(a.discard(z));
    let (left, right) = {
        let m = BUS.lock().unwrap();
        assert_eq!(m.redist.len(), 2);
        assert_eq!(m.redist[0].0, m.redist[1].0);
        assert_ne!(m.redist[0].1, m.redist[1].1);
        assert_ne!(m.cbaser[0], m.cbaser[1]);
        let itt = |j: usize| {
            m.commands[j]
                .iter()
                .find(|c| c[0] == (8 | (7 << 32)))
                .unwrap()[2]
                & 0x000f_ffff_ffff_ff00
        };
        let (left, right) = (itt(0), itt(1));
        assert_ne!(left, right);
        for (i, v) in [(0, x), (1, y)] {
            assert!(
                m.commands[i]
                    .iter()
                    .any(|c| c[0] == (10 | (7 << 32)) && c[1] == ((u64::from(v.lpi) << 32) | 4))
            );
        }
        assert!(m.commands[0].contains(&[5, 0, 0x902_0000, 0]));
        assert!(m.commands[1].contains(&[5, 0, 7 << 16, 0]));
        (left, right)
    };
    assert!(a.remove());
    {
        let m = BUS.lock().unwrap();
        assert!(!m.ram.contains_key(&left));
        assert!(m.ram.contains_key(&right));
    }
    let mut other = its::Device::at(16, 9, 1).unwrap();
    assert_eq!(other.add(0, None).unwrap().lpi, x.lpi);
    assert!(other.remove());
    assert!(b.remove());
    assert_eq!(its::held(), 0);
    assert!(!BUS.lock().unwrap().ram.contains_key(&right));

    #[cfg(debug_assertions)]
    {
        // Два разных маршрута тестового INT. После DISCARD+SYNC
        // номер можно сразу использовать в другой коллекции.
        let first = its::map_on(10, Some(1)).unwrap();
        let lpi = first.lpi;
        its::send_test(&first).unwrap();
        its::unmap_vector(first);
        let second = its::map_vector(10).unwrap();
        assert_eq!(second.lpi, lpi);
        its::send_test(&second).unwrap();
        its::unmap_vector(second);
        let m = BUS.lock().unwrap();
        assert_eq!(m.commands[0].iter().filter(|c| c[0] == (3 | (10 << 32))).count(), 2);
        assert!(!m.commands[1].iter().any(|c| c[0] == (3 | (10 << 32))));
    }

    // Неподтверждённое снятие в правом ITS удерживает номер во всём
    // пространстве LPI. Соседний контроллер по-прежнему работает.
    #[cfg(debug_assertions)]
    {
        let mut b = its::Device::at(17, 8, 1).unwrap();
        let held = b.add(0, None).unwrap().lpi;
        its::inject_failures(1);
        assert!(!b.remove());
        assert_eq!(its::held(), 1);
        let mut a = its::Device::at(16, 8, 1).unwrap();
        assert_ne!(a.add(0, None).unwrap().lpi, held);
        assert!(a.remove());
        assert_eq!(its::held(), 1);
        // Если не подтверждены перенос и обратный перенос, номер
        // не используется повторно даже независимым контроллером.
        let mut a = its::Device::at(16, 11, 2).unwrap();
        let uncertain = a.add(1, Some(0)).unwrap().lpi;
        its::inject_failures(2);
        assert!(a.route(1, 1).is_err());
        assert!(a.failed());
        assert!(a.route(1, 0).is_err());
        assert!(a.add(0, Some(0)).is_err());
        assert!(!a.remove());
        assert_eq!(its::held(), 2);
        let mut b = its::Device::at(17, 15, 2).unwrap();
        let fresh = b.add(1, None).unwrap().lpi;
        assert_ne!(fresh, uncertain);
        assert_ne!(fresh, held);
        assert!(b.remove());
        assert_eq!(its::held(), 2);
    }
}
