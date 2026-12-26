// SPDX-License-Identifier: Apache-2.0
//! Два контроллера с одинаковыми SID и независимыми очередями. Запускаем
//! код ядра с обычным aid-mm на модели блочной памяти и регистров.
#![forbid(unsafe_code)]
use aid_hwgraph::msi::Mapping;
use std::println as kprintln;
use std::{
    collections::BTreeMap,
    sync::{LazyLock, Mutex},
};

const BASE: [u64; 3] = [0x9050000, 0x9100000, 0x9200000];
#[derive(Default)]
struct Model {
    mapped: Vec<u64>,
    reg: [BTreeMap<usize, u64>; 3],
    blocks: BTreeMap<u64, Vec<u64>>,
    next: u64,
    faults: Vec<(u32, u32, u64)>,
}
static BUS: LazyLock<Mutex<Model>> = LazyLock::new(|| Mutex::new(Model::default()));
fn bytes(n: usize) -> u64 {
    let mut m = BUS.lock().unwrap();
    m.next += 0x100_0000;
    let pa = m.next;
    m.blocks
        .insert(pa, vec![0; n.max(4096).next_power_of_two() / 8]);
    pa
}

mod frames {
    use super::*;
    pub struct Owner {
        pub kernel_pool: u16,
    }
    pub fn get() -> Owner {
        Owner { kernel_pool: 1 }
    }
    pub fn free(pa: u64, _: usize, pool: u16) -> Result<(), ()> {
        assert_eq!(pool, 1);
        BUS.lock().unwrap().blocks.remove(&pa).map(|_| ()).ok_or(())
    }
    pub fn free_frames() -> u64 {
        65536
            - BUS
                .lock()
                .unwrap()
                .blocks
                .values()
                .map(|b| b.len() as u64 / 512)
                .sum::<u64>()
    }
    pub struct Block(u64);
    impl Block {
        pub fn for_bytes(n: usize) -> Option<Self> {
            Some(Self(bytes(n)))
        }
        pub fn pa(&self) -> u64 {
            self.0
        }
        pub fn bytes(&self) -> usize {
            BUS.lock().unwrap().blocks[&self.0].len() * 8
        }
        pub fn read(&self, i: usize) -> u64 {
            BUS.lock().unwrap().blocks[&self.0][i]
        }
        pub fn write(&mut self, i: usize, v: u64) {
            BUS.lock().unwrap().blocks.get_mut(&self.0).unwrap()[i] = v;
        }
    }
    impl Drop for Block {
        fn drop(&mut self) {
            free(self.0, 0, 1).unwrap();
        }
    }
}

mod mm {
    use super::*;
    use aid_mm::{Granule, TableStore};
    pub struct State {
        pub granule: Granule,
        pub linear_offset: u64,
    }
    pub fn state() -> State {
        State {
            granule: Granule::K4,
            linear_offset: 0,
        }
    }
    pub struct FrameStore {
        pub count: usize,
        granule: Granule,
    }
    impl FrameStore {
        pub fn new(granule: Granule, _: u64) -> Self {
            Self { count: 0, granule }
        }
    }
    impl TableStore for FrameStore {
        fn alloc_table(&mut self) -> Option<u64> {
            self.count += 1;
            Some(bytes(self.granule.size() as usize))
        }
        fn read(&self, table: u64, i: usize) -> u64 {
            BUS.lock().unwrap().blocks[&table][i]
        }
        fn write(&mut self, table: u64, i: usize, v: u64) {
            BUS.lock().unwrap().blocks.get_mut(&table).unwrap()[i] = v;
        }
    }
}

mod mmio {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Window(usize);
    impl Window {
        pub fn map(pa: u64, _: u64) -> Option<Self> {
            BUS.lock().unwrap().mapped.push(pa);
            BASE.iter().position(|&b| b == pa).map(Self)
        }
        pub fn read64(&self, off: usize) -> u64 {
            *BUS.lock().unwrap().reg[self.0].get(&off).unwrap_or(&0)
        }
        pub fn write64(&self, off: usize, v: u64) {
            BUS.lock().unwrap().reg[self.0].insert(off, v);
        }
        pub fn read32(&self, off: usize) -> u32 {
            match off {
                0 => 0x1a | if self.0 == 1 { 1 << 27 } else { 0 },
                4 => (5 << 21) | (5 << 16) | if self.0 == 1 { 16 } else { 8 },
                0x14 => (1 << 4) | 4,
                _ => self.read64(off) as u32,
            }
        }
        pub fn write32(&self, off: usize, v: u32) {
            // Подтверждаем включение, маску, команды и обновление GBPA.
            match off {
                0x20 => self.write64(0x24, v.into()),
                0x50 => self.write64(0x54, v.into()),
                0x98 => self.write64(0x9c, v.into()),
                0x44 => return self.write64(off, (v & !(1 << 31)).into()),
                _ => {}
            }
            self.write64(off, v.into());
        }
    }
}

mod arch {
    pub fn dma_wmb() {}
    pub fn dma_rmb() {}
    pub fn dsb_sy() {}
}
mod bootargs {
    pub fn cmdline() -> &'static str {
        ""
    }
    pub fn smmu_off() -> bool {
        false
    }
    pub fn coherent_off() -> bool {
        false
    }
}
mod lock {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    pub mod rank {
        pub const SMMU: u8 = 8;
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
mod timer {
    pub fn now_ns() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NS: AtomicU64 = AtomicU64::new(0);
        NS.fetch_add(1_000_000, Ordering::Relaxed)
    }
}
mod irq {
    #[derive(Default)]
    pub struct Setup(pub Vec<u32>, Vec<fn(u32)>);
    impl Setup {
        pub fn fire(&self, id: u32) {
            let index = self.0.iter().position(|&n| n == id).expect("нет обработчика IRQ");
            self.1[index](id);
        }
        pub fn checkpoint(&self) -> usize {
            self.0.len()
        }
        pub fn rollback(&mut self, mark: usize, held: bool) {
            if !held {
                self.0.truncate(mark);
                self.1.truncate(mark);
            }
        }
        pub fn register_spi(&mut self, i: u32, _: bool, callback: fn(u32), _: u8) -> Result<(), ()> {
            self.0.push(i);
            self.1.push(callback);
            Ok(())
        }
    }
}
mod dma {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    static LAST: AtomicU64 = AtomicU64::new(0);
    pub fn on_fault(e: &super::smmu::Event) {
        COUNT.fetch_add(1, Ordering::Relaxed);
        LAST.store(e.addr, Ordering::Relaxed);
        super::BUS
            .lock()
            .unwrap()
            .faults
            .push((e.owner, e.sid, e.addr));
    }
    pub fn on_eventq(_: u32) {
        assert_eq!(super::smmu::drain(on_fault), 2);
        assert_eq!(super::smmu::fault_pair(&COUNT, &LAST), (2, 0x4321));
    }
}
#[path = "../../../kernel/nucleus/src/platform/smmus.rs"]
mod discovery;

#[test]
fn sky1_discovery_keeps_display_owned_even_with_pci() {
    let Some(path) = std::env::var_os("AID_ACPI_BIN") else {
        return;
    };
    let tables = std::fs::read(path).unwrap();
    for pci in [false, true] {
        let a = aid_acpidt::parse_dump(&tables, |_, _, off| {
            pci.then(|| u8::from(off != 14 && off < 18))
        })
        .unwrap();
        if a.oem() != b"CIXTEKSKY1EDK2" {
            return;
        }
        let mut dt = vec![0; 128 << 10];
        let n = a.build_dt(&mut dt).unwrap();
        let fdt = aid_fdt::Fdt::new(&dt[..n]).unwrap();
        let (all, count) = discovery::find_smmus(&fdt);
        assert_eq!(count, 1 + usize::from(pci));
        let display = all[..count].iter().find(|u| u.base == 0x0b1b_0000).unwrap();
        assert!(display.foreign);
        assert_eq!(display.size, 0x2_0000);
        assert_eq!((display.eventq, display.gerror), (0, 0));
        assert_ne!(display.phandle, 0);
        if pci {
            let active = all[..count].iter().find(|u| u.base == 0x0b01_0000).unwrap();
            assert!(!active.foreign);
            assert_ne!(active.phandle, display.phandle);
            assert_ne!(active.eventq, 0);
            assert_ne!(active.gerror, 0);
        }
    }
}

mod platform {
    pub use super::discovery::{MAX_SMMUS, Smmu};
    use super::*;
    pub struct Host {
        pub iommu_map: [Mapping; 3],
        pub iommu_count: usize,
    }
    pub struct Io(pub [Smmu; 3], pub [Host; 1]);
    impl Io {
        pub fn smmus(&self) -> &[Smmu] {
            &self.0
        }
        pub fn pci_hosts(&self) -> &[Host] {
            &self.1
        }
    }
}
#[allow(dead_code)]
#[path = "../../../kernel/nucleus/src/smmu/mod.rs"]
mod smmu;


#[test]
fn domain_tables_and_smallest_mapping_fit_a_frame() {
    use aid_mm::Granule::{K4, K16};
    for frame in [K4, K16] {
        assert_eq!(smmu::domain_granule(frame, false, false), None);
        assert_eq!(smmu::domain_granule(frame, true, false), Some(K4));
        assert_eq!(smmu::domain_granule(frame, true, true), Some(frame));
    }
    assert_eq!(smmu::domain_granule(K4, false, true), None);
    assert_eq!(smmu::domain_granule(K16, false, true), Some(K16));
}

fn fault(unit: usize, sid: u32, addr: u64) {
    let mut m = BUS.lock().unwrap();
    let pa = m.reg[unit][&0xa0] & 0x000f_ffff_ffff_ffe0;
    let b = m.blocks.get_mut(&pa).unwrap();
    b[0] = (u64::from(sid) << 32) | 0x10;
    b[2] = addr;
    m.reg[unit].insert(0x1_00a8, 1);
}

fn ste(unit: usize, sid: usize) -> u64 {
    let m = BUS.lock().unwrap();
    let mut pa = m.reg[unit][&0x80] & 0x000f_ffff_ffff_ffc0;
    if unit == 1 {
        pa = m.blocks[&pa][sid >> 8] & 0x000f_ffff_ffff_ffc0;
    }
    m.blocks[&pa][(sid & 255) * 8]
}

#[test]
fn same_sid_and_asid_on_distinct_controllers() {
    let desc = std::array::from_fn(|i| platform::Smmu {
        base: BASE[i],
        phandle: 41 + i as u32,
        size: 0x20000,
        coherent: true,
        eventq: 64 + i as u32 * 2,
        gerror: 65 + i as u32 * 2,
        foreign: i == 2,
    });
    let host = platform::Host {
        iommu_count: 3,
        iommu_map: std::array::from_fn(|i| Mapping {
            phandle: 41 + i as u32,
            rid: i as u32 * 256,
            id: 0,
            len: 256,
        }),
    };
    let mut io = platform::Io(desc, [host]);
    let mut irqs = irq::Setup::default();
    // Маршруты от PCI не дают права на контроллер, оставленный прошивке.
    for d in &mut io.0 {
        d.foreign = true;
    }
    assert!(smmu::init(&io, &mut irqs, None, dma::on_eventq).unwrap().is_none());
    assert!(irqs.0.is_empty());
    assert!(BUS.lock().unwrap().mapped.is_empty());
    assert!(BUS.lock().unwrap().reg.iter().all(BTreeMap::is_empty));
    assert!(BUS.lock().unwrap().blocks.is_empty());
    io.0 = desc;
    io.0[1].phandle = 41;
    assert!(smmu::init(&io, &mut irqs, None, dma::on_eventq).is_err());
    assert!(BUS.lock().unwrap().reg.iter().all(BTreeMap::is_empty));
    io.0[1].phandle = 42;
    let polling = std::env::var_os("AID_TEST_SMMU_POLL").is_some();
    let info = smmu::init(&io, &mut irqs, polling.then_some(66..128), dma::on_eventq)
        .unwrap()
        .unwrap();
    assert_eq!(info.ready, 2);
    assert_eq!(BUS.lock().unwrap().mapped, [BASE[0], BASE[1]]);
    if polling {
        assert_eq!(irqs.0, [64, 65]);
        assert!(!smmu::polled(41) && smmu::polled(42) && !smmu::polled(43));
        assert_eq!(BUS.lock().unwrap().reg[1][&0x54], 0);
    } else {
        assert_eq!(irqs.0, [64, 65, 66, 67]);
    }
    assert!(BUS.lock().unwrap().reg[2].is_empty());
    assert!(!smmu::supports(43, 7));
    assert!(!smmu::supports(41, 256));
    assert!(smmu::supports(42, 256));
    let mut a = smmu::Domain::new(41).unwrap();
    let mut b = smmu::Domain::new(42).unwrap();
    assert_eq!(a.asid(), b.asid());
    for d in [&mut a, &mut b] {
        smmu::attach(7, d).unwrap();
        d.map(0x10000, 0x20000, 4096, true).unwrap();
    }
    let old = ste(1, 7);
    assert_ne!(ste(0, 7), old);
    assert_eq!(old & 15, 11);
    fault(0, 7, 0x1234);
    fault(1, 7, 0x4321);
    if polling {
        dma::on_eventq(0);
        smmu::poll_global_errors();
    } else {
        irqs.fire(64);
    }
    assert_eq!(smmu::drain(dma::on_fault), 0);
    assert_eq!(smmu::faults(41), (1, 7, 0x1234));
    assert_eq!(smmu::faults(42), (1, 7, 0x4321));
    assert_eq!(
        BUS.lock().unwrap().faults,
        [(41, 7, 0x1234), (42, 7, 0x4321)]
    );
    smmu::detach(7, &mut a).unwrap();
    assert_eq!(ste(1, 7), old);
    assert_eq!(ste(0, 7), 1);
    a.unmap(0x10000, 4096).unwrap();
    assert!(a.destroy().is_ok());
    let c = smmu::Domain::new(41).unwrap();
    assert_eq!(c.asid(), b.asid());
    assert!(c.destroy().is_ok());
    assert_eq!(ste(1, 7), old);
    smmu::detach(7, &mut b).unwrap();
    b.unmap(0x10000, 4096).unwrap();
    assert!(b.destroy().is_ok());
    assert!(smmu::init(&io, &mut irqs, None, dma::on_eventq).is_err());
}

// Каждый запуск использует свой набор статических регистров и
// публикацию SMMU ровно один раз, как при загрузке ядра.
#[test]
fn shared_spi_disables_only_the_overlapping_interrupts() {
    assert!(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "same_sid_and_asid_on_distinct_controllers"])
            .env("AID_TEST_SMMU_POLL", "1")
            .status()
            .unwrap()
            .success()
    );
}
