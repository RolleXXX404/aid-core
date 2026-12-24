// SPDX-License-Identifier: Apache-2.0
//! GICv2 (раздел 12.2, Tier 2): дистрибьютор и memory-mapped интерфейс ЦП.

#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::mmio::Window;
use crate::smp::MAX_CORES;
use crate::{arch, percore};

const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_IGROUPR: usize = 0x080;
const GICD_ISENABLER: usize = 0x100;
const GICD_ICENABLER: usize = 0x180;
const GICD_ICPENDR: usize = 0x280;
const GICD_ISACTIVER: usize = 0x300;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ITARGETSR: usize = 0x800;
const GICD_SGIR: usize = 0xf00;
const GICC_CTLR: usize = 0x00;
const GICC_PMR: usize = 0x04;
const GICC_BPR: usize = 0x08;
const GICC_IAR: usize = 0x0c;
const GICC_EOIR: usize = 0x10;
const GICC_DIR: usize = 0x1000;
const GICD_ICACTIVER: usize = 0x380;
const GICD_ICFGR: usize = 0xc00;
/// GICC_CTLR: включить группу 1 и EOImodeNS — сброс приоритета и деактивация раздельно.
const GICC_CTLR_ON: u32 = 1 | (1 << 9);

pub const DEFAULT_PRIORITY: u8 = 0xa0;

pub struct GicV2 {
    dist: Window,
    cpu: Window,
    /// Маска интерфейса ЦП каждого ЦП-ядра (для GICD_SGIR).
    targets: [AtomicU8; MAX_CORES],
    pub lines: u32,
}

impl GicV2 {
    pub fn new(dist: Window, cpu: Window) -> Result<GicV2, &'static str> {
        let lines = (32 * ((dist.read32(GICD_TYPER) & 0x1f) + 1)).min(1020);
        dist.write32(GICD_CTLR, 0);
        // ITARGETSR0 банкован: читается маска текущего интерфейса ЦП.
        let me = match dist.read8(GICD_ITARGETSR) {
            0 => 1,
            m => m,
        };
        for n in 1..(lines / 32) as usize {
            dist.write32(GICD_ICENABLER + 4 * n, !0);
            dist.write32(GICD_ICPENDR + 4 * n, !0);
            dist.write32(GICD_IGROUPR + 4 * n, 0);
        }
        for intid in (32..lines as usize).step_by(4) {
            dist.write32(
                GICD_IPRIORITYR + intid,
                u32::from_ne_bytes([DEFAULT_PRIORITY; 4]),
            );
            dist.write32(GICD_ITARGETSR + intid, u32::from_ne_bytes([me; 4]));
        }
        let gic = GicV2 {
            dist,
            cpu,
            targets: [const { AtomicU8::new(0) }; MAX_CORES],
            lines,
        };
        gic.init_cpu();
        dist.write32(GICD_CTLR, 1);
        Ok(gic)
    }

    /// Банкованные SGI/PPI и интерфейс текущего ЦП-ядра.
    pub fn init_cpu(&self) {
        if let Some(i) = percore::current_index() {
            // ITARGETSR0 банкован: читается маска интерфейса этого ЦП-ядра.
            self.targets[i].store(self.dist.read8(GICD_ITARGETSR), Ordering::Release);
        }
        self.dist.write32(GICD_ICENABLER, 0xffff_0000);
        self.dist.write32(GICD_ICPENDR, !0);
        self.dist.write32(GICD_IGROUPR, 0);
        for i in (0..32).step_by(4) {
            self.dist.write32(
                GICD_IPRIORITYR + i,
                u32::from_ne_bytes([DEFAULT_PRIORITY; 4]),
            );
        }
        self.cpu.write32(GICC_PMR, 0xf0);
        self.cpu.write32(GICC_BPR, 0);
        self.cpu.write32(GICC_CTLR, GICC_CTLR_ON);
    }

    pub fn enable(&self, intid: u32, priority: u8) {
        let i = intid as usize;
        self.dist.write8(GICD_IPRIORITYR + i, priority);
        self.dist
            .write32(GICD_ISENABLER + 4 * (i / 32), 1 << (i % 32));
    }

    /// (значение IAR — его же надо вернуть в EOIR, INTID).
    pub fn ack(&self) -> (u32, u32) {
        let raw = self.cpu.read32(GICC_IAR);
        (raw, raw & 0x3ff)
    }

    pub fn eoi(&self, raw: u32) {
        self.cpu.write32(GICC_EOIR, raw);
        self.cpu.write32(GICC_DIR, raw);
    }

    /// Только сброс приоритета: прерывание остаётся активным до `deactivate`.
    pub fn drop_priority(&self, raw: u32) {
        self.cpu.write32(GICC_EOIR, raw);
    }

    /// Деактивировать SPI через дистрибьютор (с любого ЦП-ядра).
    pub fn deactivate(&self, intid: u32) {
        let i = intid as usize;
        self.dist
            .write32(GICD_ICACTIVER + 4 * (i / 32), 1 << (i % 32));
    }

    pub fn disable(&self, intid: u32) {
        let i = intid as usize;
        self.dist
            .write32(GICD_ICENABLER + 4 * (i / 32), 1 << (i % 32));
    }

    pub(super) fn msi_target(&self, cpu: usize) -> Option<u8> {
        let mask = self.targets.get(cpu)?.load(Ordering::Acquire);
        (mask.is_power_of_two() && percore::get(cpu)?.online.load(Ordering::Acquire) != 0)
            .then_some(mask)
    }

    pub(super) fn msi_enabled(&self, intid: u32) -> bool {
        let i = intid as usize;
        arch::dsb_sy();
        self.dist.read32(GICD_ISENABLER + 4 * (i / 32)) & (1 << (i % 32)) != 0
    }

    /// Цель у GICv2 задаётся аппаратной маской интерфейса. Не выводим
    /// её из номера ЦП. При переносе события оставляем ожидающий фронт.
    pub(super) fn target_msi(&self, intid: u32, mask: u8) -> bool {
        let off = GICD_ITARGETSR + intid as usize;
        self.dist.write8(off, mask);
        arch::dsb_sy();
        self.dist.read8(off) == mask
    }

    pub(super) fn stop_msi(&self, intid: u32) -> bool {
        let i = intid as usize;
        let flags = 4 * (i / 32);
        let bit = 1 << (i % 32);
        self.disable(intid);
        arch::dsb_sy();
        if self.dist.read32(GICD_ISENABLER + flags) & bit != 0 {
            return false;
        }
        self.dist.write32(GICD_ICPENDR + flags, bit);
        arch::dsb_sy();
        self.dist.read32(GICD_ISACTIVER + flags) & bit == 0
    }

    /// Фронт или уровень (GICD_ICFGR, 2 бита на линию).
    pub fn set_edge(&self, intid: u32, edge: bool) {
        let i = intid as usize;
        let reg = GICD_ICFGR + 4 * (i / 16);
        let bit = 1 << (2 * (i % 16) + 1);
        let v = self.dist.read32(reg);
        self.dist
            .write32(reg, if edge { v | bit } else { v & !bit });
    }

    /// SGI `intid` ЦП-ядру с номером `index` (GICD_SGIR по списку целей).
    pub fn send_sgi(&self, index: usize, intid: u32) {
        let Some(mask) = self.targets.get(index).map(|t| t.load(Ordering::Acquire)) else {
            return;
        };
        arch::store_barrier();
        self.dist
            .write32(GICD_SGIR, (u32::from(mask) << 16) | (intid & 0xf));
    }
}
