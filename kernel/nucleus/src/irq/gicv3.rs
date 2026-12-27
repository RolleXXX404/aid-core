// SPDX-License-Identifier: Apache-2.0
//! GICv3 (раздел 12.2): дистрибьютор, редистрибьютор ЦП-ядра, системные регистры.

#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::arch::{self, icc};
use crate::mmio::Window;
use crate::percore;
use crate::smp::MAX_CORES;

const GICD_CTLR: usize = 0x0000;
const GICD_TYPER: usize = 0x0004;
const GICD_IGROUPR: usize = 0x0080;
const GICD_ISENABLER: usize = 0x0100;
const GICD_ICENABLER: usize = 0x0180;
const GICD_ICPENDR: usize = 0x0280;
const GICD_ISACTIVER: usize = 0x0300;
const GICD_IPRIORITYR: usize = 0x0400;
const GICD_IROUTER: usize = 0x6000;
const GICD_ICACTIVER: usize = 0x0380;
const GICD_ICFGR: usize = 0x0c00;
const CTLR_RWP: u32 = 1 << 31;
const CTLR_ARE: u32 = 1 << 4;
const CTLR_GRP1: u32 = 1 << 1;

const GICR_CTLR: usize = 0x0000;
const GICR_TYPER: usize = 0x0008;
const GICR_WAKER: usize = 0x0014;
const GICR_PROPBASER: usize = 0x0070;
const GICR_PENDBASER: usize = 0x0078;
const GICR_CTLR_RWP: u32 = 1 << 3;
const GICR_CTLR_ENABLE_LPIS: u32 = 1 << 0;
/// GICD_TYPER: LPI поддерживаются; IDbits — бит номера прерывания минус 1.
const TYPER_LPIS: u32 = 1 << 17;
const TYPER_PLPIS: u64 = 1 << 0;
/// Таблицы LPI: Write-Back с выделением (RaWaWb), внутренняя разделяемость.
const LPI_TABLE_WB_IS: u64 = (0b111 << 7) | (0b01 << 10);
const LPI_SHAREABILITY: u64 = 0b11 << 10;
const PENDBASER_PTZ: u64 = 1 << 62;
const WAKER_SLEEP: u32 = 1 << 1;
const WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;
const TYPER_VLPIS: u64 = 1 << 1;
const TYPER_LAST: u64 = 1 << 4;
/// Второй кадр редистрибьютора: SGI и PPI.
const SGI_FRAME: usize = 0x1_0000;
const GICR_IGROUPR0: usize = 0x0080;
const GICR_ISENABLER0: usize = 0x0100;
const GICR_ICENABLER0: usize = 0x0180;
const GICR_ICPENDR0: usize = 0x0280;
const GICR_IPRIORITYR: usize = 0x0400;

pub const DEFAULT_PRIORITY: u8 = 0xa0;
const SPIN: u32 = 1_000_000;

/// До включения LPI таблицы принадлежат только ядру.
pub(super) struct LpiTarget {
    rd: Window,
    pub processor: u64,
    pub pa: u64,
}

impl LpiTarget {
    /// После записи CTLR кадры остаются за редистрибьютором даже при таймауте.
    pub fn enable(self) -> Result<(), &'static str> {
        let rd = self.rd;
        arch::store_barrier();
        rd.write32(GICR_CTLR, rd.read32(GICR_CTLR) | GICR_CTLR_ENABLE_LPIS);
        wait_clear(rd, GICR_CTLR, GICR_CTLR_RWP, "GICR: RWP не сбросился")?;
        if rd.read32(GICR_CTLR) & GICR_CTLR_ENABLE_LPIS == 0 {
            return Err("GICR не включил LPI");
        }
        Ok(())
    }
}

pub struct GicV3 {
    dist: Window,
    redist: Window,
    /// Физический адрес окна редистрибьюторов (ITS с GITS_TYPER.PTA адресует их так).
    redist_pa: u64,
    redist_size: usize,
    stride: usize,
    /// Смещение редистрибьютора каждого ЦП-ядра в окне + 1 (0 — ещё не найден).
    rds: [AtomicUsize; MAX_CORES],
    pub lines: u32,
}

fn wait_clear(m: Window, off: usize, bit: u32, what: &'static str) -> Result<(), &'static str> {
    for _ in 0..SPIN {
        if m.read32(off) & bit == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(what)
}

impl GicV3 {
    /// Вид GICD_CTLR с текущего EL после настройки маршрутизации.
    pub fn control(&self) -> u32 {
        self.dist.read32(GICD_CTLR)
    }

    pub fn new(
        dist: Window,
        redist: Window,
        redist_pa: u64,
        redist_size: usize,
        stride: usize,
    ) -> Result<GicV3, &'static str> {
        let lines = (32 * ((dist.read32(GICD_TYPER) & 0x1f) + 1)).min(1020);
        let gic = GicV3 {
            dist,
            redist,
            redist_pa,
            redist_size,
            stride,
            rds: [const { AtomicUsize::new(0) }; MAX_CORES],
            lines,
        };
        gic.init_dist()?;
        gic.init_cpu()?;
        Ok(gic)
    }

    /// Все SPI выключены, группа 1, приоритет по умолчанию, маршрут — на загрузочное ЦП-ядро.
    fn init_dist(&self) -> Result<(), &'static str> {
        let d = self.dist;
        d.write32(GICD_CTLR, 0);
        wait_clear(d, GICD_CTLR, CTLR_RWP, "GICD: RWP не сбросился")?;
        for n in 1..(self.lines / 32) as usize {
            d.write32(GICD_ICENABLER + 4 * n, !0);
            d.write32(GICD_ICPENDR + 4 * n, !0);
            d.write32(GICD_IGROUPR + 4 * n, !0);
        }
        for intid in (32..self.lines as usize).step_by(4) {
            d.write32(
                GICD_IPRIORITYR + intid,
                u32::from_ne_bytes([DEFAULT_PRIORITY; 4]),
            );
        }
        let affinity = arch::mpidr() & 0xff_00ff_ffff;
        for intid in 32..self.lines as usize {
            d.write64(GICD_IROUTER + 8 * intid, affinity);
        }
        d.write32(GICD_CTLR, CTLR_ARE);
        wait_clear(d, GICD_CTLR, CTLR_RWP, "GICD: RWP не сбросился")?;
        d.write32(GICD_CTLR, CTLR_ARE | CTLR_GRP1);
        wait_clear(d, GICD_CTLR, CTLR_RWP, "GICD: RWP не сбросился")
    }

    /// Редистрибьютор и системный интерфейс текущего ЦП-ядра.
    pub fn init_cpu(&self) -> Result<(), &'static str> {
        let index = percore::current_index().ok_or("GICv3: номер ЦП-ядра не задан")?;
        let off = self.find_redist(arch::mpidr())?;
        self.rds[index].store(off + 1, Ordering::Release);
        let rd = self
            .redist
            .subwindow(off as u64, 0x2_0000)
            .ok_or("GICR вне окна")?;
        rd.write32(GICR_WAKER, rd.read32(GICR_WAKER) & !WAKER_SLEEP);
        wait_clear(
            rd,
            GICR_WAKER,
            WAKER_CHILDREN_ASLEEP,
            "GICR: редистрибьютор не проснулся",
        )?;
        let sgi = rd
            .subwindow(SGI_FRAME as u64, SGI_FRAME as u64)
            .ok_or("GICR SGI вне окна")?;
        sgi.write32(GICR_ICENABLER0, !0);
        sgi.write32(GICR_ICPENDR0, !0);
        sgi.write32(GICR_IGROUPR0, !0);
        for i in (0..32).step_by(4) {
            sgi.write32(
                GICR_IPRIORITYR + i,
                u32::from_ne_bytes([DEFAULT_PRIORITY; 4]),
            );
        }
        wait_clear(rd, GICR_CTLR, GICR_CTLR_RWP, "GICR: RWP не сбросился")?;

        let el2 = arch::current_el() == 2;
        let sre = if el2 {
            icc::set_sre_el2(icc::sre_el2() | 0xf); // SRE, DFB, DIB, Enable
            icc::sre_el2()
        } else {
            icc::set_sre_el1(icc::sre_el1() | 0x7); // SRE, DFB, DIB
            icc::sre_el1()
        };
        if sre & 1 == 0 {
            return Err("GICv3: системный интерфейс (SRE) недоступен");
        }
        icc::set_pmr(0xf0);
        icc::set_bpr1(0);
        // EOImode = 1: сброс приоритета (EOIR) и деактивация (DIR) раздельно (раздел 6.6).
        icc::set_ctlr(icc::ctlr() | (1 << 1));
        icc::set_igrpen1(1);
        Ok(())
    }

    /// Бит номера прерывания минус 1, если GIC поддерживает LPI (GICD_TYPER).
    pub fn lpi_idbits(&self) -> Option<u32> {
        let typer = self.dist.read32(GICD_TYPER);
        (typer & TYPER_LPIS != 0).then_some((typer >> 19) & 0x1f)
    }

    /// Подготовить LPI на редистрибьюторе текущего ЦП-ядра: таблица настроек LPI `prop` (общая,
    /// `idbits` — бит номера минус 1) и своя таблица ожидающих `pend` (обнулена, выровнена на
    /// 64 КиБ). До LpiTarget::enable редистрибьютор не трогает эти кадры.
    pub(super) fn prepare_lpis(
        &self,
        prop: u64,
        pend: u64,
        idbits: u32,
    ) -> Result<LpiTarget, &'static str> {
        let index = percore::current_index().ok_or("GICv3: номер ЦП-ядра не задан")?;
        let off = self
            .rds
            .get(index)
            .map(|r| r.load(Ordering::Acquire))
            .and_then(|o| o.checked_sub(1))
            .ok_or("GICv3: редистрибьютор не найден")?;
        let rd = self
            .redist
            .subwindow(off as u64, 0x2_0000)
            .ok_or("GICR вне окна")?;
        let typer = rd.read64(GICR_TYPER);
        if typer & TYPER_PLPIS == 0 {
            return Err("редистрибьютор без физических LPI");
        }
        if rd.read32(GICR_CTLR) & GICR_CTLR_ENABLE_LPIS != 0 {
            return Err("LPI уже включены (прошивкой): таблицы не сменить");
        }
        rd.write64(GICR_PROPBASER, prop | LPI_TABLE_WB_IS | u64::from(idbits));
        rd.write64(GICR_PENDBASER, pend | LPI_TABLE_WB_IS | PENDBASER_PTZ);
        let p = rd.read64(GICR_PROPBASER);
        let q = rd.read64(GICR_PENDBASER);
        if p & 0x000f_ffff_ffff_f01f != (prop | u64::from(idbits))
            || q & 0x000f_ffff_ffff_0000 != pend
        {
            return Err("GIC не принял адрес или размер таблиц LPI");
        }
        if p & LPI_SHAREABILITY == 0 || q & LPI_SHAREABILITY == 0 {
            return Err("GIC читает таблицы LPI некогерентно — пока не поддерживается");
        }
        Ok(LpiTarget {
            rd,
            processor: (typer >> 8) & 0xffff,
            pa: self.redist_pa + off as u64,
        })
    }

    /// Завершить LPI: у них нет активного состояния — только сброс приоритета (EOIR).
    pub fn eoi_lpi(&self, raw: u32) {
        icc::set_eoir1(u64::from(raw));
    }

    /// Редистрибьютор текущего ЦП-ядра.
    fn rd(&self) -> Option<Window> {
        let off = self
            .rds
            .get(percore::current_index()?)?
            .load(Ordering::Acquire);
        off.checked_sub(1)
            .and_then(|o| self.redist.subwindow(o as u64, 0x2_0000))
    }

    /// Смещение редистрибьютора с аффинитетом `mpidr` в окне.
    fn find_redist(&self, mpidr: u64) -> Result<usize, &'static str> {
        let want = (((mpidr >> 32) & 0xff) << 24) | (mpidr & 0xff_ffff);
        let mut off = 0usize;
        while off
            .checked_add(2 * SGI_FRAME)
            .is_some_and(|end| end <= self.redist_size)
        {
            if !off.is_multiple_of(SGI_FRAME) {
                return Err("GICR: смещение не кратно размеру кадра");
            }
            let rd = self
                .redist
                .subwindow(off as u64, 0x2_0000)
                .ok_or("GICR вне окна")?;
            let typer = rd.read64(GICR_TYPER);
            if typer >> 32 == want {
                return Ok(off);
            }
            if typer & TYPER_LAST != 0 {
                break;
            }
            let step = match (self.stride, typer & TYPER_VLPIS != 0) {
                (0, true) => 0x4_0000,
                (0, false) => 0x2_0000,
                (s, _) => s,
            };
            // Шаг из DT — недоверенный: переполнение конца — конец поиска.
            let Some(next) = off.checked_add(step) else {
                break;
            };
            off = next;
        }
        Err("GICv3: не найден редистрибьютор этого ЦП-ядра")
    }

    pub fn enable(&self, intid: u32, priority: u8) {
        let i = intid as usize;
        if i < 32 {
            let Some(rd) = self.rd() else { return };
            let Some(sgi) = rd.subwindow(SGI_FRAME as u64, SGI_FRAME as u64) else {
                return;
            };
            sgi.write8(GICR_IPRIORITYR + i, priority);
            sgi.write32(GICR_ISENABLER0, 1 << i);
        } else {
            self.dist.write8(GICD_IPRIORITYR + i, priority);
            self.dist
                .write32(GICD_ISENABLER + 4 * (i / 32), 1 << (i % 32));
        }
    }

    /// Подтвердить прерывание: (значение для EOI, INTID).
    pub fn ack(&self) -> (u32, u32) {
        let id = (icc::iar1() & 0xff_ffff) as u32;
        (id, id)
    }

    pub fn eoi(&self, raw: u32) {
        icc::set_eoir1(u64::from(raw));
        icc::set_dir(u64::from(raw));
    }

    /// Только сброс приоритета: прерывание остаётся активным до `deactivate`.
    pub fn drop_priority(&self, raw: u32) {
        icc::set_eoir1(u64::from(raw));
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

    /// До локальной деактивации SPI драйвера контроллер должен
    /// подтвердить маску. В обработчике IRQ не ждём RWP в цикле.
    pub fn mask_spi(&self, intid: u32) -> bool {
        self.disable(intid);
        arch::dsb_sy();
        self.control() & CTLR_RWP == 0 && self.masked(intid)
    }

    fn masked(&self, intid: u32) -> bool {
        let i = intid as usize;
        self.dist.read32(GICD_ISENABLER + 4 * (i / 32)) & (1 << (i % 32)) == 0
    }

    /// Отложенное подтверждение — только у IRQ_ACK владельца.
    pub fn deactivate_masked(&self, intid: u32) -> bool {
        if wait_clear(self.dist, GICD_CTLR, CTLR_RWP, "маска SPI не подтверждена").is_err()
            || !self.masked(intid)
        {
            return false;
        }
        self.deactivate(intid);
        arch::dsb_sy();
        let i = intid as usize;
        wait_clear(
            self.dist,
            GICD_ISACTIVER + 4 * (i / 32),
            1 << (i % 32),
            "SPI осталась активной",
        )
        .is_ok()
    }

    /// Ни приоритет, ни ожидающий фронт при повторном разрешении
    /// не трогаем. Обращения к устройству завершены до снятия маски.
    pub fn unmask_spi(&self, intid: u32) {
        let i = intid as usize;
        arch::dsb_sy();
        self.dist.write32(GICD_ISENABLER + 4 * (i / 32), 1 << (i % 32));
        arch::dsb_sy();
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

    /// SGI `intid` ЦП-ядру с аффинитетом `mpidr` (ICC_SGI1R_EL1; RS — для Aff0 ≥ 16).
    pub fn send_sgi(&self, mpidr: u64, intid: u32) {
        let aff0 = mpidr & 0xff;
        let value = (((mpidr >> 32) & 0xff) << 48)
            | ((aff0 >> 4) << 44)
            | (((mpidr >> 16) & 0xff) << 32)
            | (u64::from(intid & 0xf) << 24)
            | (((mpidr >> 8) & 0xff) << 16)
            | (1 << (aff0 & 0xf));
        arch::store_barrier();
        icc::set_sgi1r(value);
    }
}
