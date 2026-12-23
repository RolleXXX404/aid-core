// SPDX-License-Identifier: Apache-2.0
//! Регистры устройств: окно, отображённое `mm::ioremap` как Device-nGnRE.

/// Базовый адрес окна регистров.
#[derive(Clone, Copy)]
pub struct Mmio {
    base: usize,
}

impl Mmio {
    /// # Safety
    /// `base` — VA окна регистров устройства, отображённого целиком на всё время
    /// жизни ядра; драйвер обращается только к смещениям внутри окна.
    pub const unsafe fn new(base: usize) -> Mmio {
        Mmio { base }
    }

    pub const fn offset(self, off: usize) -> Mmio {
        Mmio {
            base: self.base + off,
        }
    }

    pub fn read8(self, off: usize) -> u8 {
        // SAFETY: контракт Mmio::new — смещение внутри отображённого окна.
        unsafe { ((self.base + off) as *const u8).read_volatile() }
    }

    pub fn write8(self, off: usize, v: u8) {
        // SAFETY: как в read8.
        unsafe { ((self.base + off) as *mut u8).write_volatile(v) }
    }

    pub fn read16(self, off: usize) -> u16 {
        // SAFETY: как в read8; смещение выровнено вызывающим.
        unsafe { ((self.base + off) as *const u16).read_volatile() }
    }

    pub fn write16(self, off: usize, v: u16) {
        // SAFETY: как в read16.
        unsafe { ((self.base + off) as *mut u16).write_volatile(v) }
    }

    pub fn read32(self, off: usize) -> u32 {
        // SAFETY: как в read8; смещения регистров выровнены драйвером.
        unsafe { ((self.base + off) as *const u32).read_volatile() }
    }

    pub fn write32(self, off: usize, v: u32) {
        // SAFETY: как в read32.
        unsafe { ((self.base + off) as *mut u32).write_volatile(v) }
    }

    pub fn read64(self, off: usize) -> u64 {
        // SAFETY: как в read32.
        unsafe { ((self.base + off) as *const u64).read_volatile() }
    }

    pub fn write64(self, off: usize, v: u64) {
        // SAFETY: как в read32.
        unsafe { ((self.base + off) as *mut u64).write_volatile(v) }
    }
}

/// Окно регистров с границей: отображается целиком на всё время жизни ядра, а смещение за
/// окном — ошибка ядра (паника), а не обращение к чужим регистрам. Драйверам ядра без
/// `unsafe` (SMMU, ECAM).
#[derive(Clone, Copy)]
pub struct Window {
    mmio: Mmio,
    size: usize,
}

impl Window {
    /// Отобразить `[pa, pa + size)` как Device-nGnRE.
    pub fn map(pa: u64, size: u64) -> Option<Window> {
        let va = crate::mm::ioremap(pa, size)?;
        // SAFETY: `ioremap` отобразил окно целиком и навсегда; смещения проверяет `at`.
        let mmio = unsafe { Mmio::new(va) };
        Some(Window {
            mmio,
            size: usize::try_from(size).ok()?,
        })
    }

    /// Вид на уже отображённую область. Не меняет таблиц страниц.
    pub fn subwindow(self, off: u64, size: u64) -> Option<Window> {
        let off = usize::try_from(off).ok()?;
        let size = usize::try_from(size).ok()?;
        if size == 0 || off.checked_add(size)? > self.size {
            return None;
        }
        let base = self.mmio.base.checked_add(off)?;
        base.checked_add(size - 1)?;
        Some(Window {
            mmio: Mmio { base },
            size,
        })
    }

    pub const fn base(&self) -> usize {
        self.mmio.base
    }

    fn at(&self, off: usize, width: usize) -> Mmio {
        match off.checked_add(width) {
            Some(end) if end <= self.size && off.is_multiple_of(width) => self.mmio,
            _ => panic!(
                "регистр {off:#x} (по {width} байт) вне окна {:#x}",
                self.size
            ),
        }
    }

    pub fn read32(&self, off: usize) -> u32 {
        self.at(off, 4).read32(off)
    }

    pub fn write32(&self, off: usize, v: u32) {
        self.at(off, 4).write32(off, v)
    }

    pub fn read64(&self, off: usize) -> u64 {
        self.at(off, 8).read64(off)
    }

    pub fn write64(&self, off: usize, v: u64) {
        self.at(off, 8).write64(off, v)
    }
}
