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
