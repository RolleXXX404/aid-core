// SPDX-License-Identifier: Apache-2.0
//! Ограниченное окно регистров устройства, отображённое Device-nGnRE.
//! За пределами модуля нельзя сконструировать окно по голому VA.
use core::num::NonZeroUsize;

#[derive(Clone, Copy, Debug)]
pub struct Window {
    base: NonZeroUsize,
    size: usize,
}

impl Window {
    /// Отобразить весь физический диапазон на время жизни ядра.
    pub fn map(pa: u64, size: u64) -> Option<Self> {
        let size = usize::try_from(size).ok().filter(|&n| n != 0)?;
        let base = NonZeroUsize::new(crate::mm::ioremap(pa, size as u64)?)?;
        base.get().checked_add(size - 1)?;
        Some(Self { base, size })
    }

    /// Получить часть уже отображённого окна, не меняя таблиц страниц.
    pub fn subwindow(self, off: u64, size: u64) -> Option<Self> {
        let off = usize::try_from(off).ok()?;
        let size = usize::try_from(size).ok()?;
        if size == 0 || off.checked_add(size)? > self.size {
            return None;
        }
        let base = self.base.checked_add(off)?;
        Some(Self { base, size })
    }

    /// Проверка ширины и итогового адреса нужна и для смещённых подокон.
    fn at(&self, off: usize, width: usize) -> usize {
        if off.checked_add(width).is_some_and(|end| end <= self.size) {
            let va = self.base.get() + off;
            if va.is_multiple_of(width) {
                return va;
            }
        }
        panic!(
            "регистр {off:#x} шириной {width} не выровнен или вне окна {:#x}",
            self.size
        )
    }

    pub fn read8(&self, off: usize) -> u8 {
        let p = self.at(off, 1) as *const u8;
        // SAFETY: весь регистр в постоянном окне MMIO, выравнивание проверено в at.
        unsafe { p.read_volatile() }
    }
    pub fn write8(&self, off: usize, v: u8) {
        let p = self.at(off, 1) as *mut u8;
        // SAFETY: та же проверка окна и выравнивания, что в read8.
        unsafe { p.write_volatile(v) }
    }

    pub fn read16(&self, off: usize) -> u16 {
        let p = self.at(off, 2) as *const u16;
        // SAFETY: весь регистр в постоянном окне MMIO, выравнивание проверено в at.
        unsafe { p.read_volatile() }
    }
    pub fn write16(&self, off: usize, v: u16) {
        let p = self.at(off, 2) as *mut u16;
        // SAFETY: та же проверка окна и выравнивания, что в read16.
        unsafe { p.write_volatile(v) }
    }

    pub fn read32(&self, off: usize) -> u32 {
        let p = self.at(off, 4) as *const u32;
        // SAFETY: весь регистр в постоянном окне MMIO, выравнивание проверено в at.
        unsafe { p.read_volatile() }
    }
    pub fn write32(&self, off: usize, v: u32) {
        let p = self.at(off, 4) as *mut u32;
        // SAFETY: та же проверка окна и выравнивания, что в read32.
        unsafe { p.write_volatile(v) }
    }

    pub fn read64(&self, off: usize) -> u64 {
        let p = self.at(off, 8) as *const u64;
        // SAFETY: весь регистр в постоянном окне MMIO, выравнивание проверено в at.
        unsafe { p.read_volatile() }
    }
    pub fn write64(&self, off: usize, v: u64) {
        let p = self.at(off, 8) as *mut u64;
        // SAFETY: та же проверка окна и выравнивания, что в read64.
        unsafe { p.write_volatile(v) }
    }
}
