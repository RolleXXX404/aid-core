//! BootInfo (раздел 5.3) — что загрузчик UEFI (`aid-boot`) передаёт ядру в `x0` вместо DTB:
//! карту памяти из UEFI, адрес DTB или ACPI RSDP, загрузочный пакет и параметры ядра. Без
//! unsafe: ядро разбирает блок как недоверенный ввод (каждое поле проверяется, паник нет),
//! загрузчик собирает его здесь же.
//!
//! Блок передачи — один непрерывный участок памяти (little-endian): заголовок `HEADER` байт,
//! за ним вложения (копия DTB, строка параметров) и карта памяти — записи по `REGION` байт.
//! Заголовок: `magic: [u8; 8]`, `version: u32`, `size: u32` (весь блок), `flags: u64`,
//! `dtb: u64`, `acpi_rsdp: u64` (физические адреса, 0 — нет), `mem_offset: u32`,
//! `mem_count: u32`, `bundle: u64`, `bundle_size: u64`, `cmdline_offset: u32`,
//! `cmdline_len: u32`, `rng_seed: [u8; 32]`, `entry_el: u32`, резерв до `HEADER` (нули).
//! Запись карты памяти: `base: u64`, `size: u64`, `kind: u32`, резерв `u32`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub const MAGIC: [u8; 8] = *b"AIDBOOT1";
pub const VERSION: u32 = 1;
pub const HEADER: usize = 128;
pub const REGION: usize = 24;

/// Вошли через UEFI (Boot Services уже закрыты).
pub const FLAG_UEFI: u64 = 1;

const OFF_VERSION: usize = 8;
const OFF_SIZE: usize = 12;
const OFF_FLAGS: usize = 16;
const OFF_DTB: usize = 24;
const OFF_ACPI: usize = 32;
const OFF_MEM: usize = 40;
const OFF_BUNDLE: usize = 48;
const OFF_CMDLINE: usize = 64;
const OFF_SEED: usize = 72;
const OFF_EL: usize = 104;

/// Вид области памяти.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemKind {
    /// Свободна после выхода из Boot Services.
    Usable,
    /// Занята прошивкой навсегда (Runtime Services, PAL).
    Firmware,
    /// Таблицы ACPI — свободна, когда ядро их прочтёт.
    AcpiReclaim,
    /// Энергонезависимая память ACPI — не трогать.
    AcpiNvs,
    /// Прочее: резерв, неисправная, MMIO.
    Reserved,
}

impl MemKind {
    const fn code(self) -> u32 {
        match self {
            MemKind::Usable => 1,
            MemKind::Firmware => 2,
            MemKind::AcpiReclaim => 3,
            MemKind::AcpiNvs => 4,
            MemKind::Reserved => 5,
        }
    }

    /// Неизвестный код — резерв: незнакомую память ядро не берёт.
    const fn from_code(code: u32) -> MemKind {
        match code {
            1 => MemKind::Usable,
            2 => MemKind::Firmware,
            3 => MemKind::AcpiReclaim,
            4 => MemKind::AcpiNvs,
            _ => MemKind::Reserved,
        }
    }
}

/// Область физической памяти.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemRegion {
    pub base: u64,
    pub size: u64,
    pub kind: MemKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Короче заголовка или заявленного размера.
    Truncated,
    BadMagic,
    BadVersion,
    /// Вложение или карта памяти выходят за блок.
    BadLayout,
    /// Строка параметров — не UTF-8.
    BadCmdline,
    /// При сборке: не хватило места.
    NoSpace,
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    let mut w = [0u8; 4];
    w.copy_from_slice(&b[off..off + 4]);
    u32::from_le_bytes(w)
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Отрезок `[offset, offset + len)` внутри `size` байт.
fn span(offset: usize, len: usize, size: usize) -> Result<core::ops::Range<usize>, Error> {
    let end = offset.checked_add(len).ok_or(Error::BadLayout)?;
    if offset < HEADER || end > size {
        return Err(Error::BadLayout);
    }
    Ok(offset..end)
}

/// Разобранный блок передачи.
#[derive(Clone, Debug)]
pub struct BootInfo<'a> {
    bytes: &'a [u8],
    mem: core::ops::Range<usize>,
    cmdline: &'a str,
}

impl<'a> BootInfo<'a> {
    /// Проверить и разобрать блок; `bytes` может быть длиннее заявленного размера.
    pub fn parse(bytes: &'a [u8]) -> Result<BootInfo<'a>, Error> {
        if bytes.len() < HEADER {
            return Err(Error::Truncated);
        }
        if bytes[..8] != MAGIC {
            return Err(Error::BadMagic);
        }
        if u32_at(bytes, OFF_VERSION) != VERSION {
            return Err(Error::BadVersion);
        }
        let size = u32_at(bytes, OFF_SIZE) as usize;
        if size < HEADER || size > bytes.len() {
            return Err(Error::Truncated);
        }
        let bytes = &bytes[..size];
        let count = u32_at(bytes, OFF_MEM + 4) as usize;
        let mem_len = count.checked_mul(REGION).ok_or(Error::BadLayout)?;
        let mem = if count == 0 {
            0..0
        } else {
            span(u32_at(bytes, OFF_MEM) as usize, mem_len, size)?
        };
        let len = u32_at(bytes, OFF_CMDLINE + 4) as usize;
        let cmdline = if len == 0 {
            ""
        } else {
            let at = span(u32_at(bytes, OFF_CMDLINE) as usize, len, size)?;
            core::str::from_utf8(&bytes[at]).map_err(|_| Error::BadCmdline)?
        };
        Ok(BootInfo {
            bytes,
            mem,
            cmdline,
        })
    }

    /// Весь блок, байт: его память ядро резервирует, пока читает.
    pub fn size(&self) -> usize {
        self.bytes.len()
    }

    pub fn flags(&self) -> u64 {
        u64_at(self.bytes, OFF_FLAGS)
    }

    fn addr(&self, off: usize) -> Option<u64> {
        Some(u64_at(self.bytes, off)).filter(|&a| a != 0)
    }

    pub fn dtb(&self) -> Option<u64> {
        self.addr(OFF_DTB)
    }

    pub fn acpi_rsdp(&self) -> Option<u64> {
        self.addr(OFF_ACPI)
    }

    /// Загрузочный пакет: `[start, end)` физически.
    pub fn bundle(&self) -> Option<(u64, u64)> {
        let start = self.addr(OFF_BUNDLE)?;
        let end = start.checked_add(u64_at(self.bytes, OFF_BUNDLE + 8))?;
        Some((start, end))
    }

    pub fn cmdline(&self) -> &'a str {
        self.cmdline
    }

    pub fn rng_seed(&self) -> [u8; 32] {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&self.bytes[OFF_SEED..OFF_SEED + 32]);
        seed
    }

    pub fn entry_el(&self) -> u32 {
        u32_at(self.bytes, OFF_EL)
    }

    /// Карта памяти.
    pub fn regions(&self) -> impl Iterator<Item = MemRegion> + 'a {
        let bytes = self.bytes;
        self.mem.clone().step_by(REGION).map(move |off| MemRegion {
            base: u64_at(bytes, off),
            size: u64_at(bytes, off + 8),
            kind: MemKind::from_code(u32_at(bytes, off + 16)),
        })
    }
}

/// Сборка блока передачи (загрузчик). Порядок: вложения (`append`), затем карта памяти
/// (`set_regions` — последней: карту памяти UEFI берут прямо перед выходом из Boot
/// Services, и при повторе её можно переписать), затем `finish`.
pub struct Builder<'a> {
    buf: &'a mut [u8],
    /// Физический адрес блока — для адресов вложений.
    base: u64,
    cursor: usize,
    mem_count: usize,
}

impl<'a> Builder<'a> {
    pub fn new(buf: &'a mut [u8], base: u64) -> Result<Builder<'a>, Error> {
        if buf.len() < HEADER || u32::try_from(buf.len()).is_err() {
            return Err(Error::NoSpace);
        }
        buf[..HEADER].fill(0);
        buf[..8].copy_from_slice(&MAGIC);
        buf[OFF_VERSION..OFF_VERSION + 4].copy_from_slice(&VERSION.to_le_bytes());
        Ok(Builder {
            buf,
            base,
            cursor: HEADER,
            mem_count: 0,
        })
    }

    fn put64(&mut self, off: usize, v: u64) {
        self.buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn put32(&mut self, off: usize, v: u32) {
        self.buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Скопировать `data` в блок (с выравниванием `align`, степень двойки); смещение копии.
    pub fn append(&mut self, data: &[u8], align: usize) -> Result<usize, Error> {
        let at = self
            .cursor
            .checked_next_multiple_of(align.max(1))
            .ok_or(Error::NoSpace)?;
        let end = at.checked_add(data.len()).ok_or(Error::NoSpace)?;
        if end > self.buf.len() {
            return Err(Error::NoSpace);
        }
        self.buf[at..end].copy_from_slice(data);
        self.cursor = end;
        Ok(at)
    }

    /// DTB: копия в блоке (его память ядро резервирует вместе с блоком).
    pub fn set_dtb(&mut self, dtb: &[u8]) -> Result<(), Error> {
        let at = self.append(dtb, 8)?;
        self.put64(OFF_DTB, self.base + at as u64);
        Ok(())
    }

    pub fn set_acpi_rsdp(&mut self, phys: u64) {
        self.put64(OFF_ACPI, phys);
    }

    pub fn set_bundle(&mut self, phys: u64, size: u64) {
        self.put64(OFF_BUNDLE, phys);
        self.put64(OFF_BUNDLE + 8, size);
    }

    pub fn set_cmdline(&mut self, text: &str) -> Result<(), Error> {
        let len = u32::try_from(text.len()).map_err(|_| Error::NoSpace)?;
        let at = self.append(text.as_bytes(), 1)?;
        self.put32(OFF_CMDLINE, at as u32);
        self.put32(OFF_CMDLINE + 4, len);
        Ok(())
    }

    pub fn set_rng_seed(&mut self, seed: &[u8; 32]) {
        self.buf[OFF_SEED..OFF_SEED + 32].copy_from_slice(seed);
    }

    pub fn set_flags(&mut self, flags: u64) {
        self.put64(OFF_FLAGS, flags);
    }

    pub fn set_entry_el(&mut self, el: u32) {
        self.put32(OFF_EL, el);
    }

    /// Карта памяти — после всех вложений; повторный вызов переписывает её на том же месте.
    pub fn set_regions(&mut self, regions: impl Iterator<Item = MemRegion>) -> Result<(), Error> {
        let at = (if self.mem_count == 0 {
            self.cursor
        } else {
            u32_at(self.buf, OFF_MEM) as usize
        })
        .checked_next_multiple_of(8)
        .ok_or(Error::NoSpace)?;
        let mut off = at;
        let mut count = 0usize;
        for r in regions {
            let end = off.checked_add(REGION).ok_or(Error::NoSpace)?;
            if end > self.buf.len() {
                return Err(Error::NoSpace);
            }
            self.put64(off, r.base);
            self.put64(off + 8, r.size);
            self.put32(off + 16, r.kind.code());
            self.put32(off + 20, 0);
            off = end;
            count += 1;
        }
        self.put32(OFF_MEM, at as u32);
        self.put32(
            OFF_MEM + 4,
            u32::try_from(count).map_err(|_| Error::NoSpace)?,
        );
        self.mem_count = count;
        self.cursor = off;
        Ok(())
    }

    /// Записать размер; ответ — сколько байт занял блок.
    pub fn finish(mut self) -> usize {
        let size = self.cursor;
        self.put32(OFF_SIZE, size as u32);
        size
    }
}

#[cfg(test)]
mod tests;
