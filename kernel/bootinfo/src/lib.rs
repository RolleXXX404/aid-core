// SPDX-License-Identifier: Apache-2.0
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
//! `cmdline_len: u32`, `rng_seed: [u8; 32]`, `entry_el: u32`, `early_watchdog: u32`, `log: u64`,
//! `log_size: u64` (буфер журнала ядра, `memlog`; 0 — нет); с версии 2 — кадровый буфер GOP
//! (ADR 046): `fb: u64`, `fb_size: u64`, `fb_width: u32`, `fb_height: u32`, `fb_stride: u32`
//! (пикселей в строке), `fb_format: u32` (`FB_RGBX`/`FB_BGRX`; 0 — нет). Загрузчик и ядро
//! лежат на томе вместе: версия сверяется строго.
//! Запись карты памяти: `base: u64`, `size: u64`, `kind: u32`, резерв `u32`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod board;
pub mod early;

pub const MAGIC: [u8; 8] = *b"AIDBOOT1";
pub const VERSION: u32 = 2;
pub const HEADER: usize = 160;
pub const REGION: usize = 24;

/// Вошли через UEFI (Boot Services уже закрыты).
pub const FLAG_UEFI: u64 = 1;
/// aid-boot сам построил дерево из ACPI и вложил полный список EFI_PCI_IO
/// этого запуска. Внешнее дерево и выгрузка с тома такой отметки не получают.
pub const FLAG_PCI_CAPTURE: u64 = 1 << 1;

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
const OFF_LOG: usize = 112;
const OFF_FB: usize = 128;

/// Формат пикселя кадрового буфера: 32 бита, по байту на канал (как у GOP).
pub const FB_RGBX: u32 = 1;
pub const FB_BGRX: u32 = 2;

/// Кадровый буфер (GOP), проверенный `BootInfo::framebuffer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Пикселей в строке (не меньше `width`).
    pub stride: u32,
    pub format: u32,
}

/// Больше по стороне кадровый буфер не бывает (8K — 7680): предел и для арифметики.
const FB_MAX_SIDE: u32 = 16384;

impl Framebuffer {
    /// Байт, которые занимает кадр (`stride` × `height` × 4).
    pub fn bytes(&self) -> u64 {
        u64::from(self.stride) * u64::from(self.height) * 4
    }

    /// Поля годятся ядру: 32-битный RGB/BGR, стороны в пределах, кадр помещается в буфер, адрес
    /// выровнен и без переполнения. Загрузчик зовёт ту же проверку, чтобы сказать, почему нет.
    pub fn is_valid(&self) -> bool {
        matches!(self.format, FB_RGBX | FB_BGRX)
            && self.base != 0
            && self.base.is_multiple_of(4)
            && (1..=FB_MAX_SIDE).contains(&self.width)
            && (1..=FB_MAX_SIDE).contains(&self.height)
            && (self.width..=FB_MAX_SIDE).contains(&self.stride)
            && self.bytes() <= self.size
            && self.size <= 1 << 30
            && self.base.checked_add(self.size).is_some()
    }
}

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

    /// Кадровый буфер GOP (ADR 046), если загрузчик его передал и поля годятся (`is_valid`).
    pub fn framebuffer(&self) -> Option<Framebuffer> {
        let fb = Framebuffer {
            base: u64_at(self.bytes, OFF_FB),
            size: u64_at(self.bytes, OFF_FB + 8),
            width: u32_at(self.bytes, OFF_FB + 16),
            height: u32_at(self.bytes, OFF_FB + 20),
            stride: u32_at(self.bytes, OFF_FB + 24),
            format: u32_at(self.bytes, OFF_FB + 28),
        };
        fb.is_valid().then_some(fb)
    }

    /// Буфер журнала ядра (`memlog`): физический адрес и размер вместе с заголовком; `None` —
    /// его нет, он не выровнен на 8 (слова заголовка на памяти Device — только выровненные) или
    /// не вмещает заголовок и хотя бы байт данных.
    pub fn log(&self) -> Option<(u64, u64)> {
        let base = self.addr(OFF_LOG)?;
        let size = u64_at(self.bytes, OFF_LOG + 8);
        let fits = base.is_multiple_of(8)
            && size > memlog::HEADER as u64
            && size - memlog::HEADER as u64 <= u64::from(u32::MAX)
            && base.checked_add(size).is_some();
        fits.then_some((base, size))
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

/// Свободная ОЗУ для ядра: идущие подряд смежные участки сливаются; не уместилось в `out` —
/// отбрасываются самые мелкие, кроме пересекающих `keep` (BootInfo с DTB, пакет, журнал — без
/// них ядро не стартует). Ответ — сколько записано (по возрастанию адреса) и сколько отброшено.
pub fn pack_ram(
    regions: impl Iterator<Item = (u64, u64)>,
    out: &mut [(u64, u64)],
    keep: &[(u64, u64)],
) -> (usize, usize) {
    let kept = |(base, size): (u64, u64)| {
        let end = base.saturating_add(size);
        keep.iter()
            .filter(|&&(_, ks)| ks != 0)
            .any(|&(k, ks)| k < end && base < k.saturating_add(ks))
    };
    let (mut n, mut dropped) = (0usize, 0usize);
    let mut push = |r: (u64, u64), out: &mut [(u64, u64)]| {
        if n < out.len() {
            out[n] = r;
            n += 1;
            return;
        }
        dropped += 1;
        // Самый мелкий из не защищённых — среди записанных и нового.
        let victim = (0..n)
            .filter(|&i| !kept(out[i]))
            .min_by_key(|&i| out[i].1);
        if let Some(i) = victim
            && (kept(r) || out[i].1 < r.1)
        {
            out[i] = r;
        }
    };
    let mut cur: Option<(u64, u64)> = None;
    for (base, size) in regions.filter(|r| r.1 != 0) {
        cur = match cur {
            Some((b, s)) if b.checked_add(s) == Some(base) => Some((b, s.saturating_add(size))),
            Some(prev) => {
                push(prev, out);
                Some((base, size))
            }
            None => Some((base, size)),
        };
    }
    if let Some(last) = cur {
        push(last, out);
    }
    out[..n].sort_unstable_by_key(|&(base, _)| base);
    (n, dropped)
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

    /// Буфер журнала ядра: `base` — физический адрес, `size` — вместе с заголовком `memlog`.
    pub fn set_log(&mut self, base: u64, size: u64) {
        self.put64(OFF_LOG, base);
        self.put64(OFF_LOG + 8, size);
    }

    /// Кадровый буфер GOP (ядро проверит его поля само).
    pub fn set_framebuffer(&mut self, fb: Framebuffer) {
        self.put64(OFF_FB, fb.base);
        self.put64(OFF_FB + 8, fb.size);
        self.put32(OFF_FB + 16, fb.width);
        self.put32(OFF_FB + 20, fb.height);
        self.put32(OFF_FB + 24, fb.stride);
        self.put32(OFF_FB + 28, fb.format);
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

/// Журнал ядра в ОЗУ (`aid.log=esp`): ядро дописывает в буфер свой вывод, а при следующем
/// запуске `aid-boot` сохраняет его в файл на томе загрузки — тёплая перезагрузка ОЗУ не
/// стирает. Заголовок `HEADER` байт: `magic: [u8; 8]`, `len: u32` (записано данных), `cap: u32`
/// (места под данные), `sum: u32` (FNV-1a записанного), `state: u32` (`STATE_*`), `flags: u32`
/// (`FLAG_*`), резерв `u32`; за ним данные.
pub mod memlog {
    pub const MAGIC: [u8; 8] = *b"AIDLOG01";
    pub const HEADER: usize = 32;
    pub const OFF_LEN: usize = 8;
    pub const OFF_CAP: usize = 12;
    pub const OFF_SUM: usize = 16;
    pub const OFF_STATE: usize = 20;
    pub const OFF_FLAGS: usize = 24;
    /// Ядро ещё работает (или зависло, не дойдя до итога).
    pub const STATE_RUNNING: u32 = 0;
    /// Ядро дошло до итога (`@aid:done status=ok`).
    pub const STATE_DONE: u32 = 1;
    /// Ядро паниковало.
    pub const STATE_PANIC: u32 = 2;
    /// Перезагрузка по просьбе программы (`POWER`, ADR 047): сохранив журнал, загрузчик не
    /// выключает машину, а загружает систему снова.
    pub const STATE_REBOOT: u32 = 3;
    /// Ядро собрало сводку, но запуск или проверки init не удались.
    pub const STATE_FAILED: u32 = 4;
    /// Места не хватило: дальше вывод не записан.
    pub const FLAG_TRUNCATED: u32 = 1;
    /// Начало контрольной суммы FNV-1a (32 бита).
    pub const SUM_INIT: u32 = 0x811c_9dc5;

    /// Дописать байты `data` к контрольной сумме `acc`.
    pub fn sum(acc: u32, data: &[u8]) -> u32 {
        data.iter()
            .fold(acc, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
    }

    /// Пустой заголовок для буфера с `cap` байтами данных.
    pub fn header(cap: u32) -> [u8; HEADER] {
        let mut h = [0u8; HEADER];
        h[..8].copy_from_slice(&MAGIC);
        h[OFF_CAP..OFF_CAP + 4].copy_from_slice(&cap.to_le_bytes());
        h[OFF_SUM..OFF_SUM + 4].copy_from_slice(&SUM_INIT.to_le_bytes());
        h
    }

    /// Слово узора проверки сохранности ОЗУ по адресу `addr` для запуска `id`: от адреса и
    /// метки, чтобы ни нули, ни содержимое прошлых запусков за сохранившийся узор не сошли.
    pub fn pattern_word(addr: u64, id: u64) -> u64 {
        (addr ^ id.rotate_left(32) ^ 0xa1d0_5eed_0000_0000).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    /// Заполнить `buf` (лежит по физическому адресу `base`, кратному 8) узором запуска `id`;
    /// хвост короче слова не трогается.
    pub fn fill_pattern(buf: &mut [u8], base: u64, id: u64) {
        for (i, w) in buf.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *w = pattern_word(base.wrapping_add(8 * i as u64), id).to_le_bytes();
        }
    }

    /// Первое слово, не совпавшее с узором.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Mismatch {
        /// Смещение от начала проверенного куска.
        pub offset: u64,
        pub expected: u64,
        pub found: u64,
    }

    /// Сколько узора пережило перезагрузку и что лежит вместо него: нули (память очищена),
    /// единицы, прочее (чужие данные, мусор или ключ скремблера сменился).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Survival {
        /// Слов проверено.
        pub words: u64,
        /// Из них совпало с узором.
        pub intact: u64,
        /// Не совпало и равно нулю.
        pub zeros: u64,
        /// Не совпало и равно `u64::MAX`.
        pub ones: u64,
        pub first_bad: Option<Mismatch>,
    }

    impl Survival {
        /// Доля сохранившегося, в процентах (вниз); слов нет — `None`.
        pub fn percent(&self) -> Option<u64> {
            self.intact.saturating_mul(100).checked_div(self.words)
        }
    }

    /// Сверить `buf` (по адресу `base`) с узором запуска `id`.
    pub fn check_pattern(buf: &[u8], base: u64, id: u64) -> Survival {
        let mut s = Survival {
            words: 0,
            intact: 0,
            zeros: 0,
            ones: 0,
            first_bad: None,
        };
        for (i, w) in buf.as_chunks::<8>().0.iter().enumerate() {
            let offset = 8 * i as u64;
            let found = u64::from_le_bytes(*w);
            let expected = pattern_word(base.wrapping_add(offset), id);
            s.words += 1;
            if found == expected {
                s.intact += 1;
                continue;
            }
            match found {
                0 => s.zeros += 1,
                u64::MAX => s.ones += 1,
                _ => {}
            }
            if s.first_bad.is_none() {
                s.first_bad = Some(Mismatch {
                    offset,
                    expected,
                    found,
                });
            }
        }
        s
    }

    /// Проверочных участков в `PENDING.TXT` не больше.
    pub const PROBES_MAX: usize = 8;

    /// Этапы проверки сохранности ОЗУ без ядра (`aid.ramtest=1`, ADR 048): загрузчик заполняет
    /// участки узором и сам сбрасывает машину одним из способов, при следующем запуске —
    /// отчёт. Так поведение прошивки при сбросе отделено от всего, что делает ядро.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RamTest {
        /// UEFI `ResetSystem(EfiResetWarm)`.
        UefiWarm,
        /// PSCI `SYSTEM_RESET2` (тёплый) из загрузчика — если прошивка его объявляет.
        Reset2,
        /// PSCI `SYSTEM_RESET` (холодный).
        PsciReset,
        /// UEFI `ResetSystem(EfiResetCold)`.
        UefiCold,
    }

    impl RamTest {
        pub const FIRST: RamTest = RamTest::UefiWarm;

        pub const fn name(self) -> &'static str {
            match self {
                RamTest::UefiWarm => "uefi-warm",
                RamTest::Reset2 => "reset2",
                RamTest::PsciReset => "psci-reset",
                RamTest::UefiCold => "uefi-cold",
            }
        }

        pub fn parse(name: &str) -> Option<RamTest> {
            [
                RamTest::UefiWarm,
                RamTest::Reset2,
                RamTest::PsciReset,
                RamTest::UefiCold,
            ]
            .into_iter()
            .find(|t| t.name() == name)
        }

        pub const fn next(self) -> Option<RamTest> {
            match self {
                RamTest::UefiWarm => Some(RamTest::Reset2),
                RamTest::Reset2 => Some(RamTest::PsciReset),
                RamTest::PsciReset => Some(RamTest::UefiCold),
                RamTest::UefiCold => None,
            }
        }
    }

    /// Содержимое `PENDING.TXT`: первая строка — буфер (`<адрес> <размер> <метка>`), строки
    /// `probe <адрес> <размер>` — проверочные участки, `ramtest <этап>` — проверка без ядра.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Pending {
        pub addr: u64,
        pub size: u64,
        pub id: u64,
        probes: [(u64, u64); PROBES_MAX],
        nprobes: usize,
        pub ramtest: Option<RamTest>,
    }

    impl Pending {
        pub fn probes(&self) -> &[(u64, u64)] {
            &self.probes[..self.nprobes]
        }
    }

    /// `0x…` → число.
    pub fn parse_hex(s: &str) -> Option<u64> {
        u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
    }

    /// Участок годен: по границе страницы, не пуст, не больше `max`, конец без переполнения.
    fn region_ok(addr: u64, size: u64, min: u64, max: u64) -> bool {
        addr.is_multiple_of(4096) && size > min && size <= max && addr.checked_add(size).is_some()
    }

    /// Разобрать `PENDING.TXT` (недоверенный файл на томе): буфер — больше заголовка и не больше
    /// `size_max`, иначе `None`; испорченные и лишние строки участков пропускаются, неизвестный
    /// этап — не этап.
    pub fn parse_pending(file: &[u8], size_max: u64, probe_max: u64) -> Option<Pending> {
        let text = core::str::from_utf8(file).ok()?;
        let mut lines = text.lines();
        let mut words = lines.next()?.split_ascii_whitespace();
        let addr = parse_hex(words.next()?)?;
        let size = parse_hex(words.next()?)?;
        let id = parse_hex(words.next()?)?;
        if !region_ok(addr, size, HEADER as u64, size_max) {
            return None;
        }
        let mut p = Pending {
            addr,
            size,
            id,
            probes: [(0, 0); PROBES_MAX],
            nprobes: 0,
            ramtest: None,
        };
        for line in lines {
            let mut w = line.split_ascii_whitespace();
            match w.next() {
                Some("probe") if p.nprobes < PROBES_MAX => {
                    let (Some(a), Some(n)) = (w.next().and_then(parse_hex), w.next().and_then(parse_hex))
                    else {
                        continue;
                    };
                    if region_ok(a, n, 0, probe_max) {
                        p.probes[p.nprobes] = (a, n);
                        p.nprobes += 1;
                    }
                }
                Some("ramtest") => p.ramtest = w.next().and_then(RamTest::parse),
                _ => {}
            }
        }
        Some(p)
    }

    /// Заголовок буфера, найденного после перезагрузки.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Found {
        pub len: u32,
        pub cap: u32,
        pub sum: u32,
        pub state: u32,
        pub flags: u32,
    }

    /// Разобрать заголовок (недоверенный ввод: память могла затереть прошивка). `room` —
    /// сколько байт данных реально выделено под буфер.
    pub fn parse(h: &[u8], room: u32) -> Option<Found> {
        if h.len() < HEADER || h[..8] != MAGIC {
            return None;
        }
        let word = |off: usize| u32::from_le_bytes([h[off], h[off + 1], h[off + 2], h[off + 3]]);
        let f = Found {
            len: word(OFF_LEN),
            cap: word(OFF_CAP),
            sum: word(OFF_SUM),
            state: word(OFF_STATE),
            flags: word(OFF_FLAGS),
        };
        (f.cap <= room && f.len <= f.cap).then_some(f)
    }
}

#[cfg(test)]
mod tests;
