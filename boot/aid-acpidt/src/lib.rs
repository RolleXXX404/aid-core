//! Мост ACPI → DT (ADR 044). Прошивка в режиме ACPI (на Orange Pi 6 Plus — «System Table
//! Selection») DT не даёт; ядро же разбирает только DT. Загрузчик строит из таблиц ACPI
//! минимальное дерево, которое ядру нужно для старта: ЦП-ядра и GIC (MADT), таймер (GTDT),
//! консоль PL011 (SPCR, иначе DBG2; `aid.uart=` поверх), PSCI (FADT). Память ядро и так
//! берёт из карты UEFI (BootInfo);
//! устройств из DSDT (PCIe, virtio) в дереве нет. Таблицы — недоверенный ввод: границы и
//! арифметика проверяются, паник нет.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Окно в физическую память прошивки: `None` — адрес не годится. Тексты ошибок — для
/// консоли UEFI, по-английски (кириллицу она не покажет).
pub type Phys<'a> = &'a dyn Fn(u64, usize) -> Option<&'static [u8]>;

const MAX_CPUS: usize = 256;
const HEADER: usize = 36;
/// ППИ таймеров по SBSA — если GTDT номер не дал: защищённый, обычный, виртуальный, EL2.
const DEFAULT_TIMER_PPI: [u32; 4] = [13, 14, 11, 10];
const GIC_PHANDLE: u32 = 1;

/// Что загрузчик узнал из таблиц.
pub struct Acpi {
    oem: [u8; 14],
    cpus: [u64; MAX_CPUS],
    ncpus: usize,
    gic_version: u8,
    gicd: u64,
    /// GICv2: интерфейс ЦП-ядра (из GICC); GICv3: участок редистрибьюторов.
    gicc: u64,
    gicr: Option<(u64, u64)>,
    /// GICv3 без структуры GICR: адреса редистрибьюторов из GICC (наименьший, наибольший).
    gicr_span: Option<(u64, u64)>,
    /// GICv3: итоговый участок редистрибьюторов (из GICR или из GICC).
    redist: (u64, u64),
    timers: [(u32, u32); 4],
    uart: Option<(u64, u32)>,
    uart_from: &'static str,
    psci: Option<bool>,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from(u32_at(b, off)) | (u64::from(u32_at(b, off + 4)) << 32)
}

/// Таблица ACPI по адресу: длина из заголовка в разумных пределах, сумма байтов — ноль.
fn table(phys: Phys, addr: u64) -> Option<&'static [u8]> {
    let head = phys(addr, HEADER)?;
    let len = u32_at(head, 4) as usize;
    if !(HEADER..=1 << 20).contains(&len) {
        return None;
    }
    let t = phys(addr, len)?;
    (t.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0).then_some(t)
}

/// Разобрать таблицы ACPI от RSDP (ACPI 2.0+: через XSDT).
pub fn parse(phys: Phys, rsdp: u64) -> Result<Acpi, &'static str> {
    let r = phys(rsdp, 36).ok_or("RSDP unreadable")?;
    if &r[..8] != b"RSD PTR " || r[15] < 2 || r.iter().fold(0u8, |s, &b| s.wrapping_add(b)) != 0 {
        return Err("RSDP is not a valid ACPI 2.0+ RSDP");
    }
    let xsdt = table(phys, u64_at(r, 24)).ok_or("XSDT unreadable")?;
    if &xsdt[..4] != b"XSDT" || xsdt.len() < HEADER + 8 {
        return Err("bad XSDT signature");
    }
    let mut a = Acpi {
        oem: [b' '; 14],
        cpus: [0; MAX_CPUS],
        ncpus: 0,
        gic_version: 0,
        gicd: 0,
        gicc: 0,
        gicr: None,
        gicr_span: None,
        redist: (0, 0),
        timers: [(0, 0); 4],
        uart: None,
        uart_from: "",
        psci: None,
    };
    a.oem[..6].copy_from_slice(&xsdt[10..16]);
    a.oem[6..].copy_from_slice(&xsdt[16..24]);
    let mut madt = false;
    let mut dbg2 = None;
    for t in tables(phys, xsdt) {
        match &t[..4] {
            // Вторая MADT — не повод раздвоить ЦП-ядра.
            b"APIC" if !madt => {
                madt = true;
                a.madt(t);
            }
            b"GTDT" if t.len() >= 80 => {
                for (k, slot) in a.timers.iter_mut().enumerate() {
                    *slot = (u32_at(t, 48 + 8 * k), u32_at(t, 52 + 8 * k));
                }
            }
            // Интерфейс PL011 (3) или SBSA (0x0d, 0x0e — подмножество PL011); адрес — в
            // системной памяти.
            // Адрес 0 — перенаправление консоли выключено.
            b"SPCR"
                if t.len() >= 58
                    && matches!(t[36], 0x03 | 0x0d | 0x0e)
                    && t[40] == 0
                    && u64_at(t, 44) != 0 =>
            {
                let gsiv = if t[52] & 8 != 0 { u32_at(t, 54) } else { 0 };
                a.uart = Some((u64_at(t, 44), gsiv));
            }
            // Консоль отладчика — запасной источник, если SPCR нет: эталонная прошивка CIX
            // снимает SPCR перед загрузкой ОС, а DBG2 указывает на её собственную консоль.
            b"DBG2" if dbg2.is_none() => dbg2 = dbg2_uart(t),
            // ARM_BOOT_ARCH: бит 0 — PSCI, бит 1 — вызов через HVC.
            b"FACP" if t.len() >= 131 => {
                let arch = u16_at(t, 129);
                a.psci = (arch & 1 != 0).then_some(arch & 2 != 0);
            }
            _ => {}
        }
    }
    if !madt {
        return Err("no MADT");
    }
    if a.uart.is_some() {
        a.uart_from = "SPCR";
    } else if let Some(base) = dbg2 {
        a.uart = Some((base, 0));
        a.uart_from = "DBG2";
    }
    if a.gicd == 0 || a.ncpus == 0 {
        return Err("MADT has no GICD or CPUs");
    }
    match a.gic_version {
        2 if a.gicc == 0 => return Err("MADT has no GICv2 CPU interface"),
        3 | 4 => {
            a.redist = a.redist_range().ok_or("MADT has no usable GICv3 redistributors")?;
        }
        1 | 2 => {}
        _ => return Err("unknown GIC version in MADT"),
    }
    Ok(a)
}

/// Первый последовательный порт PL011/SBSA в DBG2 с адресом в системной памяти.
fn dbg2_uart(t: &[u8]) -> Option<u64> {
    if t.len() < 44 {
        return None;
    }
    let mut off = u32_at(t, 36) as usize;
    for _ in 0..u32_at(t, 40).min(64) {
        let e = t.get(off..off + 22)?;
        let len = usize::from(u16_at(e, 1));
        if len < 22 {
            return None;
        }
        let e = t.get(off..off.checked_add(len)?)?;
        let (port, sub, gas_at) = (u16_at(e, 12), u16_at(e, 14), usize::from(u16_at(e, 18)));
        if port == 0x8000 && matches!(sub, 0x03 | 0x0d | 0x0e) && e[3] >= 1 {
            let gas = e.get(gas_at..gas_at + 12)?;
            let base = u64_at(gas, 4);
            if gas[0] == 0 && base != 0 {
                return Some(base);
            }
        }
        off = off.checked_add(len)?;
    }
    None
}

/// Таблицы из XSDT (с верной длиной и суммой), по порядку.
fn tables<'a>(phys: Phys<'a>, xsdt: &'static [u8]) -> impl Iterator<Item = &'static [u8]> + 'a {
    (0..(xsdt.len() - HEADER) / 8).filter_map(move |i| table(phys, u64_at(xsdt, HEADER + i * 8)))
}

/// Таблицы для сохранения на томе (разбор на хосте, если мост откажет): XSDT, всё, на что
/// она ссылается, и DSDT — на неё ссылается FADT (`X_DSDT`, смещение 140; старое поле — 40),
/// а не XSDT; в ней `_CRS` консоли и PCIe.
pub fn raw_tables<'a>(
    phys: Phys<'a>,
    rsdp: u64,
) -> Option<impl Iterator<Item = &'static [u8]> + 'a> {
    let r = phys(rsdp, 36)?;
    if &r[..8] != b"RSD PTR " || r[15] < 2 {
        return None;
    }
    let xsdt = table(phys, u64_at(r, 24)).filter(|x| &x[..4] == b"XSDT" && x.len() >= HEADER)?;
    let dsdt = tables(phys, xsdt)
        .find(|t| &t[..4] == b"FACP")
        .and_then(|f| {
            let x = if f.len() >= 148 { u64_at(f, 140) } else { 0 };
            let old = if f.len() >= 44 { u64::from(u32_at(f, 40)) } else { 0 };
            table(phys, if x != 0 { x } else { old })
        })
        .filter(|d| &d[..4] == b"DSDT");
    // DSDT — сразу за XSDT: при обрезке по числу частей она ценнее прочих.
    Some(core::iter::once(xsdt).chain(dsdt).chain(tables(phys, xsdt)))
}

impl Acpi {
    fn madt(&mut self, t: &[u8]) {
        let mut off = 44;
        while off + 2 <= t.len() {
            let (kind, len) = (t[off], usize::from(t[off + 1]));
            if len < 2 || off + len > t.len() {
                break;
            }
            let e = &t[off..off + len];
            match kind {
                // GICC: включённые ЦП-ядра (флаг 0), MPIDR, интерфейс GICv2, редистрибьютор.
                0x0b if len >= 76 && u32_at(e, 12) & 1 != 0 => {
                    let mpidr = u64_at(e, 68) & 0xff_00ff_ffff;
                    if self.ncpus < MAX_CPUS && !self.cpus[..self.ncpus].contains(&mpidr) {
                        self.cpus[self.ncpus] = mpidr;
                        self.ncpus += 1;
                    }
                    if self.gicc == 0 {
                        self.gicc = u64_at(e, 32);
                    }
                    let r = u64_at(e, 60);
                    if r != 0 {
                        let (lo, hi) = self.gicr_span.unwrap_or((r, r));
                        self.gicr_span = Some((lo.min(r), hi.max(r)));
                    }
                }
                0x0c if len >= 24 => {
                    self.gicd = u64_at(e, 8);
                    self.gic_version = e[20];
                }
                // GICR: первый участок; смежные с ним сливаются. Ядро обходит одно окно до
                // `GICR_TYPER.Last` — несмежный участок оно бы не нашло всё равно.
                0x0e if len >= 16 && u32_at(e, 12) != 0 => {
                    let (base, size) = (u64_at(e, 4), u64::from(u32_at(e, 12)));
                    self.gicr = match self.gicr {
                        None => Some((base, size)),
                        Some((b, s)) if b.checked_add(s) == Some(base) => {
                            Some(s.checked_add(size).map_or((b, s), |t| (b, t)))
                        }
                        keep => keep,
                    };
                }
                _ => {}
            }
            off += len;
        }
        // Версия 0 — «по регистрам»: есть редистрибьюторы — значит, GICv3.
        if self.gic_version == 0 {
            self.gic_version = if self.gicr.is_some() || self.gicr_span.is_some() { 3 } else { 2 };
        }
    }

    /// Участок редистрибьюторов GICv3: структура GICR или охват адресов из GICC (последний
    /// редистрибьютор — с кадрами vLPI GICv4: 256 КиБ).
    fn redist_range(&self) -> Option<(u64, u64)> {
        if let Some(r) = self.gicr {
            return Some(r);
        }
        let (lo, hi) = self.gicr_span?;
        Some((lo, (hi - lo).checked_add(0x4_0000)?))
    }

    /// Дерево для ядра в `out`; длина блоба.
    pub fn build_dt(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        let mut w = Writer::new(out);
        let mut name = Name::new();
        w.begin("");
        w.cells("#address-cells", &[2]);
        w.cells("#size-cells", &[2]);
        let mut model = *b"ACPI: ..............";
        model[6..].copy_from_slice(&self.oem);
        w.strs("model", &[core::str::from_utf8(trim_str(&model)).unwrap_or("ACPI")]);
        w.strs("compatible", &["aid,acpi"]);
        w.cells("interrupt-parent", &[GIC_PHANDLE]);

        w.begin("chosen");
        if let Some((base, _)) = self.uart {
            w.strs("stdout-path", &[name.at("/serial@", base).as_str()]);
        }
        w.end();

        if let Some(hvc) = self.psci {
            w.begin("psci");
            w.strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
            w.strs("method", &[if hvc { "hvc" } else { "smc" }]);
            w.end();
        }

        w.begin("cpus");
        w.cells("#address-cells", &[2]);
        w.cells("#size-cells", &[0]);
        for &mpidr in &self.cpus[..self.ncpus] {
            w.begin(name.at("cpu@", mpidr).as_str());
            w.strs("device_type", &["cpu"]);
            w.strs("compatible", &["arm,armv8"]);
            w.cells("reg", &[(mpidr >> 32) as u32, mpidr as u32]);
            if self.psci.is_some() {
                w.strs("enable-method", &["psci"]);
            }
            w.end();
        }
        w.end();

        w.begin(name.at("interrupt-controller@", self.gicd).as_str());
        if self.gic_version >= 3 {
            let (rbase, rsize) = self.redist;
            w.strs("compatible", &["arm,gic-v3"]);
            w.reg(&[(self.gicd, 0x1_0000), (rbase, rsize)]);
        } else {
            w.strs("compatible", &["arm,gic-400"]);
            w.reg(&[(self.gicd, 0x1000), (self.gicc, 0x2000)]);
        }
        w.cells("#interrupt-cells", &[3]);
        w.prop("interrupt-controller", &[]);
        w.cells("phandle", &[GIC_PHANDLE]);
        w.end();

        w.begin("timer");
        w.strs("compatible", &["arm,armv8-timer"]);
        let mut irqs = [0u32; 12];
        for (k, &(gsiv, flags)) in self.timers.iter().enumerate() {
            let ppi = if (16..32).contains(&gsiv) { gsiv - 16 } else { DEFAULT_TIMER_PPI[k] };
            // GTDT: бит 0 — фронт, бит 1 — активный низкий. DT: 1/2 — фронт, 4/8 — уровень.
            let trigger = match (flags & 1 != 0, flags & 2 != 0) {
                (true, false) => 1,
                (true, true) => 2,
                (false, false) => 4,
                (false, true) => 8,
            };
            irqs[3 * k..3 * k + 3].copy_from_slice(&[1, ppi, trigger]);
        }
        w.cells("interrupts", &irqs);
        w.end();

        if let Some((base, gsiv)) = self.uart {
            w.begin(name.at("serial@", base).as_str());
            w.strs("compatible", &["arm,pl011", "arm,primecell"]);
            w.reg(&[(base, 0x1000)]);
            if (32..1020).contains(&gsiv) {
                w.cells("interrupts", &[0, gsiv - 32, 4]);
            }
            w.end();
        }
        w.end();
        w.finish()
    }

    /// Консоль ядра: адрес и откуда он (`SPCR`, `DBG2`, `aid.uart`).
    pub fn uart(&self) -> Option<(u64, &'static str)> {
        self.uart.map(|(base, _)| (base, self.uart_from))
    }

    /// GSIV прерывания консоли (SPCR или `aid.uart_irq`); `None` — без прерывания: тогда порт
    /// — только журнал ядра, оболочке на нём (режим службы, ADR 047) ввода не получить.
    pub fn uart_irq(&self) -> Option<u32> {
        self.uart.map(|(_, irq)| irq).filter(|&irq| irq != 0)
    }

    /// Консоль, заданная вручную (`aid.uart=` в параметрах): таблицы прошивки могут указывать
    /// на порт, не выведенный на разъём платы.
    pub fn set_uart(&mut self, base: u64) {
        self.uart = Some((base, 0));
        self.uart_from = "aid.uart";
    }

    /// Прерывание консоли вручную (`aid.uart_irq=<GSIV>`): без него ввод с порта (оболочка в
    /// режиме службы) не работает, а SPCR, где оно записано, у прошивки может не быть.
    pub fn set_uart_irq(&mut self, gsiv: u32) {
        if let Some((_, irq)) = self.uart.as_mut() {
            *irq = gsiv;
        }
    }

    /// Без консоли (`aid.uart=off`): порт, чьё чтение вешает шину, ограничение ожидания в ядре
    /// не спасёт.
    pub fn clear_uart(&mut self) {
        self.uart = None;
    }
}

/// Имя модели: только печатный ASCII (OEM-поля таблиц — недоверенные байты), без хвоста.
fn trim_str(b: &[u8]) -> &[u8] {
    let end = b.iter().position(|c| !(b' '..=b'~').contains(c)).unwrap_or(b.len());
    let b = &b[..end];
    let end = b.iter().rposition(|&c| c != b' ' && c != b'.').map_or(0, |i| i + 1);
    &b[..end]
}

/// Имя узла с адресом: `префикс` + шестнадцатеричное число, с завершающим нулём.
struct Name {
    buf: [u8; 48],
    len: usize,
}

impl Name {
    fn new() -> Name {
        Name { buf: [0; 48], len: 0 }
    }

    fn at(&mut self, prefix: &str, value: u64) -> &Name {
        self.buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
        let mut len = prefix.len();
        let digits = (64 - value.leading_zeros()).div_ceil(4).max(1);
        for d in (0..digits).rev() {
            self.buf[len] = b"0123456789abcdef"[(value >> (4 * d)) as usize & 15];
            len += 1;
        }
        self.buf[len] = 0;
        self.len = len;
        self
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?")
    }
}

/// Запись FDT (версия 17): блок структуры пишется сразу на место в `out`, строки копятся
/// отдельно и встают за ним в `finish`.
struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
    strings: [u8; 512],
    slen: usize,
    full: bool,
}

const FDT_HEADER: usize = 40;
const RSVMAP: usize = 16;

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Writer<'a> {
        Writer {
            out,
            pos: FDT_HEADER + RSVMAP,
            strings: [0; 512],
            slen: 0,
            full: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos + bytes.len();
        if end > self.out.len() {
            self.full = true;
            return;
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
    }

    fn pad(&mut self) {
        while !self.pos.is_multiple_of(4) && !self.full {
            self.put(&[0]);
        }
    }

    fn token(&mut self, t: u32) {
        self.put(&t.to_be_bytes());
    }

    fn begin(&mut self, name: &str) {
        self.token(1);
        self.put(name.as_bytes());
        self.put(&[0]);
        self.pad();
    }

    fn end(&mut self) {
        self.token(2);
    }

    /// Смещение имени свойства в блоке строк (одинаковые имена — одна запись).
    fn string(&mut self, name: &str) -> u32 {
        let n = name.as_bytes();
        let mut off = 0;
        while off < self.slen {
            let end = off + self.strings[off..self.slen].iter().position(|&b| b == 0).unwrap_or(0);
            if &self.strings[off..end] == n {
                return off as u32;
            }
            off = end + 1;
        }
        if self.slen + n.len() + 1 > self.strings.len() {
            self.full = true;
            return 0;
        }
        self.strings[self.slen..self.slen + n.len()].copy_from_slice(n);
        let at = self.slen;
        self.slen += n.len() + 1;
        at as u32
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        let nameoff = self.string(name);
        self.token(3);
        self.put(&(value.len() as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        self.put(value);
        self.pad();
    }

    /// Строковое свойство: строки с завершающими нулями подряд.
    fn strs(&mut self, name: &str, list: &[&str]) {
        let nameoff = self.string(name);
        let len: usize = list.iter().map(|s| s.len() + 1).sum();
        self.token(3);
        self.put(&(len as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        for s in list {
            self.put(s.as_bytes());
            self.put(&[0]);
        }
        self.pad();
    }

    fn cells(&mut self, name: &str, cells: &[u32]) {
        debug_assert!(self.pos.is_multiple_of(4));
        let nameoff = self.string(name);
        self.token(3);
        self.put(&((cells.len() * 4) as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        for c in cells {
            self.put(&c.to_be_bytes());
        }
    }

    /// `reg` при `#address-cells = #size-cells = 2`.
    fn reg(&mut self, pairs: &[(u64, u64)]) {
        let mut cells = [0u32; 8];
        for (i, &(base, size)) in pairs.iter().take(2).enumerate() {
            cells[4 * i..4 * i + 4].copy_from_slice(&[
                (base >> 32) as u32,
                base as u32,
                (size >> 32) as u32,
                size as u32,
            ]);
        }
        self.cells("reg", &cells[..4 * pairs.len().min(2)]);
    }

    fn finish(mut self) -> Result<usize, &'static str> {
        self.token(9);
        let struct_end = self.pos;
        let strings = self.strings;
        self.put(&strings[..self.slen]);
        if self.full {
            return Err("device tree buffer too small");
        }
        let total = self.pos;
        let header = [
            0xd00d_feed,
            total as u32,
            (FDT_HEADER + RSVMAP) as u32,
            struct_end as u32,
            FDT_HEADER as u32,
            17,
            16,
            0,
            self.slen as u32,
            (struct_end - FDT_HEADER - RSVMAP) as u32,
        ];
        for (i, v) in header.iter().enumerate() {
            self.out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        self.out[FDT_HEADER..FDT_HEADER + RSVMAP].fill(0);
        Ok(total)
    }
}

#[cfg(test)]
mod tests;
