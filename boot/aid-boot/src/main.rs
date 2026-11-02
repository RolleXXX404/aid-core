//! aid-boot — загрузчик UEFI (разделы 5.1, 5.3). С тома, откуда загружен он сам, читает
//! образ ядра `\AID\AID.IMG`, загрузочный пакет `\AID\BOOT.PKG` и необязательные параметры
//! `\AID\CMDLINE.TXT`; берёт у прошивки DTB (и адрес ACPI RSDP, если есть) и случайное зерно;
//! собирает блок BootInfo с картой памяти UEFI, выходит из Boot Services, очищает переданное
//! из кэшей, выключает MMU и переходит в ядро по протоколу arm64 Image (в `x0` — BootInfo).
//!
//! Сообщения — ASCII: консоль прошивки (в том числе последовательная) кириллицу показывает
//! не всегда. После выхода из Boot Services сообщить некуда — до него проверяется всё.
//!
//! Журнал на томе загрузки (`aid.log=esp` в параметрах, для плат без последовательного
//! порта): копия DT платы — в `\AID\BOARD.DTB`; буфер журнала ядра в ОЗУ
//! (`aid_bootinfo::memlog`, свой вид памяти — для ядра это резерв) и его адрес — в
//! `\AID\PENDING.TXT` (с меткой запуска). Ядро в конце делает тёплую перезагрузку; при
//! следующем запуске загрузчик видит `PENDING.TXT`, сохраняет буфер в `\AID\LOG.TXT` (первая
//! строка — с той же меткой), удаляет `PENDING.TXT` и выключает машину — ядро второй раз не
//! запускается (перезагрузка не зациклится). Не удалился `PENDING.TXT` — метка в `LOG.TXT`
//! скажет, что журнал уже сохранён, и сохранённое не затрётся.
#![no_std]
#![no_main]

mod uefi;

use aid_acpidt as acpi;
use aid_bootinfo::{Builder, FLAG_UEFI, HEADER, MemKind, MemRegion, REGION, memlog};
use uefi::{Efi, Handle, LOAD_ERROR, NOT_FOUND, PAGE, Status, SystemTable};

const KERNEL: &str = "\\AID\\AID.IMG";
const BUNDLE: &str = "\\AID\\BOOT.PKG";
const CMDLINE: &str = "\\AID\\CMDLINE.TXT";
/// Журнал на томе загрузки (`aid.log=esp`).
const LOG_FLAG: &str = "aid.log=esp";
const PENDING: &str = "\\AID\\PENDING.TXT";
const LOG: &str = "\\AID\\LOG.TXT";
const BOARD_DTB: &str = "\\AID\\BOARD.DTB";
/// Таблицы ACPI прошивки подряд (XSDT и всё, на что она ссылается) — разбор на хосте.
const BOARD_ACPI: &str = "\\AID\\ACPI.BIN";
/// DT платы с тома — если прошивка своего не дала (режим ACPI): например, DTB из образа ОС
/// производителя платы.
const DT_FILE: &str = "\\AID\\DT.DTB";
/// Место под дерево из таблиц ACPI (ADR 044): на 256 ЦП-ядер с запасом.
const DT_ROOM: usize = 64 << 10;
/// Сколько показывать сообщение об отказе, прежде чем выключить машину.
const FAIL_PAUSE_US: usize = 30_000_000;
/// Буфер журнала ядра вместе с заголовком.
const LOG_SIZE: usize = 1 << 20;
/// Вид памяти буфера журнала — из диапазона загрузчиков ОС (0x8000_0000 и выше): в карте
/// памяти для ядра он «резерв».
const LOG_MEMTYPE: u32 = 0x8000_4149;
/// Границы буфера журнала — кратны наибольшей грануле страниц: соседние участки ядро не урежет.
const LOG_ALIGN: usize = 64 << 10;
/// Образ ядра — с границы 2 МиБ (протокол arm64 Image).
const KERNEL_ALIGN: usize = 2 << 20;
/// Загрузочный пакет — с границы и длиной, кратными наибольшей грануле страниц (64 КиБ):
/// ядро отображает ОЗУ участками, урезанными до гранулы, и пакет должен лечь в урезанное
/// целиком (иначе «загрузочный пакет вне ОЗУ» — так было при 16 КиБ, когда буфер журнала
/// сдвинул раскладку памяти).
const BUNDLE_ALIGN: usize = 64 << 10;
/// Место под карту памяти в блоке BootInfo: записей.
const MAP_ROOM: usize = 512;
/// Запас буфера карты памяти UEFI сверх текущего размера, байт.
const MAP_SLACK: usize = 16 << 10;

#[unsafe(export_name = "efi_main")]
extern "efiapi" fn efi_main(image: Handle, st: *const SystemTable) -> Status {
    // SAFETY: прошивка передала свою системную таблицу; Boot Services открыты.
    let efi = unsafe { Efi::new(image, st) };
    efi.print("aid-boot: AID UEFI loader\n");
    match prepare(&efi) {
        Ok(ready) => ready.start(efi),
        Err(status) => {
            // Не возвращаться в прошивку: иная (CIX P1) тогда перезагружает машину и снова
            // запускает загрузчик — отказ по кругу. Сообщение — прочесть, машину — выключить.
            efi.print("aid-boot: boot failed; powering off in 30 seconds\n");
            efi.stall(FAIL_PAUSE_US);
            let _ = efi.shutdown();
            efi.print("aid-boot: the firmware did not power off - returning to it\n");
            status
        }
    }
}

/// Всё прочитано и собрано: остаётся карта памяти, выход из Boot Services и переход.
struct Ready {
    kernel: (u64, usize),
    bundle: (u64, usize),
    /// Заголовок буфера журнала (если он есть) — очистить из кэшей вместе с остальным.
    memlog: Option<u64>,
    /// Кадр GOP: прошивка могла писать в него через кэш — грязные строки, вытесненные позже,
    /// легли бы поверх текста ядра.
    screen: Option<(u64, usize)>,
    block: u64,
    builder: Builder<'static>,
    map: &'static mut [u8],
}

fn prepare(efi: &Efi) -> Result<Ready, Status> {
    efi.disable_watchdog();
    let root = efi.boot_volume()?;
    let cmd = root.read(efi, CMDLINE, PAGE, 0).ok();
    let cmdline = cmd
        .as_ref()
        .and_then(|(_, b, n)| core::str::from_utf8(&b[..*n]).ok())
        .map_or("", str::trim);
    let mut log_mode = cmdline.split_ascii_whitespace().any(|t| t == LOG_FLAG);
    if log_mode && root.exists(PENDING) {
        log_mode = settle_pending(efi, &root)?;
    }
    if log_mode {
        // До выбора DT: таблицы нужнее всего как раз тогда, когда мост из них не сложился.
        save_acpi(efi, &root);
    }
    let (mut kbase, mut kbuf, klen) = root.read(efi, KERNEL, KERNEL_ALIGN, 0)?;
    let image_size = arm64_image_size(&kbuf[..klen]).ok_or(LOAD_ERROR)?;
    if image_size > kbuf.len() {
        // .bss ядра — за концом файла: участок нужен на весь образ. Первый участок остаётся
        // памятью загрузчика — после выхода из Boot Services она свободна.
        (kbase, kbuf, _) = root.read(efi, KERNEL, KERNEL_ALIGN, image_size)?;
    }
    let (pbase, _, plen) = root.read(efi, BUNDLE, BUNDLE_ALIGN, 0)?;
    let from_file = root.read(efi, DT_FILE, PAGE, 0).ok().and_then(|(_, b, n)| {
        let b: &'static [u8] = b;
        fdt_blob(&b[..n])
    });
    let firmware_dt = efi.dtb();
    let file_dt = firmware_dt.is_none() && from_file.is_some();
    let Some(dtb) = firmware_dt.or(from_file).or_else(|| dt_from_acpi(efi, cmdline)) else {
        efi.print("aid-boot: no device tree from firmware, no \\AID\\DT.DTB and no usable ACPI tables\n");
        efi.print("aid-boot: select Device Tree in the firmware setup (System Table Selection),\n");
        efi.print("aid-boot: or put the board DTB as \\AID\\DT.DTB\n");
        if log_mode {
            let note: &[u8] = b"aid-boot: no device tree from firmware, no \\AID\\DT.DTB and no usable ACPI tables - select Device Tree in the firmware setup (System Table Selection), or put the board DTB as \\AID\\DT.DTB\n";
            let _ = root.write(LOG, &[note]);
        }
        return Err(NOT_FOUND);
    };
    if file_dt {
        efi.print("aid-boot: the firmware gave no device tree - using \\AID\\DT.DTB\n");
    }
    let memlog = if log_mode {
        start_log(efi, &root, dtb)
    } else {
        None
    };
    let len = HEADER + dtb.len() + cmdline.len() + 16 + MAP_ROOM * REGION;
    let (bbase, block) = efi.allocate(len, PAGE)?;
    let mut b = Builder::new(block, bbase).map_err(|_| LOAD_ERROR)?;
    b.set_dtb(dtb).map_err(|_| LOAD_ERROR)?;
    b.set_cmdline(cmdline).map_err(|_| LOAD_ERROR)?;
    b.set_bundle(pbase, plen as u64);
    let mut screen = None;
    match efi.framebuffer() {
        Some(fb) if fb.is_valid() => {
            let mut line = Line::new();
            line.text("aid-boot: framebuffer ")
                .dec(u64::from(fb.width))
                .text("x")
                .dec(u64::from(fb.height))
                .text(" at ")
                .hex(fb.base)
                .text(" - kernel log goes to the screen too\n");
            efi.print(core::str::from_utf8(line.bytes()).unwrap_or(""));
            b.set_framebuffer(fb);
            screen = Some((fb.base, fb.bytes() as usize));
        }
        Some(_) => efi.print("aid-boot: GOP framebuffer fields are unusable - no kernel log on the screen\n"),
        None => efi.print("aid-boot: no GOP framebuffer with 32-bit RGB pixels - no kernel log on the screen\n"),
    }
    if let Some(rsdp) = efi.config_table(&uefi::ACPI_20_TABLE) {
        b.set_acpi_rsdp(rsdp);
    }
    let mut seed = [0u8; 32];
    if efi.random(&mut seed) {
        b.set_rng_seed(&seed);
    }
    b.set_flags(FLAG_UEFI);
    b.set_entry_el(uefi::current_el());
    if let Some(addr) = memlog {
        b.set_log(addr, LOG_SIZE as u64);
    }
    let (_, map) = efi.allocate(efi.memory_map_size() + MAP_SLACK, PAGE)?;
    efi.print("aid-boot: kernel, boot package and device tree loaded; starting the kernel\n");
    Ok(Ready {
        kernel: (kbase, kbuf.len()),
        bundle: (pbase, plen),
        memlog,
        screen,
        block: bbase,
        builder: b,
        map,
    })
}

impl Ready {
    fn start(self, efi: Efi) -> Status {
        let Ready {
            kernel,
            bundle,
            memlog,
            screen,
            block,
            mut builder,
            map,
        } = self;
        // Карта памяти — последней: после неё ничего не выделяется, а при повторе (карта
        // изменилась) записи переписываются на том же месте.
        let mut ok = false;
        let exited = efi.exit(map, |m, stride| {
            ok = stride >= 40
                && sort_descriptors(m, stride)
                && builder.set_regions(Merge::new(regions(m, stride))).is_ok();
        });
        if exited.is_err() {
            return LOAD_ERROR;
        }
        if !ok {
            // Boot Services закрыты — вернуться в прошивку нельзя.
            uefi::halt();
        }
        let size = builder.finish();
        uefi::flush_range(kernel.0, kernel.1);
        uefi::flush_range(block, size);
        uefi::flush_range(bundle.0, bundle.1);
        if let Some(addr) = memlog {
            // Весь буфер, а не только заголовок: обнулён он через кэш, и грязные строки,
            // вытесненные позже, легли бы поверх того, что ядро пишет мимо кэша.
            uefi::flush_range(addr, LOG_SIZE);
        }
        if let Some((addr, len)) = screen {
            uefi::flush_range(addr, len);
        }
        // SAFETY: Boot Services закрыты, образ ядра, BootInfo и пакет очищены из кэшей, код
        // загрузчика — в тождественной карте UEFI.
        unsafe { uefi::enter(kernel.0, block) }
    }
}

/// Журнал на томе загрузки: копия DT платы, буфер журнала ядра с пустым заголовком и его
/// адрес в `PENDING.TXT`. `None` — записать на том не вышло: ядро запустится без журнала
/// (и выключит машину, как обычно, а не перезагрузит её).
fn start_log(efi: &Efi, root: &uefi::Dir, dtb: &[u8]) -> Option<u64> {
    if root.write(BOARD_DTB, &[dtb]).is_err() {
        efi.print("aid-boot: cannot write \\AID\\BOARD.DTB\n");
    }
    let (addr, buf) = efi.allocate_aligned(LOG_SIZE, LOG_ALIGN, LOG_MEMTYPE).ok()?;
    buf[..memlog::HEADER].copy_from_slice(&memlog::header((LOG_SIZE - memlog::HEADER) as u32));
    // Метка запуска — следующая за последней известной (в `LOG.TXT` и `PENDING.TXT`): метки не
    // повторяются, даже если буфер снова лёг по тому же адресу, — иначе новый журнал сочли
    // бы уже сохранённым, и ядро перезагружалось бы по кругу.
    let id = last_id(efi, root).wrapping_add(1).max(1);
    let mut line = Line::new();
    line.hex(addr)
        .text(" ")
        .hex(LOG_SIZE as u64)
        .text(" ")
        .hex(id)
        .text("\n");
    // Записанное — перечитать: журнал включается, только если `PENDING.TXT` точно на томе
    // (иначе ядро перезагрузится, а сохранять будет нечего).
    let written = root.write(PENDING, &[line.bytes()]).is_ok()
        && root
            .read(efi, PENDING, PAGE, 0)
            .is_ok_and(|(_, b, n)| b[..n] == *line.bytes());
    if !written {
        let _ = root.delete(PENDING);
        efi.print("aid-boot: cannot write \\AID\\PENDING.TXT - kernel log disabled\n");
        return None;
    }
    efi.print("aid-boot: kernel log goes to RAM; after a warm reset it is saved to \\AID\\LOG.TXT\n");
    Some(addr)
}

/// Последняя метка запуска: из первой строки `LOG.TXT` (`id=0x…`) и из `PENDING.TXT` (третье
/// слово) — бо́льшая; нет ни той, ни другой — 0.
fn last_id(efi: &Efi, root: &uefi::Dir) -> u64 {
    let read = |path: &str| root.read(efi, path, PAGE, 0).ok();
    let from_log = read(LOG).and_then(|(_, b, n)| log_id(&b[..n]));
    let from_pending = read(PENDING).and_then(|(_, b, n)| parse_pending(&b[..n]).map(|p| p.2));
    from_log.unwrap_or(0).max(from_pending.unwrap_or(0))
}

/// Метка запуска из первой строки `LOG.TXT` (`id=0x…`).
fn log_id(log: &[u8]) -> Option<u64> {
    let first = log.split(|&c| c == b'\n').next()?;
    let text = core::str::from_utf8(first).ok()?;
    parse_hex(text.split_ascii_whitespace().find_map(|w| w.strip_prefix("id="))?)
}

/// `PENDING.TXT`: адрес буфера, его размер и метка запуска.
fn parse_pending(file: &[u8]) -> Option<(u64, usize, u64)> {
    let text = core::str::from_utf8(file).ok()?;
    let mut words = text.split_ascii_whitespace();
    let addr = parse_hex(words.next()?)?;
    let size = usize::try_from(parse_hex(words.next()?)?).ok()?;
    let id = parse_hex(words.next()?)?;
    (size > memlog::HEADER && size <= LOG_SIZE).then_some((addr, size, id))
}

/// Прошлый запуск оставил `PENDING.TXT`. Его журнал ещё не сохранён — сохранить в `LOG.TXT`
/// и выключить машину (ядро второй раз не запускается). Иначе — убрать `PENDING.TXT`; ответ —
/// можно ли снова вести журнал (`false` — том не даёт убрать файл: ядро пойдёт без журнала и
/// без перезагрузки, а не будет каждый раз сохранять одно и то же). `Err` — машина не
/// выключилась: вернуться в прошивку.
fn settle_pending(efi: &Efi, root: &uefi::Dir) -> Result<bool, Status> {
    let file = root.read(efi, PENDING, PAGE, 0).ok();
    let Some((addr, size, id)) = file.as_ref().and_then(|(_, b, n)| parse_pending(&b[..*n]))
    else {
        // Испорчен: `LOG.TXT` (может быть, сохранённый) не трогаем.
        efi.print("aid-boot: \\AID\\PENDING.TXT is unreadable - removing it\n");
        return Ok(root.delete(PENDING).is_ok());
    };
    // Старый буфер — занять сразу, до любых своих выделений (чтение `LOG.TXT` в том числе):
    // прошивка выделяет сверху вниз и могла бы положить файл на него.
    let old = efi.claim_old(addr, size);
    let saved = root
        .read(efi, LOG, PAGE, 0)
        .is_ok_and(|(_, b, n)| log_id(&b[..n]) == Some(id));
    if saved {
        return Ok(root.delete(PENDING).is_ok());
    }
    let mut head = Line::new();
    head.text("aid-boot: id=").hex(id).text(" ");
    let mut data: &[u8] = &[];
    // Ядро перезагрузилось по просьбе программы (`POWER`): сохранив журнал, загрузиться снова.
    let mut reboot = false;
    let room = (size - memlog::HEADER) as u32;
    match old.as_ref().map(|o| o.bytes()) {
        Some(bytes) => match memlog::parse(&bytes[..memlog::HEADER], room) {
            Some(f) => {
                data = &bytes[memlog::HEADER..memlog::HEADER + f.len as usize];
                let sum_ok = memlog::sum(memlog::SUM_INIT, data) == f.sum;
                reboot = f.state == memlog::STATE_REBOOT;
                head.text("kernel log of the previous boot: state=")
                    .text(match f.state {
                        memlog::STATE_DONE => "done",
                        memlog::STATE_PANIC => "panic",
                        memlog::STATE_REBOOT => "reboot",
                        _ => "running (hang or reset before the end)",
                    })
                    .text(", bytes=")
                    .dec(u64::from(f.len))
                    .text(", checksum=")
                    .text(if sum_ok {
                        "ok"
                    } else {
                        "MISMATCH (part of it may be overwritten)"
                    })
                    .text(if f.flags & memlog::FLAG_TRUNCATED != 0 {
                        ", truncated"
                    } else {
                        ""
                    })
                    .text(", region ")
                    .hex(addr)
                    .text("\n\n");
            }
            None => {
                head.text("no kernel log at ")
                    .hex(addr)
                    .text(": RAM did not survive the reset, or the kernel never started\n");
            }
        },
        None => {
            head.text("kernel log region ")
                .hex(addr)
                .text(" is in use by the firmware after the reset - not read\n");
        }
    }
    if root.write(LOG, &[head.bytes(), data]).is_err() {
        efi.print("aid-boot: could not write \\AID\\LOG.TXT - booting without the kernel log\n");
        let _ = root.delete(PENDING);
        return Ok(false);
    }
    // Не удалился — не страшно: метка в `LOG.TXT` скажет следующему запуску, что сохранено.
    let _ = root.delete(PENDING);
    if reboot {
        efi.print("aid-boot: kernel log saved to \\AID\\LOG.TXT; rebooting as requested\n");
        return Ok(true);
    }
    efi.print("aid-boot: kernel log saved to \\AID\\LOG.TXT; powering off\n");
    efi.stall(3_000_000);
    let status = efi.shutdown();
    efi.print("aid-boot: the firmware did not power off - returning to it\n");
    Err(status)
}

/// Строка до 512 байт без выделения памяти: текст и числа.
struct Line {
    buf: [u8; 512],
    len: usize,
}

impl Line {
    fn new() -> Line {
        Line {
            buf: [0; 512],
            len: 0,
        }
    }

    fn text(&mut self, s: &str) -> &mut Line {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        self
    }

    fn hex(&mut self, v: u64) -> &mut Line {
        self.text("0x");
        let digits = b"0123456789abcdef";
        let mut started = false;
        for shift in (0..16).rev() {
            let d = ((v >> (shift * 4)) & 0xf) as usize;
            if d != 0 || started || shift == 0 {
                started = true;
                let c = [digits[d]];
                self.text(core::str::from_utf8(&c).unwrap_or("?"));
            }
        }
        self
    }

    fn dec(&mut self, mut v: u64) -> &mut Line {
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.text(core::str::from_utf8(&tmp[i..]).unwrap_or("?"))
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Таблицы ACPI прошивки — в `\\AID\\ACPI.BIN` (подряд, каждая со своим заголовком).
fn save_acpi(efi: &Efi, root: &uefi::Dir) {
    let Some(all) = efi
        .config_table(&uefi::ACPI_20_TABLE)
        .and_then(|rsdp| acpi::raw_tables(&Efi::phys, rsdp))
    else {
        return;
    };
    let mut parts: [&[u8]; 64] = [&[]; 64];
    let mut n = 0;
    let mut lost = 0u64;
    for t in all {
        match parts.get_mut(n) {
            Some(slot) => {
                *slot = t;
                n += 1;
            }
            None => lost += 1,
        }
    }
    if lost != 0 {
        let mut line = Line::new();
        line.text("aid-boot: ACPI.BIN: ").dec(lost).text(" tables did not fit\n");
        efi.print(core::str::from_utf8(line.bytes()).unwrap_or(""));
    }
    if root.write(BOARD_ACPI, &parts[..n]).is_err() {
        efi.print("aid-boot: cannot write \\AID\\ACPI.BIN\n");
    }
}

/// Прошивка в режиме ACPI: дерево для ядра из таблиц ACPI (ADR 044).
fn dt_from_acpi(efi: &Efi, cmdline: &str) -> Option<&'static [u8]> {
    let rsdp = efi.config_table(&uefi::ACPI_20_TABLE)?;
    let mut tables = match acpi::parse(&Efi::phys, rsdp) {
        Ok(t) => t,
        Err(why) => {
            efi.print("aid-boot: ACPI tables unusable: ");
            efi.print(why);
            efi.print("\n");
            return None;
        }
    };
    match cmdline.split_ascii_whitespace().find_map(|t| t.strip_prefix("aid.uart=")) {
        Some("off") => tables.clear_uart(),
        Some(v) => match parse_hex(v).filter(|&b| b != 0) {
            Some(base) => tables.set_uart(base),
            None => efi.print("aid-boot: aid.uart= wants 0x<address> or off - ignored\n"),
        },
        None => {}
    }
    if let Some(gsiv) = cmdline
        .split_ascii_whitespace()
        .find_map(|t| t.strip_prefix("aid.uart_irq="))
        .and_then(|v| parse_hex(v).or_else(|| v.parse().ok()))
        .and_then(|v| u32::try_from(v).ok())
    {
        tables.set_uart_irq(gsiv);
    }
    let mut line = Line::new();
    match tables.uart() {
        Some((base, from)) => line
            .text("aid-boot: kernel console: PL011 at ")
            .hex(base)
            .text(" (from ")
            .text(from)
            .text("; override with aid.uart=0x... in \\AID\\CMDLINE.TXT), ")
            .text(match tables.uart_irq() {
                Some(_) => "interrupt GSIV ",
                None => "no interrupt - shell input needs aid.uart_irq=<GSIV>\n",
            }),
        None => line.text(
            "aid-boot: ACPI has no SPCR/DBG2 console - the kernel log goes to memory only (aid.uart=0x... in \\AID\\CMDLINE.TXT sets one)\n",
        ),
    };
    if let (Some(_), Some(irq)) = (tables.uart(), tables.uart_irq()) {
        line.dec(u64::from(irq)).text("\n");
    }
    efi.print(core::str::from_utf8(line.bytes()).unwrap_or(""));
    let (_, buf) = efi.allocate(DT_ROOM, PAGE).ok()?;
    let len = match tables.build_dt(buf) {
        Ok(len) => len,
        Err(why) => {
            efi.print("aid-boot: device tree from ACPI failed: ");
            efi.print(why);
            efi.print("\n");
            return None;
        }
    };
    efi.print("aid-boot: the firmware gave no device tree - built one from ACPI tables\n");
    Some(&buf[..len])
}

/// Блоб FDT из файла: магия и длина из заголовка (не больше файла и 16 МиБ).
fn fdt_blob(file: &'static [u8]) -> Option<&'static [u8]> {
    if file.len() < 40 || file[..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return None;
    }
    let total = u32::from_be_bytes([file[4], file[5], file[6], file[7]]) as usize;
    (40..=(16 << 20).min(file.len()))
        .contains(&total)
        .then(|| &file[..total])
}

/// `0x…` → число.
fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

/// Длина образа в памяти из заголовка arm64 Image (`image_size`, с .bss); 0 — длина файла.
fn arm64_image_size(image: &[u8]) -> Option<usize> {
    if image.len() < 64 || &image[0x38..0x3c] != b"ARM\x64" {
        return None;
    }
    match u64_at(image, 0x10) {
        0 => Some(image.len()),
        n => usize::try_from(n).ok(),
    }
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Вид памяти UEFI → вид BootInfo.
fn kind(efi_type: u32) -> MemKind {
    match efi_type {
        // LoaderCode/Data, BootServicesCode/Data, Conventional.
        1..=4 | 7 => MemKind::Usable,
        // RuntimeServicesCode/Data, PalCode.
        5 | 6 | 13 => MemKind::Firmware,
        9 => MemKind::AcpiReclaim,
        10 => MemKind::AcpiNvs,
        _ => MemKind::Reserved,
    }
}

/// Записи карты памяти UEFI: тип — u32 в начале, база — со смещения 8, страниц — с 24.
fn regions(map: &[u8], stride: usize) -> impl Iterator<Item = MemRegion> + '_ {
    map.chunks_exact(stride).map(|d| MemRegion {
        base: u64_at(d, 8),
        size: u64_at(d, 24).saturating_mul(PAGE as u64),
        kind: kind(u32::from_le_bytes([d[0], d[1], d[2], d[3]])),
    })
}

/// Упорядочить записи по адресу на месте (выделять память уже нельзя); `false` — шаг
/// записи длиннее временного буфера.
fn sort_descriptors(map: &mut [u8], stride: usize) -> bool {
    const MAX: usize = 128;
    if stride > MAX {
        return false;
    }
    let n = map.len() / stride;
    let mut tmp = [0u8; MAX];
    for i in 1..n {
        let mut j = i;
        while j > 0 && u64_at(&map[(j - 1) * stride..], 8) > u64_at(&map[j * stride..], 8) {
            tmp[..stride].copy_from_slice(&map[j * stride..(j + 1) * stride]);
            map.copy_within((j - 1) * stride..j * stride, j * stride);
            map[(j - 1) * stride..j * stride].copy_from_slice(&tmp[..stride]);
            j -= 1;
        }
    }
    true
}

/// Слить смежные области одного вида.
struct Merge<I: Iterator<Item = MemRegion>> {
    inner: core::iter::Peekable<I>,
}

impl<I: Iterator<Item = MemRegion>> Merge<I> {
    fn new(inner: I) -> Self {
        Merge {
            inner: inner.peekable(),
        }
    }
}

impl<I: Iterator<Item = MemRegion>> Iterator for Merge<I> {
    type Item = MemRegion;

    fn next(&mut self) -> Option<MemRegion> {
        let mut cur = self.inner.next()?;
        while let Some(next) = self.inner.peek() {
            if next.kind != cur.kind || cur.base.checked_add(cur.size) != Some(next.base) {
                break;
            }
            cur.size = cur.size.saturating_add(next.size);
            self.inner.next();
        }
        Some(cur)
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    uefi::halt()
}
