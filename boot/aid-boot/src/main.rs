// SPDX-License-Identifier: Apache-2.0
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
use aid_bootinfo::memlog::{self, RamTest, parse_hex};
use aid_bootinfo::{Builder, FLAG_UEFI, HEADER, MemKind, MemRegion, REGION, board, early};
use uefi::{Efi, Handle, LOAD_ERROR, NOT_FOUND, PAGE, Status, SystemTable};

const KERNEL: &str = "\\AID\\AID.IMG";
const BUNDLE: &str = "\\AID\\BOOT.PKG";
const CMDLINE: &str = "\\AID\\CMDLINE.TXT";
/// Журнал на томе загрузки (`aid.log=esp`).
const LOG_FLAG: &str = "aid.log=esp";
const PENDING: &str = "\\AID\\PENDING.TXT";
const LOG: &str = "\\AID\\LOG.TXT";
/// Работа кончилась (журнал сохранён) или загрузка отказала: пока файл есть, загрузчик ядро не
/// запускает, а стоит с сообщением. Прошивка CIX P1 на выключение и на возврат в неё
/// перезагружает машину — без этого отказ или ранний сброс ядра шли бы по кругу (на плате ОЗУ
/// при сбросе обнуляется, журнал прошлого запуска пропадает, и ядро запускалось бы снова).
const STOP: &str = "\\AID\\STOP.TXT";
const STOP_TEXT: &[u8] = b"AID: the previous run is over - its report is \\AID\\LOG.TXT. While this file exists aid-boot does not start the kernel again (the firmware may reboot instead of powering off). Delete it to boot again.\n";
const BOARD_DTB: &str = "\\AID\\BOARD.DTB";
/// Таблицы ACPI прошивки подряд (XSDT и всё, на что она ссылается) — разбор на хосте.
const BOARD_ACPI: &str = "\\AID\\ACPI.BIN";
const PLATFORM: &str = "\\AID\\PLATFORM.BIN";
/// DT платы с тома — если прошивка своего не дала (режим ACPI): например, DTB из образа ОС
/// производителя платы.
const DT_FILE: &str = "\\AID\\DT.DTB";
/// Дерево из таблиц ACPI, включая cpu-map на 256 ЦП-ядер, SRAT и устройства.
const DT_ROOM: usize = 128 << 10;
/// Сколько показывать сообщение об отказе, прежде чем выключить машину.
const FAIL_PAUSE_US: usize = 30_000_000;
/// Буфер журнала ядра вместе с заголовком.
const LOG_SIZE: usize = 1 << 20;
/// Вид памяти буфера журнала — из диапазона загрузчиков ОС (0x8000_0000 и выше): в карте
/// памяти для ядра он «резерв».
const LOG_MEMTYPE: u32 = 0x8000_4149;
/// Границы буфера журнала — кратны наибольшей грануле страниц: соседние участки ядро не урежет.
const LOG_ALIGN: usize = 64 << 10;
/// Буфер журнала — ниже первой из границ, где нашлось место. У вершины ОЗУ (там его клала
/// прошивка по умолчанию) на Orange Pi 6 Plus журнал перезагрузку не пережил: эту память
/// прошивка, вероятно, занимает при загрузке сама.
const LOG_BELOW: [u64; 3] = [0xc000_0000, 0x1_0000_0000, u64::MAX];
/// Проверочные участки сохранности ОЗУ (узор запуска; при следующем запуске — отчёт в
/// `LOG.TXT`): по одному ниже каждой границы; последний — где угодно, у вершины ОЗУ.
const PROBE_BELOW: [u64; 5] = [0x1_0000_0000, 0x2_0000_0000, 0x4_0000_0000, 0x6_0000_0000, u64::MAX];
const PROBE_SIZE: usize = 64 << 10;
/// Карта памяти UEFI текстом (режим журнала): где ОЗУ и что держит прошивка — перед ядром и
/// после сброса (участки прошлого запуска уже заняты загрузчиком).
const MEMMAP: &str = "\\AID\\MEMMAP.TXT";
const MEMMAP2: &str = "\\AID\\MEMMAP2.TXT";
/// Проверка ОЗУ без ядра (ADR 048): `RAMTEST.TXT` — пояснение (пишется в начале цепочки),
/// у каждого этапа свой отчёт (`ramtest_file`), `RT-DONE.TXT` — цепочка прошла (удалить его —
/// пройти снова). Каждый файл пишется один раз: перезапись растущего файла хрупка (обрыв
/// питания посреди записи; в QEMU vvfat она портит данные при сбросе).
const RAMTEST_FLAG: &str = "aid.ramtest=1";
const RAMTEST: &str = "\\AID\\RAMTEST.TXT";
const RAMTEST_DONE: &str = "\\AID\\RT-DONE.TXT";

/// Отчёт этапа проверки ОЗУ (имена 8.3).
const fn ramtest_file(stage: RamTest) -> &'static str {
    match stage {
        RamTest::UefiWarm => "\\AID\\RT-WARM.TXT",
        RamTest::Reset2 => "\\AID\\RT-RST2.TXT",
        RamTest::PsciReset => "\\AID\\RT-PSCI.TXT",
        RamTest::UefiCold => "\\AID\\RT-COLD.TXT",
    }
}
/// Функции PSCI для проверки ОЗУ из загрузчика.
const PSCI_FEATURES: u32 = 0x8400_000a;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
const PSCI_SYSTEM_RESET2: u32 = 0xc400_0012;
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
            // запускает загрузчик — отказ по кругу. Сообщение — прочесть, машину — выключить;
            // `STOP.TXT` остановит следующий запуск, если прошивка вместо выключения перезагрузит.
            if let Ok(root) = efi.boot_volume() {
                let _ = root.write(STOP, &[STOP_TEXT]);
            }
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
    /// Такты одного этапа SBSA, только по явной просьбе на Sky1.
    early_ticks: Option<u64>,
    kernel: (u64, usize),
    bundle: (u64, usize),
    /// Буфер журнала и проверочные участки (если они есть) — очистить из кэшей вместе с
    /// остальным: узор и заголовок должны лечь в ОЗУ до перехода в ядро.
    memlog: Option<LogSetup>,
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
    if root.exists(STOP) {
        stop_here(efi);
    }
    // Параметры и `PENDING.TXT` — без выделения памяти: участки прошлого запуска ещё не заняты.
    let mut cmd = [0u8; 4096];
    let cmd_len = root.read_small(CMDLINE, &mut cmd).unwrap_or(0);
    let cmdline = core::str::from_utf8(&cmd[..cmd_len]).map_or("", str::trim);
    let flag = |f: &str| cmdline.split_ascii_whitespace().any(|t| t == f);
    let mut log_mode = flag(LOG_FLAG);
    let ramtest_flag = flag(RAMTEST_FLAG);
    let mut ramtest = None;
    if (log_mode || ramtest_flag) && root.exists(PENDING) {
        match settle_pending(efi, &root)? {
            Settled::Log(ok) => log_mode = ok,
            Settled::RamTest(done) => match done.next().filter(|_| ramtest_flag) {
                Some(next) => ramtest = Some(next),
                None => ramtest_finish(efi, &root),
            },
        }
    } else if ramtest_flag && !ramtest_done(&root) {
        ramtest_write(
            efi,
            RAMTEST,
            &root,
            b"aid-boot: RAM test without the kernel (aid.ramtest=1): each stage writes the pattern and resets the machine its own way, the next boot reports what survived - RT-WARM.TXT (UEFI warm reset), RT-RST2.TXT (PSCI SYSTEM_RESET2), RT-PSCI.TXT (PSCI SYSTEM_RESET), RT-COLD.TXT (UEFI cold reset); RT-DONE.TXT - finished\n",
        );
        ramtest = Some(RamTest::FIRST);
    }
    let mut snapshot = if log_mode {
        // До выбора DT: таблицы нужнее всего как раз тогда, когда мост из них не сложился.
        save_acpi(efi, &root)
    } else {
        None
    };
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
    let complete = snapshot.as_mut().is_some_and(|s| efi.record_pci(s));
    let observe = flag(board::OBSERVE) && complete && firmware_dt.is_none() && !file_dt;
    let mut sky1_watchdog = false;
    let selected = firmware_dt
        .or(from_file)
        .or_else(|| dt_from_acpi(efi, cmdline, snapshot.as_mut(), &mut sky1_watchdog, observe));
    if let Some(mut out) = snapshot {
        if let Some(dt) = selected {
            out.bind_tree(dt, firmware_dt.is_none() && !file_dt);
        }
        if root.write(PLATFORM, &[out.finish(complete)]).is_err() {
            efi.print("aid-boot: cannot write \\AID\\PLATFORM.BIN\n");
        }
    }
    let Some(dtb) = selected else {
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
    // Проверка ОЗУ без ядра — после выбора DT (метод PSCI): сбрасывает машину сама; вернулась —
    // цепочка кончилась, загрузка идёт дальше как обычно.
    if let Some(stage) = ramtest {
        run_ramtest(efi, &root, dtb, stage);
    }
    let memlog = if log_mode {
        start_log(efi, &root, dtb)
    } else {
        None
    };
    // PENDING.TXT прерывает повтор загрузки после сброса. Без него
    // аппаратный сторож мог бы создать бесконечный цикл перезагрузок.
    let early_ticks = if sky1_watchdog && memlog.is_some() {
        early::ticks(cmdline, uefi::counter_freq())
    } else {
        None
    };
    if early_ticks.is_some() {
        efi.print("aid-boot: Sky1 SBSA watchdog requested for early boot\n");
    } else if cmdline
        .split_ascii_whitespace()
        .any(|t| t.starts_with("aid.sbsa=") && t != "aid.sbsa=off")
    {
        efi.print("aid-boot: early watchdog unavailable or interval invalid, skipping\n");
    }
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
    b.set_flags(
        FLAG_UEFI
            | if observe {
                aid_bootinfo::FLAG_PCI_CAPTURE
            } else {
                0
            },
    );
    b.set_entry_el(uefi::current_el());
    if let Some(log) = &memlog {
        b.set_log(log.addr, LOG_SIZE as u64);
    }
    let (_, map) = efi.allocate(efi.memory_map_size() + MAP_SLACK, PAGE)?;
    efi.print("aid-boot: kernel, boot package and device tree loaded; starting the kernel\n");
    Ok(Ready {
        early_ticks,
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
            early_ticks,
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
        let mut ticks = 0;
        let exited = efi.exit(map, |m, stride| {
            ok = stride >= 40
                && sort_descriptors(m, stride)
                && builder.set_regions(Merge::new(regions(m, stride))).is_ok();
            ticks = early_ticks
                .filter(|_| ok && early::separate(regions(m, stride)))
                .unwrap_or(0);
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
        if let Some(log) = &memlog {
            // Весь буфер, а не только заголовок: заполнен он через кэш, и грязные строки,
            // вытесненные позже, легли бы поверх того, что ядро пишет мимо кэша.
            log.flush();
        }
        if let Some((addr, len)) = screen {
            uefi::flush_range(addr, len);
        }
        // SAFETY: Boot Services закрыты, образ ядра, BootInfo и пакет очищены из кэшей, код
        // загрузчика — в тождественной карте UEFI.
        unsafe { uefi::enter(kernel.0, block, ticks) }
    }
}

/// Буфер журнала ядра и проверочные участки сохранности ОЗУ.
struct LogSetup {
    addr: u64,
    probes: [(u64, usize); PROBE_BELOW.len()],
    nprobes: usize,
}

impl LogSetup {
    /// Очистить буфер и участки из кэшей: узор и заголовок записаны через кэш и должны лечь в
    /// ОЗУ до перехода в ядро или до сброса.
    fn flush(&self) {
        uefi::flush_range(self.addr, LOG_SIZE);
        for &(addr, len) in &self.probes[..self.nprobes] {
            uefi::flush_range(addr, len);
        }
    }
}

/// Буфер (заголовок журнала, за ним узор) и проверочные участки с узором запуска — ниже
/// своих границ, по 64 КиБ; адреса — в `PENDING.TXT` (со строкой `ramtest <этап>`, если это
/// проверка без ядра). `None` — места или записи на том нет (сказано на экране).
fn arm_regions(efi: &Efi, root: &uefi::Dir, ramtest: Option<RamTest>) -> Option<LogSetup> {
    let Some((addr, buf)) = LOG_BELOW
        .iter()
        .find_map(|&below| efi.allocate_aligned(LOG_SIZE, LOG_ALIGN, LOG_MEMTYPE, below).ok())
    else {
        efi.print("aid-boot: no room for the kernel log buffer\n");
        return None;
    };
    // Метка запуска — следующая за последней известной (`LOG.TXT`, `PENDING.TXT`,
    // `RAMTEST.TXT`): метки не повторяются, даже если буфер снова лёг по тому же адресу, —
    // иначе новый журнал сочли бы уже сохранённым, а старый узор — уцелевшим.
    let id = last_id(efi, root).wrapping_add(1).max(1);
    buf[..memlog::HEADER].copy_from_slice(&memlog::header((LOG_SIZE - memlog::HEADER) as u32));
    memlog::fill_pattern(&mut buf[memlog::HEADER..], addr + memlog::HEADER as u64, id);
    let mut log = LogSetup {
        addr,
        probes: [(0, 0); PROBE_BELOW.len()],
        nprobes: 0,
    };
    let Some(mut text) = Text::alloc(efi, 256 + 64 * PROBE_BELOW.len()) else {
        efi.print("aid-boot: no memory for \\AID\\PENDING.TXT\n");
        return None;
    };
    text.hex(addr)
        .text(" ")
        .hex(LOG_SIZE as u64)
        .text(" ")
        .hex(id)
        .text("\n");
    for &below in &PROBE_BELOW {
        // Как у буфера: границы кратны 64 КиБ (ядро не урежет соседей при грануле 16/64 КиБ),
        // и место находится тем же выделением по адресу, что займёт участок при следующем запуске.
        if let Ok((at, probe)) = efi.allocate_aligned(PROBE_SIZE, LOG_ALIGN, LOG_MEMTYPE, below) {
            memlog::fill_pattern(probe, at, id);
            log.probes[log.nprobes] = (at, PROBE_SIZE);
            log.nprobes += 1;
            text.text("probe ").hex(at).text(" ").hex(PROBE_SIZE as u64).text("\n");
        }
    }
    if let Some(stage) = ramtest {
        text.text("ramtest ").text(stage.name()).text("\n");
    }
    // Записанное — перечитать: журнал включается, только если `PENDING.TXT` точно на томе
    // (иначе ядро перезагрузится, а сохранять будет нечего).
    let written = root.write(PENDING, &[text.bytes()]).is_ok()
        && root
            .read(efi, PENDING, PAGE, 0)
            .is_ok_and(|(_, b, n)| b[..n] == *text.bytes());
    if !written {
        let _ = root.delete(PENDING);
        efi.print("aid-boot: cannot write \\AID\\PENDING.TXT\n");
        return None;
    }
    Some(log)
}

/// Журнал на томе загрузки: копия DT платы, буфер и проверочные участки (`arm_regions`),
/// карта памяти уже с ними. `None` — ядро запустится без журнала (и выключит машину, как
/// обычно, а не перезагрузит её).
fn start_log(efi: &Efi, root: &uefi::Dir, dtb: &[u8]) -> Option<LogSetup> {
    if root.write(BOARD_DTB, &[dtb]).is_err() {
        efi.print("aid-boot: cannot write \\AID\\BOARD.DTB\n");
    }
    let Some(log) = arm_regions(efi, root, None) else {
        efi.print("aid-boot: kernel log disabled\n");
        return None;
    };
    save_memmap(efi, root, MEMMAP, "before the kernel; the log buffer and probes are type 0x80004149");
    let mut line = Line::new();
    line.text("aid-boot: kernel log goes to RAM at ")
        .hex(log.addr)
        .text("; after a warm reset it is saved to \\AID\\LOG.TXT\n");
    efi.print(core::str::from_utf8(line.bytes()).unwrap_or(""));
    Some(log)
}

/// Карта памяти UEFI в файл `path`: вид (hex), начало, страниц, атрибуты — по строке.
fn save_memmap(efi: &Efi, root: &uefi::Dir, path: &str, title: &str) {
    let Some((map, stride)) = efi.memory_map() else {
        return;
    };
    let Some(mut text) = Text::alloc(efi, (map.len() / stride + 2) * 80) else {
        return;
    };
    text.text("type base pages attr (UEFI memory map ").text(title).text(")\n");
    for d in map.chunks_exact(stride) {
        let word = |off: usize| u64::from_le_bytes(d[off..off + 8].try_into().unwrap_or([0; 8]));
        let kind = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        text.hex(u64::from(kind))
            .text(" ")
            .hex(word(8))
            .text(" ")
            .hex(word(24))
            .text(" ")
            .hex(word(32))
            .text("\n");
    }
    let _ = root.write(path, &[text.bytes()]);
}

/// Последняя метка запуска: из первой строки `LOG.TXT` (`id=0x…`), из `PENDING.TXT` (третье
/// слово) и из отчётов этапов проверки ОЗУ (`id=0x…`) — бо́льшая; нет ни одной — 0.
fn last_id(efi: &Efi, root: &uefi::Dir) -> u64 {
    let read = |path: &str| root.read(efi, path, PAGE, 0).ok();
    let from_log = read(LOG).and_then(|(_, b, n)| log_id(&b[..n]));
    let from_pending = read(PENDING)
        .and_then(|(_, b, n)| memlog::parse_pending(&b[..n], LOG_SIZE as u64, PROBE_SIZE as u64))
        .map(|p| p.id);
    let mut from_ramtest = 0;
    let mut stage = Some(RamTest::FIRST);
    while let Some(s) = stage {
        stage = s.next();
        let id = read(ramtest_file(s)).map_or(0, |(_, b, n)| {
            core::str::from_utf8(&b[..n]).map_or(0, |t| {
                t.split_ascii_whitespace()
                    .filter_map(|w| w.strip_prefix("id=").and_then(parse_hex))
                    .max()
                    .unwrap_or(0)
            })
        });
        from_ramtest = from_ramtest.max(id);
    }
    from_log.unwrap_or(0).max(from_pending.unwrap_or(0)).max(from_ramtest)
}

/// Метка запуска из первой строки `LOG.TXT` (`id=0x…`).
fn log_id(log: &[u8]) -> Option<u64> {
    let first = log.split(|&c| c == b'\n').next()?;
    let text = core::str::from_utf8(first).ok()?;
    parse_hex(text.split_ascii_whitespace().find_map(|w| w.strip_prefix("id="))?)
}

/// Доля `part` из `whole`, в процентах (вниз).
fn pct(part: u64, whole: u64) -> u64 {
    part.saturating_mul(100).checked_div(whole).unwrap_or(0)
}

/// Сколько узора запуска `id` уцелело в участке `at` (с байта `from`; занятом при этом
/// запуске — `ram`) и что лежит вместо него: нули, единицы, первое несовпадение.
fn region_text(t: &mut Text, label: &str, at: u64, ram: Result<&uefi::OldRam, Status>, from: usize, id: u64) {
    t.text(label).text(" ").hex(at).text(": ");
    let bytes = match ram {
        Ok(r) => r.bytes(),
        Err(e) => {
            t.text("not claimable (status ").dec(uefi::status_code(e)).text(")");
            return;
        }
    };
    let from = from.next_multiple_of(8).min(bytes.len());
    let s = memlog::check_pattern(&bytes[from..], at + from as u64, id);
    let Some(percent) = s.percent() else {
        t.text("n/a (nothing left to check)");
        return;
    };
    t.dec(percent).text("% intact");
    if s.intact != s.words {
        t.text(" (zero words ")
            .dec(pct(s.zeros, s.words))
            .text("%, all-ones ")
            .dec(pct(s.ones, s.words))
            .text("%");
        if let Some(m) = s.first_bad {
            t.text(", first change at +")
                .hex(m.offset)
                .text(": expected ")
                .hex(m.expected)
                .text(" found ")
                .hex(m.found);
        }
        t.text(")");
    }
}

/// Сохранность ОЗУ после сброса — строка отчёта: буфер (узор — за `from`: при журнале — за
/// текстом ядра; без заголовка — весь буфер, начало могло занять ядро), каждый проверочный
/// участок и переменная MOR. Всё на месте — ОЗУ пережило сброс; у вершины нет, ниже есть —
/// вершину занимает прошивка; нигде нет — при этом сбросе ОЗУ не сохраняется (если машину
/// сбросила прошивка по просьбе, а не выключили руками или сторож).
fn retention_text(
    efi: &Efi,
    prefix: &str,
    p: &memlog::Pending,
    buffer: Result<&uefi::OldRam, Status>,
    from: usize,
    probe_ram: &[Result<uefi::OldRam, Status>],
    mor: Option<u8>,
) -> Option<Text> {
    let mut t = Text::alloc(efi, 512 + 256 * (1 + memlog::PROBES_MAX))?;
    t.text(prefix).text("id=").hex(p.id).text(" ");
    region_text(&mut t, "buffer", p.addr, buffer, from, p.id);
    for (&(at, _), ram) in p.probes().iter().zip(probe_ram) {
        region_text(&mut t, "; probe", at, ram.as_ref().map_err(|&e| e), 0, p.id);
    }
    match mor {
        Some(v) => t.text("; MOR=").hex(u64::from(v)),
        None => t.text("; MOR absent"),
    };
    t.text("\n");
    Some(t)
}

/// Чем кончился разбор `PENDING.TXT`.
enum Settled {
    /// Журнал ядра: можно ли снова вести журнал.
    Log(bool),
    /// Этап проверки ОЗУ без ядра записан в `RAMTEST.TXT`.
    RamTest(RamTest),
}

/// Прошлый запуск оставил `PENDING.TXT`. Буфер и участки — занять сразу, до любых своих
/// выделений (прошивка выделяет сверху вниз и могла бы положить наше на них); карта памяти —
/// в `MEMMAP2.TXT`. Этап `ramtest` — отчёт в `RAMTEST.TXT`. Журнал ядра, ещё не сохранённый, —
/// в `LOG.TXT`, затем выключение (ядро второй раз не запускается) или, после перезагрузки по
/// просьбе программы, загрузка снова. Иначе — убрать `PENDING.TXT`; `Log(false)` — том не даёт
/// убрать файл: ядро пойдёт без журнала и без перезагрузки, а не будет каждый раз сохранять
/// одно и то же. `Err` — машина не выключилась: вернуться в прошивку.
fn settle_pending(efi: &Efi, root: &uefi::Dir) -> Result<Settled, Status> {
    let mut file = [0u8; 2048];
    let pending = root
        .read_small(PENDING, &mut file)
        .ok()
        .and_then(|n| memlog::parse_pending(&file[..n], LOG_SIZE as u64, PROBE_SIZE as u64));
    let Some(p) = pending else {
        // Испорчен: `LOG.TXT` (может быть, сохранённый) не трогаем.
        efi.print("aid-boot: \\AID\\PENDING.TXT is unreadable - removing it\n");
        return Ok(Settled::Log(root.delete(PENDING).is_ok()));
    };
    let old = efi.claim_old(p.addr, p.size as usize);
    let mut probes: [Result<uefi::OldRam, Status>; memlog::PROBES_MAX] =
        [const { Err(NOT_FOUND) }; memlog::PROBES_MAX];
    for (slot, &(at, len)) in probes.iter_mut().zip(p.probes()) {
        *slot = efi.claim_old(at, len as usize);
    }
    let probes = &probes[..p.probes().len()];
    save_memmap(efi, root, MEMMAP2, "after the reset, the old regions claimed by aid-boot");
    let mor = efi.mor();
    if let Some(stage) = p.ramtest {
        let mut prefix = Line::new();
        prefix.text("stage ").text(stage.name()).text(": ");
        let prefix = core::str::from_utf8(prefix.bytes()).unwrap_or("stage: ");
        let report = retention_text(efi, prefix, &p, old.as_ref().map_err(|&e| e), memlog::HEADER, probes, mor);
        ramtest_write(efi, ramtest_file(stage), root, report.as_ref().map_or(b"stage: no memory for the report\n", |t| t.bytes()));
        let _ = root.delete(PENDING);
        return Ok(Settled::RamTest(stage));
    }
    let saved = root
        .read(efi, LOG, PAGE, 0)
        .is_ok_and(|(_, b, n)| log_id(&b[..n]) == Some(p.id));
    if saved {
        return Ok(Settled::Log(root.delete(PENDING).is_ok()));
    }
    let mut head = Line::new();
    head.text("aid-boot: id=").hex(p.id).text(" ");
    let mut data: &[u8] = &[];
    // Ядро перезагрузилось по просьбе программы (`POWER`): сохранив журнал, загрузиться снова.
    let mut reboot = false;
    let room = (p.size as usize - memlog::HEADER) as u32;
    match old.as_ref().map(|o| o.bytes()) {
        Ok(bytes) => match memlog::parse(&bytes[..memlog::HEADER], room) {
            Some(f) => {
                data = &bytes[memlog::HEADER..memlog::HEADER + f.len as usize];
                let sum_ok = memlog::sum(memlog::SUM_INIT, data) == f.sum;
                reboot = f.state == memlog::STATE_REBOOT;
                head.text("kernel log of the previous boot: state=")
                    .text(match f.state {
                        memlog::STATE_DONE => "done",
                        memlog::STATE_PANIC => "panic",
                        memlog::STATE_REBOOT => "reboot",
                        memlog::STATE_FAILED => "init-failed",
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
                    .hex(p.addr)
                    .text("\n");
            }
            None => {
                head.text("no kernel log at ")
                    .hex(p.addr)
                    .text(": RAM did not survive the reset, or the kernel never started (0% everywhere below is expected if the board was powered off by hand or reset by a hardware watchdog); header bytes:");
                for &b in &bytes[..32] {
                    head.text(" ").hex(u64::from(b));
                }
                head.text("\n");
            }
        },
        Err(e) => {
            head.text("kernel log region ")
                .hex(p.addr)
                .text(" is not claimable after the reset (status ")
                .dec(uefi::status_code(*e))
                .text(") - not read\n");
        }
    }
    let from = memlog::HEADER + data.len();
    let ram = retention_text(
        efi,
        "aid-boot: RAM retention after the reset (pattern of the previous boot): ",
        &p,
        old.as_ref().map_err(|&e| e),
        from,
        probes,
        mor,
    );
    let ram: &[u8] = ram.as_ref().map_or(b"\n", |t| t.bytes());
    if root.write(LOG, &[head.bytes(), ram, b"\n", data]).is_err() {
        efi.print("aid-boot: could not write \\AID\\LOG.TXT - booting without the kernel log\n");
        let _ = root.delete(PENDING);
        return Ok(Settled::Log(false));
    }
    // Не удалился — не страшно: метка в `LOG.TXT` скажет следующему запуску, что сохранено.
    let _ = root.delete(PENDING);
    if reboot {
        efi.print("aid-boot: kernel log saved to \\AID\\LOG.TXT; rebooting as requested\n");
        return Ok(Settled::Log(true));
    }
    efi.print("aid-boot: kernel log saved to \\AID\\LOG.TXT; powering off\n");
    if root.write(STOP, &[STOP_TEXT]).is_err() {
        efi.print("aid-boot: could not write \\AID\\STOP.TXT - if the firmware reboots, the kernel starts again\n");
    }
    efi.stall(3_000_000);
    let status = efi.shutdown();
    efi.print("aid-boot: the firmware did not power off - returning to it\n");
    Err(status)
}

/// Записать файл проверки ОЗУ (один раз за этап).
fn ramtest_write(efi: &Efi, path: &str, root: &uefi::Dir, text: &[u8]) {
    if root.write(path, &[text]).is_err() {
        let mut l = Line::new();
        l.text("aid-boot: cannot write ").text(path).text("\n");
        efi.print(core::str::from_utf8(l.bytes()).unwrap_or(""));
    }
}

/// Цепочка проверки ОЗУ уже прошла: есть `RT-DONE.TXT`.
fn ramtest_done(root: &uefi::Dir) -> bool {
    root.exists(RAMTEST_DONE)
}

/// Прошлый запуск кончился (`STOP.TXT`): ядро не запускать — сообщение на экране, попытка
/// выключить, а если прошивка не выключает, стоять (сторож UEFI уже выключен), а не
/// перезагружаться по кругу.
fn stop_here(efi: &Efi) -> ! {
    efi.print("aid-boot: \\AID\\STOP.TXT - the previous run is over, its report is \\AID\\LOG.TXT; the kernel is not started again. Delete \\AID\\STOP.TXT to boot again. Powering off\n");
    efi.stall(10_000_000);
    let _ = efi.shutdown();
    efi.print("aid-boot: the firmware did not power off - staying here; switch the board off by hand\n");
    loop {
        efi.stall(60_000_000);
    }
}

/// Конец цепочки проверки ОЗУ.
fn ramtest_finish(efi: &Efi, root: &uefi::Dir) {
    ramtest_write(
        efi,
        RAMTEST_DONE,
        root,
        b"done - RAM test finished; delete \\AID\\RT-DONE.TXT to run it again\n",
    );
}

/// Метод вызова PSCI из DT: `Some(true)` — HVC, `Some(false)` — SMC; узла нет — `None`.
fn psci_hvc(dtb: &[u8]) -> Option<bool> {
    let fdt = aid_fdt::Fdt::new(dtb).ok()?;
    let node = fdt
        .find_compatible("arm,psci-1.0")
        .or_else(|| fdt.find_compatible("arm,psci-0.2"))?;
    match node.property("method")?.as_str()? {
        "hvc" => Some(true),
        "smc" => Some(false),
        _ => None,
    }
}

/// Проверка ОЗУ без ядра (`aid.ramtest=1`, ADR 048): этап `first` и следующие. Этап заполняет
/// буфер и участки узором, пишет `PENDING.TXT` и сам сбрасывает машину своим способом — отчёт
/// при следующем запуске (`settle_pending`). Этап, который нельзя выполнить (нет PSCI,
/// `SYSTEM_RESET2` не объявлен) или чей сброс вернулся, отмечается и пропускается. Возврат —
/// цепочка кончилась: дальше обычная загрузка.
fn run_ramtest(efi: &Efi, root: &uefi::Dir, dtb: &[u8], first: RamTest) {
    let hvc = psci_hvc(dtb);
    let mut stage = Some(first);
    while let Some(s) = stage {
        stage = s.next();
        let note = |why: &str| {
            let mut l = Line::new();
            l.text("stage ").text(s.name()).text(": ").text(why).text("\n");
            ramtest_write(efi, ramtest_file(s), root, l.bytes());
        };
        let skip = match (s, hvc) {
            (RamTest::Reset2 | RamTest::PsciReset, None) => Some("skipped - no PSCI node in the device tree"),
            (RamTest::Reset2, Some(h)) if uefi::psci(h, PSCI_FEATURES, u64::from(PSCI_SYSTEM_RESET2)) < 0 => {
                Some("skipped - SYSTEM_RESET2 is not advertised by PSCI_FEATURES")
            }
            _ => None,
        };
        if let Some(why) = skip {
            note(why);
            continue;
        }
        let Some(regions) = arm_regions(efi, root, Some(s)) else {
            note("skipped - no room for the pattern or PENDING.TXT not written");
            continue;
        };
        regions.flush();
        let mut l = Line::new();
        l.text("aid-boot: RAM test, stage ")
            .text(s.name())
            .text(": pattern written, resetting the machine\n");
        efi.print(core::str::from_utf8(l.bytes()).unwrap_or(""));
        let mut ret = Line::new();
        match (s, hvc) {
            (RamTest::UefiWarm, _) => {
                ret.text("UEFI ResetSystem(warm) returned status ").dec(uefi::status_code(efi.reset(uefi::RESET_WARM)));
            }
            (RamTest::UefiCold, _) => {
                ret.text("UEFI ResetSystem(cold) returned status ").dec(uefi::status_code(efi.reset(uefi::RESET_COLD)));
            }
            (RamTest::Reset2, Some(h)) => {
                let code = uefi::psci(h, PSCI_SYSTEM_RESET2, 0);
                ret.text("PSCI SYSTEM_RESET2(warm) returned ").text(if code < 0 { "-" } else { "" }).dec(code.unsigned_abs());
            }
            (RamTest::PsciReset, Some(h)) => {
                let code = uefi::psci(h, PSCI_SYSTEM_RESET, 0);
                ret.text("PSCI SYSTEM_RESET returned ").text(if code < 0 { "-" } else { "" }).dec(code.unsigned_abs());
            }
            (RamTest::Reset2 | RamTest::PsciReset, None) => {}
        }
        // Вернулся — сброса не было.
        let _ = root.delete(PENDING);
        ret.text(" - no reset");
        note(core::str::from_utf8(ret.bytes()).unwrap_or("reset call returned"));
    }
    ramtest_finish(efi, root);
}

/// Текст без кучи: строки и числа в буфер фиксированной ёмкости (`Line` — 512 байт на стеке,
/// `Text` — в памяти загрузчика); лишнее отбрасывается.
struct Line<B = [u8; 512]> {
    buf: B,
    len: usize,
}

/// Текст длиннее строки (содержимое файла) — в памяти загрузчика.
type Text = Line<&'static mut [u8]>;

impl Line {
    fn new() -> Line {
        Line {
            buf: [0; 512],
            len: 0,
        }
    }
}

impl Text {
    /// Буфер на `cap` байт; `None` — прошивка памяти не дала.
    fn alloc(efi: &Efi, cap: usize) -> Option<Text> {
        let (_, buf) = efi.allocate(cap, PAGE).ok()?;
        Some(Line { buf, len: 0 })
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> Line<B> {
    fn text(&mut self, s: &str) -> &mut Self {
        for &b in s.as_bytes() {
            if let Some(slot) = self.buf.as_mut().get_mut(self.len) {
                *slot = b;
                self.len += 1;
            }
        }
        self
    }

    fn hex(&mut self, v: u64) -> &mut Self {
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

    fn dec(&mut self, mut v: u64) -> &mut Self {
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
        &self.buf.as_ref()[..self.len]
    }
}

/// Таблицы ACPI прошивки — в `\\AID\\ACPI.BIN` (подряд, каждая со своим заголовком).
fn save_acpi(efi: &Efi, root: &uefi::Dir) -> Option<board::Snapshot> {
    // Старый снимок нельзя выдавать за результат нового чтения NVS.
    if root.delete(PLATFORM).is_err() {
        efi.print("aid-boot: cannot clear old PLATFORM.BIN, skipping ACPI export\n");
        return None;
    }
    let all = efi
        .config_table(&uefi::ACPI_20_TABLE)
        .and_then(|rsdp| acpi::raw_tables(&Efi::phys, rsdp))?;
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
        return None;
    }
    (lost == 0).then(|| board::Snapshot::new(&parts[..n]))
}

/// Прошивка в режиме ACPI: дерево для ядра из таблиц ACPI (ADR 044).
fn dt_from_acpi(
    efi: &Efi,
    cmdline: &str,
    mut snapshot: Option<&mut board::Snapshot>,
    sky1_watchdog: &mut bool,
    observe: bool,
) -> Option<&'static [u8]> {
    let rsdp = efi.config_table(&uefi::ACPI_20_TABLE)?;
    let mut nvs = efi.nvs_reader();
    let mut skipped = false;
    let parsed = acpi::parse_with_nvs(&Efi::phys, rsdp, |base, len, offset| {
        let flag = nvs(base, len, offset);
        if let Some(s) = &mut snapshot {
            s.note(offset, flag);
        }
        skipped |= flag.is_none();
        flag
    });
    if skipped {
        efi.print("aid-boot: ACPI NVS unavailable, some device states are unknown\n");
    }
    let mut tables = match parsed {
        Ok(t) => t,
        Err(why) => {
            efi.print("aid-boot: ACPI tables unusable: ");
            efi.print(why);
            efi.print("\n");
            return None;
        }
    };
    *sky1_watchdog = tables.oem() == b"CIXTEKSKY1EDK2"
        && tables.watchdog() == Some(acpi::Watchdog {
            control: early::CONTROL,
            refresh: early::REFRESH,
            gsiv: 408,
            flags: 0,
        });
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
    let pci = snapshot
        .as_deref()
        .filter(|_| observe)
        .map(board::Snapshot::inventory);
    let len = match tables.build_dt_with_pci(buf, pci) {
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
