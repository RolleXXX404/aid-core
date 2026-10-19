//! aid-boot — загрузчик UEFI (разделы 5.1, 5.3). С тома, откуда загружен он сам, читает
//! образ ядра `\AID\AID.IMG`, загрузочный пакет `\AID\BOOT.PKG` и необязательные параметры
//! `\AID\CMDLINE.TXT`; берёт у прошивки DTB (и адрес ACPI RSDP, если есть) и случайное зерно;
//! собирает блок BootInfo с картой памяти UEFI, выходит из Boot Services, очищает переданное
//! из кэшей, выключает MMU и переходит в ядро по протоколу arm64 Image (в `x0` — BootInfo).
//!
//! Сообщения — ASCII: консоль прошивки (в том числе последовательная) кириллицу показывает
//! не всегда. После выхода из Boot Services сообщить некуда — до него проверяется всё.
#![no_std]
#![no_main]

mod uefi;

use aid_bootinfo::{Builder, FLAG_UEFI, HEADER, MemKind, MemRegion, REGION};
use uefi::{Efi, Handle, LOAD_ERROR, NOT_FOUND, PAGE, Status, SystemTable};

const KERNEL: &str = "\\AID\\AID.IMG";
const BUNDLE: &str = "\\AID\\BOOT.PKG";
const CMDLINE: &str = "\\AID\\CMDLINE.TXT";
/// Образ ядра — с границы 2 МиБ (протокол arm64 Image).
const KERNEL_ALIGN: usize = 2 << 20;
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
            efi.print("aid-boot: boot failed, returning to firmware\n");
            status
        }
    }
}

/// Всё прочитано и собрано: остаётся карта памяти, выход из Boot Services и переход.
struct Ready {
    kernel: (u64, usize),
    bundle: (u64, usize),
    block: u64,
    builder: Builder<'static>,
    map: &'static mut [u8],
}

fn prepare(efi: &Efi) -> Result<Ready, Status> {
    efi.disable_watchdog();
    let root = efi.boot_volume()?;
    let (mut kbase, mut kbuf, klen) = root.read(efi, KERNEL, KERNEL_ALIGN, 0)?;
    let image_size = arm64_image_size(&kbuf[..klen]).ok_or(LOAD_ERROR)?;
    if image_size > kbuf.len() {
        // .bss ядра — за концом файла: участок нужен на весь образ. Первый участок остаётся
        // памятью загрузчика — после выхода из Boot Services она свободна.
        (kbase, kbuf, _) = root.read(efi, KERNEL, KERNEL_ALIGN, image_size)?;
    }
    let (pbase, _, plen) = root.read(efi, BUNDLE, PAGE, 0)?;
    let cmd = root.read(efi, CMDLINE, PAGE, 0).ok();
    let cmdline = cmd
        .as_ref()
        .and_then(|(_, b, n)| core::str::from_utf8(&b[..*n]).ok())
        .map_or("", str::trim);
    let Some(dtb) = efi.dtb() else {
        efi.print("aid-boot: no device tree from firmware (ACPI-only boot is not supported yet)\n");
        return Err(NOT_FOUND);
    };
    let len = HEADER + dtb.len() + cmdline.len() + 16 + MAP_ROOM * REGION;
    let (bbase, block) = efi.allocate(len, PAGE)?;
    let mut b = Builder::new(block, bbase).map_err(|_| LOAD_ERROR)?;
    b.set_dtb(dtb).map_err(|_| LOAD_ERROR)?;
    b.set_cmdline(cmdline).map_err(|_| LOAD_ERROR)?;
    b.set_bundle(pbase, plen as u64);
    if let Some(rsdp) = efi.config_table(&uefi::ACPI_20_TABLE) {
        b.set_acpi_rsdp(rsdp);
    }
    let mut seed = [0u8; 32];
    if efi.random(&mut seed) {
        b.set_rng_seed(&seed);
    }
    b.set_flags(FLAG_UEFI);
    b.set_entry_el(uefi::current_el());
    let (_, map) = efi.allocate(efi.memory_map_size() + MAP_SLACK, PAGE)?;
    efi.print("aid-boot: kernel, boot package and device tree loaded; starting the kernel\n");
    Ok(Ready {
        kernel: (kbase, kbuf.len()),
        bundle: (pbase, plen),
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
        // SAFETY: Boot Services закрыты, образ ядра, BootInfo и пакет очищены из кэшей, код
        // загрузчика — в тождественной карте UEFI.
        unsafe { uefi::enter(kernel.0, block) }
    }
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
