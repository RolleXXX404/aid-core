// SPDX-License-Identifier: Apache-2.0
//! Сверка PCI перед передачей управления. Для чтения допускается
//! только функция, которую EFI_PCI_IO назвал при этой загрузке.
//! Здесь нет записи конфигурации, сканирования слотов или назначения BAR.
#![forbid(unsafe_code)]
use super::{Io, Platform, Window, ecam_conflict, kprintln};
use aid_bootinfo::board::{Function, Inventory};

fn address(p: &Platform, io: &Io, f: Function) -> Result<u64, &'static str> {
    let mut matched = io
        .pci_hosts()
        .iter()
        .enumerate()
        .filter(|(_, h)| f.segment == h.segment && (h.bus_start..=h.bus_end).contains(&f.bus));
    let (n, host) = matched.next().ok_or("no-route")?;
    if matched.next().is_some() {
        return Err("ambiguous");
    }
    if ecam_conflict(p, io, n, host) {
        return Err("overlap");
    }
    f.ecam(host.segment, host.bus_start, host.bus_end, host.ecam)
        .ok_or("range")
}

pub(super) fn compare(p: &Platform, io: &Io, inventory: Option<Inventory<'_>>) {
    let Some(list) = inventory else {
        kprintln!("@aid:pci-observe state=unavailable listed=0 matched=0 skipped=0 different=0");
        return;
    };
    let (mut matched, mut skipped, mut different) = (0, 0, 0);
    let tag = list.tag();
    let listed = list.functions().len();
    for (i, f) in list.functions().enumerate() {
        let pa = match address(p, io, f) {
            Ok(pa) => pa,
            Err(why) => {
                kprintln!("@aid:pci-compare index={i} state=skipped reason={why}");
                skipped += 1;
                continue;
            }
        };
        let Some(config) = Window::map(pa, 16) else {
            kprintln!("@aid:pci-compare index={i} state=skipped reason=map");
            skipped += 1;
            continue;
        };
        // Отметка до доступа нужна и при ошибке шины.
        kprintln!(
            "@aid:pci-read index={i} bdf={:04x}:{:02x}:{:02x}.{} addr={pa:#x}",
            f.segment,
            f.bus,
            f.device,
            f.function
        );
        let ids = config.read32(0);
        // Если адрес не подтвердился, дальше эту функцию не читаем.
        if ids != f.ids() {
            different += 1;
            kprintln!(
                "@aid:pci-compare index={i} state=different ids={ids:#x} expected={:#x}",
                f.ids()
            );
            continue;
        }
        let class = config.read32(8);
        let header = (config.read32(12) >> 16) as u8;
        let command = config.read32(4) as u16;
        // ExitBootServices может изменить Command. Сравниваем только
        // неизменные поля идентификации. Обе команды оставляем в журнале.
        let state = if class == f.class_revision && header == f.header {
            matched += 1;
            "matched"
        } else {
            different += 1;
            "different"
        };
        kprintln!(
            "@aid:pci-compare index={i} state={state} ids={ids:#x} class={class:#x} header={header:#x} command={command:#x} efi_command={:#x}",
            f.command
        );
    }
    let state = if different != 0 {
        "different"
    } else if listed == 0 {
        "empty"
    } else if skipped != 0 {
        "partial"
    } else {
        "matched"
    };
    kprintln!(
        "@aid:pci-observe state={state} tag={tag:#x} listed={listed} matched={matched} skipped={skipped} different={different}"
    );
}
