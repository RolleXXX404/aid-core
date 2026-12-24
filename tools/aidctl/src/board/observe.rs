// SPDX-License-Identifier: Apache-2.0
//! Сопоставление перечня UEFI, описанных в ACPI окон и чтений ECAM.
//! Хост разбирает только файлы, полученные адреса нужны для сравнения.
use super::{Fdt, Report, Root};
use crate::qemu::Event;
use aid_bootinfo::board::{self, Function, Inventory};
use std::io::Read;
use std::path::Path;

pub(super) fn read_log(path: &Path) -> Result<String, String> {
    const LIMIT: u64 = 4 << 20;
    let f = std::fs::File::open(path).map_err(|e| format!("не удалось открыть журнал ({e})"))?;
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Err("ожидался обычный файл журнала".into());
    }
    let mut s = String::new();
    f.take(LIMIT + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("ошибка чтения журнала ({e})"))?;
    if s.len() as u64 > LIMIT {
        return Err("журнал больше 4 МиБ".into());
    }
    Ok(s)
}

pub(super) fn inventory<'a>(
    dt: Option<&'a [u8]>,
    capture: Option<&board::Report<'_>>,
) -> Result<Option<Inventory<'a>>, String> {
    let Some(tree) = dt else {
        return Ok(None);
    };
    let f = Fdt::new(tree).map_err(|_| "неверное дерево устройств")?;
    let Some(bytes) = f
        .find_node("/chosen")
        .and_then(|n| n.property(board::PCI_PROPERTY))
    else {
        return Ok(None);
    };
    let list = Inventory::parse(bytes.value).ok_or("ошибка в перечне EFI_PCI_IO")?;
    if !f.root().is_compatible("aid,acpi")
        || !capture.is_some_and(|s| {
            s.complete()
                && s.matches_tree(tree)
                && s.built_from_acpi()
                && s.pci().eq(list.functions())
        })
    {
        return Err("перечень EFI_PCI_IO в DT не совпадает с PLATFORM.BIN".into());
    }
    Ok(Some(list))
}

fn route(roots: &[Root], f: Function) -> Option<u64> {
    let mut matching = roots.iter().filter(|h| {
        h.domain == u32::from(f.segment) && (h.first..=h.last).contains(&u32::from(f.bus))
    });
    let host = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    f.ecam(
        host.domain.try_into().ok()?,
        host.first.try_into().ok()?,
        host.last.try_into().ok()?,
        host.ecam.0,
    )
}

fn field(e: &Event, key: &str, want: impl std::fmt::Display) -> Result<(), String> {
    let expected = want.to_string();
    if e.get(key) != Some(expected.as_str()) || e.fields.iter().filter(|f| f.0 == key).count() != 1
    {
        return Err(format!("в @aid:{} ожидалось {key}={expected}", e.name));
    }
    Ok(())
}

pub(super) fn verify(
    text: &str,
    roots: &[Root],
    list: Option<Inventory<'_>>,
    strict: bool,
    r: &mut Report,
) -> Result<usize, String> {
    let mut lines = text
        .lines()
        .filter(|l| l.starts_with("@aid:pci-"))
        .filter_map(Event::parse)
        .filter(|e| matches!(e.name.as_str(), "pci-read" | "pci-compare" | "pci-observe"));
    let mut matched = 0;
    let mut skipped = 0;
    if let Some(entries) = list {
        for (index, f) in entries.functions().enumerate() {
            let first = lines.next().ok_or("обрыв журнала наблюдений PCIe")?;
            field(&first, "index", index)?;
            let address = route(roots, f);
            if first.name == "pci-compare" && first.get("state") == Some("skipped") {
                let reason = first.get("reason");
                if strict
                    || !matches!(
                        (address, reason),
                        (None, Some("no-route" | "ambiguous" | "range"))
                            | (Some(_), Some("overlap" | "map"))
                    )
                {
                    return Err(format!(
                        "нет подтверждённого чтения ECAM для записи {index}"
                    ));
                }
                skipped += 1;
                continue;
            }
            if first.name != "pci-read" {
                return Err(format!("нет адреса чтения для функции {index}"));
            }
            let pa = address.ok_or("чтение PCIe без однозначного маршрута")?;
            field(&first, "addr", format_args!("{pa:#x}"))?;
            field(
                &first,
                "bdf",
                format_args!(
                    "{:04x}:{:02x}:{:02x}.{}",
                    f.segment, f.bus, f.device, f.function
                ),
            )?;
            let result = lines.next().ok_or("нет результата чтения PCIe")?;
            if result.name != "pci-compare" {
                return Err("нарушен порядок чтений PCIe".into());
            }
            field(&result, "index", index)?;
            field(&result, "state", "matched")?;
            field(&result, "ids", format_args!("{:#x}", f.ids()))?;
            field(&result, "class", format_args!("{:#x}", f.class_revision))?;
            field(&result, "header", format_args!("{:#x}", f.header))?;
            field(&result, "efi_command", format_args!("{:#x}", f.command))?;
            let command = result
                .get("command")
                .and_then(|s| s.strip_prefix("0x"))
                .and_then(|s| u16::from_str_radix(s, 16).ok())
                .ok_or("нет поля Command после EBS")?;
            field(&result, "command", format_args!("{command:#x}"))?;
            if command != f.command {
                r.ok(
                    "Command",
                    format!(
                        "функция {index}, в UEFI {:#x}, после передачи {command:#x}",
                        f.command
                    ),
                );
            }
            matched += 1;
        }
    }
    let summary = lines.next().ok_or("нет итога @aid:pci-observe")?;
    if summary.name != "pci-observe" || lines.next().is_some() {
        return Err("лишнее чтение PCIe или повтор итога".into());
    }
    if let Some(entries) = list {
        field(&summary, "tag", format_args!("{:#x}", entries.tag()))?;
    }
    let state = if list.is_none() {
        "unavailable"
    } else if skipped > 0 {
        "partial"
    } else if matched == 0 {
        "empty"
    } else {
        "matched"
    };
    field(&summary, "state", state)?;
    field(&summary, "listed", matched + skipped)?;
    field(&summary, "matched", matched)?;
    field(&summary, "skipped", skipped)?;
    field(&summary, "different", 0)?;
    if state != "matched" {
        if strict {
            return Err("проверены не все функции UEFI".into());
        }
        r.warn(
            "AID-BRD-0002",
            match state {
                "unavailable" => "ядро не получило перечень EFI_PCI_IO, чтений ECAM не было".into(),
                "empty" => "ядро получило пустой перечень EFI_PCI_IO, чтений ECAM не было".into(),
                _ => format!("сверка ECAM неполная, проверено {matched}, пропущено {skipped}"),
            },
        );
    }
    if matched > 0 {
        r.ok(
            "ECAM",
            format!("адреса и идентификаторы совпали для {matched} функций"),
        );
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_require_the_same_inventory_and_window() {
        let mut s = board::Snapshot::new(&[b"test"]);
        assert!(s.push(Function {
            segment: 2,
            bus: 0x61,
            device: 2,
            function: 1,
            header: 0,
            command: 6,
            vendor: 0x1234,
            product: 0x5678,
            class_revision: 0x01080201
        }));
        let entries = s.inventory();
        let roots = [Root {
            domain: 2,
            first: 0x60,
            last: 0x7f,
            ecam: (0x2600_0000, 0x200_0000),
            maps: Vec::new(),
        }];
        let text = format!(
            "@aid:pci-read index=0 bdf=0002:61:02.1 addr=0x26111000\n@aid:pci-compare index=0 state=matched ids=0x56781234 class=0x1080201 header=0x0 command=0x2 efi_command=0x6\n@aid:pci-observe state=matched tag={:#x} listed=1 matched=1 skipped=0 different=0\n",
            entries.tag()
        );
        let check = |v: &str, windows: &[Root]| {
            verify(v, windows, Some(entries), true, &mut Report::new("board"))
        };
        assert_eq!(check(&text, &roots), Ok(1));
        assert!(check(&text, &[]).is_err());
        assert!(check(&text, &[roots[0].clone(), roots[0].clone()]).is_err());
        for bad in [
            text.repeat(2),
            text.replace("0x26111000", "0x26011000"),
            text.replace("02.1", "02.0"),
            text.replace("0x56781234", "0x12345678"),
            text.replace("class=0x1080201", "class=0x0"),
            text.replace("tag=", "tag=0x1"),
            text.replace("index=0", "index=0 index=0"),
            text.replace("matched=1", "matched=2"),
            text.replace("different=0", "different=1"),
            text.replace("pci-compare", "user"),
        ] {
            assert!(check(&bad, &roots).is_err());
        }
        let mut report = Report::new("board");
        let skip = "@aid:pci-observe state=unavailable listed=0 matched=0 skipped=0 different=0";
        assert_eq!(verify(skip, &[], None, false, &mut report), Ok(0));
        assert_eq!(report.findings.len(), 1);
        assert!(verify(skip, &[], None, true, &mut report).is_err());
        assert!(verify(&text, &roots, None, false, &mut report).is_err());
        aid_mutfuzz::run(
            "board-observation",
            &[text.into_bytes()],
            1200,
            aid_mutfuzz::as_is,
            |b| {
                if let Ok(v) = core::str::from_utf8(b)
                    && let Ok(n) = check(v, &roots)
                {
                    assert_eq!(n, 1);
                }
            },
        );
    }
}
