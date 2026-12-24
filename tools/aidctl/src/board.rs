// SPDX-License-Identifier: Apache-2.0
//! Повтор снимка UEFI без доступа к оборудованию и физическим адресам.
use crate::{json::Json, report::Report};
use aid_bootinfo::board::{self, Flag, Function};
use aid_fdt::Fdt;
use std::io::Read;
use std::path::Path;

pub fn run(dir: &Path) -> Report {
    let mut r = Report::new("board");
    match inspect(dir, &mut r, false) {
        Ok(data) => r.data = data,
        Err(e) => {
            r.error("AID-BRD-0001", e);
        }
    }
    r
}

fn read(dir: &Path, name: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
    // FAT не различает регистр. При копировании на хост vvfat и
    // инструменты UEFI могут сохранить короткое имя строчными буквами.
    let mut found = None;
    for entry in std::fs::read_dir(dir).map_err(|e| format!("не удалось открыть каталог ({e})"))?
    {
        let entry = entry.map_err(|e| format!("ошибка чтения каталога ({e})"))?;
        if entry.file_name().eq_ignore_ascii_case(name) {
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                return Err(format!("{name} не является обычным файлом"));
            }
            if found.replace(entry.path()).is_some() {
                return Err(format!("несколько вариантов имени {name}"));
            }
        }
    }
    let Some(path) = found else { return Ok(None) };
    let f = std::fs::File::open(path).map_err(|e| format!("не удалось открыть {name} ({e})"))?;
    let mut buf = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("не удалось прочесть {name} ({e})"))?;
    if buf.is_empty() || buf.len() > limit {
        return Err(format!("недопустимый размер {name}"));
    }
    Ok(Some(buf))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Root {
    domain: u32,
    first: u32,
    last: u32,
    ecam: (u64, u64),
    maps: Vec<Vec<u8>>,
}

fn roots(dtb: &[u8]) -> Result<Vec<Root>, String> {
    let f = Fdt::new(dtb).map_err(|_| "неверное дерево устройств")?;
    let mut out = Vec::new();
    for n in f
        .nodes()
        .map(|e| e.node)
        .filter(|n| n.is_enabled() && n.is_compatible("pci-host-ecam-generic"))
    {
        let bus = n.property("bus-range").ok_or("нет bus-range")?;
        let mut range = bus.cells();
        let (Some(first), Some(last), None) = (range.next(), range.next(), range.next()) else {
            return Err("некорректный диапазон шин".into());
        };
        let domain = n
            .property("linux,pci-domain")
            .map_or(Some(0), |p| p.as_u32())
            .ok_or("неверный сегмент PCI")?;
        let ecam = n.reg().next().ok_or("нет адреса ECAM")?;
        if first > last
            || last > 255
            || domain > 65535
            || bus.value.len() != 8
            || ecam.1 < (u64::from(last - first) + 1) << 20
            || ecam.0.checked_add(ecam.1).is_none()
        {
            return Err("некорректное окно ECAM".into());
        }
        let maps = [
            "ranges",
            "msi-map",
            "iommu-map",
            "msi-map-mask",
            "iommu-map-mask",
        ]
        .map(|s| n.property(s).map_or_else(Vec::new, |p| p.value.to_vec()))
        .to_vec();
        out.push(Root {
            domain,
            first,
            last,
            ecam,
            maps,
        });
    }
    out.sort_unstable_by_key(|r| (r.domain, r.first));
    if out
        .windows(2)
        .any(|p| p[0].domain == p[1].domain && p[0].last >= p[1].first)
    {
        return Err("перекрывающиеся корни PCI".into());
    }
    Ok(out)
}

fn class(f: Function) -> &'static str {
    match f.class_revision >> 8 {
        0x0c0330 => "xHCI",
        0x010802 => "NVMe",
        0x060400 => "PCI bridge",
        _ => "PCI",
    }
}

fn describe(flag: Flag) -> String {
    match flag {
        Flag::NotQueried => "не запрашивался".into(),
        Flag::Unavailable => "нет данных".into(),
        Flag::Read(v) => format!("{v:#04x}"),
    }
}

fn inspect(dir: &Path, r: &mut Report, require_capture: bool) -> Result<Json, String> {
    let raw = read(dir, "ACPI.BIN", 64 << 20)?.ok_or("нет ACPI.BIN")?;
    let meta = read(dir, "PLATFORM.BIN", board::LIMIT)?;
    let dtb = read(dir, "BOARD.DTB", 2 << 20)?;
    let snap = meta
        .as_deref()
        .map(|b| {
            board::Report::parse(b, &raw)
                .ok_or("PLATFORM.BIN повреждён или относится к другой выгрузке ACPI")
        })
        .transpose()?;
    if let Some(s) = &snap {
        if s.has_tree() && !dtb.as_deref().is_some_and(|b| s.matches_tree(b)) {
            return Err("BOARD.DTB отсутствует или не соответствует снимку".into());
        }
    } else if require_capture {
        return Err("нет PLATFORM.BIN".into());
    } else {
        r.warn(
            "AID-BRD-0002",
            "нет PLATFORM.BIN с результатом чтения NVS и функциями PCI",
        );
    }
    let mut asked = [false; board::PORTS];
    let a = aid_acpidt::parse_dump(&raw, |_, _, off| {
        let i = off.checked_sub(13)?;
        *asked.get_mut(i)? = true;
        if let Flag::Read(v) = snap.as_ref()?.port(i) {
            Some(v)
        } else {
            None
        }
    })
    .map_err(|e| format!("ACPI.BIN не разобран ({e})"))?;
    let oem = String::from_utf8_lossy(a.oem())
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect::<String>();
    let cpus = a.cpus().len();
    r.ok(
        "ACPI",
        format!("{oem}, ЦП-ядер {cpus}, топология PPTT {}", a.has_topology()),
    );
    let mut data = Json::obj()
        .with("oem", oem)
        .with("cpus", cpus)
        .with("topology", a.has_topology());
    if let Some((base, source)) = a.uart() {
        let irq = a.uart_irq().unwrap_or(0);
        r.ok("UART", format!("{source} {base:#x}, GSIV {irq}"));
        data.set(
            "uart",
            Json::obj()
                .with("base", base)
                .with("source", source)
                .with("irq", irq),
        );
    }
    if let Some(w) = a.watchdog() {
        r.ok(
            "GTDT",
            format!(
                "SBSA control {:#x}, refresh {:#x}, GSIV {}, flags {:#x}",
                w.control, w.refresh, w.gsiv, w.flags
            ),
        );
        data.set(
            "watchdog",
            Json::obj()
                .with("control", w.control)
                .with("refresh", w.refresh)
                .with("gsiv", w.gsiv)
                .with("secure", w.secure()),
        );
    }
    let mut dt = vec![0; 128 << 10];
    let n = a
        .build_dt(&mut dt)
        .map_err(|e| format!("повтор ACPI → DT завершился ошибкой ({e})"))?;
    let replay = roots(&dt[..n])?;
    if let Some(s) = &snap
        && s.built_from_acpi()
    {
        let saved = roots(dtb.as_deref().ok_or("нет BOARD.DTB")?)?;
        if saved != replay {
            return Err("маршруты PCI в BOARD.DTB отличаются от повтора ACPI".into());
        }
        if asked
            .iter()
            .enumerate()
            .any(|(i, &saw)| saw != (s.port(i) != Flag::NotQueried))
        {
            return Err("запросы NVS не совпадают с методами DSDT".into());
        }
        r.ok(
            "BOARD.DTB",
            "контрольная сумма и маршруты PCI совпадают с выгрузкой",
        );
    }
    if a.oem().starts_with(b"CIXTEK") {
        let mut flags = Vec::new();
        for i in 0..board::PORTS {
            let f = snap.as_ref().map(|s| s.port(i));
            let v = f.map_or_else(|| "неизвестен".to_owned(), describe);
            r.ok(&format!("PCI{i}"), format!("байт NVS {} — {v}", 13 + i));
            flags.push(Json::from(v));
        }
        data.set("nvs", flags);
    }
    r.ok(
        "PCIe",
        format!("корней при повторе с доступными данными {}", replay.len()),
    );
    let mut hosts = Vec::new();
    for host in &replay {
        r.ok(
            "ECAM",
            format!(
                "сегмент {}, шины {:02x}–{:02x}, адрес {:#x}",
                host.domain, host.first, host.last, host.ecam.0
            ),
        );
        hosts.push(
            Json::obj()
                .with("domain", host.domain)
                .with("first", host.first)
                .with("last", host.last)
                .with("base", host.ecam.0),
        );
    }
    data.set("roots", hosts);
    if let Some(s) = &snap {
        let mut functions = Vec::new();
        let mut edu = false;
        for f in s.pci() {
            let slot = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                f.segment, f.bus, f.device, f.function
            );
            let route = replay.iter().any(|h| {
                h.domain == u32::from(f.segment) && (h.first..=h.last).contains(&u32::from(f.bus))
            });
            let id = format!("{:04x}:{:04x}", f.vendor, f.product);
            edu |= f.vendor == 0x1234 && f.product == 0x11e8 && route;
            r.ok(
                &slot,
                format!(
                    "{} {id}, class {:06x}, command {:04x}, шина в DT {route}",
                    class(f),
                    f.class_revision >> 8,
                    f.command
                ),
            );
            functions.push(
                Json::obj()
                    .with("bdf", slot)
                    .with("id", id)
                    .with("class", f.class_revision >> 8)
                    .with("command", u32::from(f.command))
                    .with("in_dt", route),
            );
        }
        if require_capture && (!s.built_from_acpi() || !s.complete() || !edu) {
            return Err("EDK2 не передал полный список PCI с edu в диапазоне ECAM".into());
        }
        if !s.complete() {
            r.warn(
                "AID-BRD-0002",
                "список PCI у прошивки недоступен или неполон",
            );
        }
        data.set("pci_complete", s.complete());
        data.set("functions", functions);
    }
    Ok(data)
}

pub fn check_qemu(dir: &Path, r: &mut Report) {
    if let Err(e) = inspect(dir, r, true) {
        r.error("AID-BRD-0001", e);
    }
}
