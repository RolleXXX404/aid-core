// SPDX-License-Identifier: Apache-2.0
//! Повтор снимка UEFI без доступа к оборудованию и физическим адресам.
use crate::{json::Json, report::Report};
use aid_bootinfo::board::{self, Flag, Function};
use aid_fdt::Fdt;
use std::io::Read;
use std::path::Path;

mod firmware;
mod observe;
mod session;

pub fn run(dir: &Path, log: Option<&Path>) -> Report {
    let mut r = Report::new("board");
    let data = log
        .map(observe::read_log)
        .transpose()
        .and_then(|log| inspect(dir, &mut r, false, log.as_deref()));
    match data {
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

fn inspect(
    dir: &Path,
    r: &mut Report,
    require_capture: bool,
    log: Option<&str>,
) -> Result<Json, String> {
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
    let mut asked = [false; board::FLAGS];
    let a = aid_acpidt::parse_dump(&raw, |_, _, off| {
        let i = off.checked_sub(13)?;
        *asked.get_mut(i)? = true;
        if let Flag::Read(v) = snap.as_ref()?.nvs(off) {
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
    let mut mcfg = Vec::new();
    for (segment, first, last, base) in a.ecam_ranges() {
        r.ok(
            "MCFG",
            format!("сегмент {segment}, шины {first:02x}–{last:02x}, база шины 0 {base:#x}"),
        );
        mcfg.push(
            Json::obj()
                .with("domain", u32::from(segment))
                .with("first", u32::from(first))
                .with("last", u32::from(last))
                .with("bus_zero", base),
        );
    }
    data.set("mcfg", mcfg);
    let mut dt = vec![0; 128 << 10];
    let n = a
        .build_dt(&mut dt)
        .map_err(|e| format!("повтор ACPI → DT завершился ошибкой ({e})"))?;
    let replay = roots(&dt[..n])?;
    let entries = observe::inventory(dtb.as_deref(), snap.as_ref())?;
    if let Some(list) = entries {
        data.set("pci_inventory_tag", list.tag());
        r.ok(
            "EFI_PCI_IO",
            format!("перечень в DT совпал, функций {}", list.functions().len()),
        );
    }
    if let Some(text) = log {
        let checked = observe::verify(text, &replay, entries, require_capture, r)?;
        data.set(
            "pci_listed",
            entries.map_or(0, |list| list.functions().len()),
        );
        data.set("pci_accepted", checked);
        // Допускается отрывок наблюдений ECAM без итога ядра.
        if !require_capture && text.lines().any(|l| l.starts_with("@aid:done ")) {
            let mut kernel = Report::new("kernel");
            crate::run::check_decoded_boot(text, &mut kernel);
            r.checks.extend(kernel.checks);
            r.findings.extend(kernel.findings);
            data.set("kernel", kernel.data);
        }
    }
    let units = firmware::units(&dt[..n])?;
    data.set(
        "firmware_smmus",
        units.iter().map(|u| u.report(r)).collect::<Vec<_>>(),
    );
    if let Some(s) = &snap
        && s.built_from_acpi()
    {
        let tree = dtb.as_deref().ok_or("нет BOARD.DTB")?;
        session::check_cpus(a.cpus(), tree, log, &mut data, r)?;
        let saved = roots(tree)?;
        if saved != replay {
            return Err("маршруты PCI в BOARD.DTB отличаются от повтора ACPI".into());
        }
        let prior = firmware::units(tree)?;
        if prior != units {
            if s.flags() < board::FLAGS && prior.is_empty() {
                r.warn(
                    "AID-BRD-0002",
                    "в старом снимке нет описания SMMU прошивки, показан повтор по IORT",
                );
            } else {
                return Err(
                    "клиенты или резервы SMMU в BOARD.DTB отличаются от повтора IORT".into(),
                );
            }
        }
        if asked[..s.flags()]
            .iter()
            .enumerate()
            .any(|(i, &saw)| saw != (s.nvs(i + 13) != Flag::NotQueried))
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
        let mut usb = Vec::new();
        for u in a.usb() {
            let name = if u.uid < 6 {
                format!("XHC{}", u.uid)
            } else {
                format!("USB{}", u.uid - 6)
            };
            let status = match u.enabled {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            };
            let on = snap
                .as_ref()
                .map_or_else(|| "unknown".into(), |s| describe(s.nvs(u.on)));
            let role = u.other_role.map(|i| {
                snap.as_ref()
                    .map_or_else(|| "unknown".into(), |s| describe(s.nvs(i)))
            });
            r.ok(
                &name,
                format!(
                    "xHCI {:#x}, GSIV {}, _CCA {}, _STA {status}",
                    u.base,
                    u.irq,
                    u8::from(u.coherent)
                ),
            );
            let mut item = Json::obj()
                .with("name", name)
                .with("uid", u32::from(u.uid))
                .with("base", u.base)
                .with("size", u.size)
                .with("irq", u.irq)
                .with("coherent", u.coherent)
                .with("status", status)
                .with("nvs_offset", u.on)
                .with("nvs", on);
            if let Some((i, v)) = u.other_role.zip(role) {
                item.set("role_offset", i);
                item.set("other_role", v);
            }
            usb.push(item);
        }
        data.set("xhci", usb);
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
                    .with("revision", f.class_revision & 0xff)
                    .with("command", u32::from(f.command))
                    .with("in_dt", route),
            );
        }
        if require_capture && (!s.built_from_acpi() || !s.complete() || !edu || s.capture.is_none()) {
            return Err("EDK2 не передал полный список PCI с edu в диапазоне ECAM".into());
        }
        if let Some(a) = s.capture {
            let mut failed = Json::obj();
            for (name, count) in board::PCI_STAGES.into_iter().zip(a.failures) {
                failed.set(name, u32::from(count));
            }
            data.set("pci_capture", Json::obj()
                .with("handles", a.handles)
                .with("bytes", a.bytes)
                .with("first_stage", a.first_stage)
                .with("first_index", a.first_index)
                .with("first_status", format!("{:#x}", a.first_status))
                .with("failures", failed));
        }
        if !s.complete() {
            let count = functions.len();
            r.warn(
                "AID-BRD-0002",
                if let Some(a) = s.capture {
                    let index = a.first_index.map_or_else(|| "—".into(), |i| i.to_string());
                    format!(
                        "PCIe: сохранено {count}, получено дескрипторов {}, первый отказ: {}, индекс {index}, EFI_STATUS={:#x}, размер {} Б",
                        a.handles, a.first_stage.unwrap_or("неизвестно"), a.first_status, a.bytes
                    )
                } else if count == 0 {
                    "нет полного перечня EFI_PCI_IO, в снимке нет записей".to_string()
                } else {
                    format!(
                        "в PLATFORM.BIN сохранено функций PCIe: {count}. Перечень неполон, причина пропуска в этом формате не записана"
                    )
                },
            );
        }
        data.set("pci_saved", functions.len());
        data.set("pci_complete", s.complete());
        data.set("functions", functions);
    }
    session::check_files(dir, &mut data, r)?;
    Ok(data)
}

pub fn check_qemu(dir: &Path, r: &mut Report, log: Option<&str>) {
    if let Err(e) = inspect(dir, r, true, log) {
        r.error("AID-BRD-0001", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_sky1_snapshot_with_simulated_status() {
        let Some(path) = std::env::var_os("AID_ACPI_BIN") else {
            return;
        };
        let raw = std::fs::read(path).unwrap();
        let mut s = board::Snapshot::new(&[&raw]);
        let a = aid_acpidt::parse_dump(&raw, |_, _, off| {
            // Синтетические состояния. Значения из файла прошивки
            // никогда не подменяют фактический запрос NVS.
            let v = Some(u8::from(off != 14 && off < 28));
            s.note(off, v);
            v
        })
        .unwrap();
        if a.oem() != b"CIXTEKSKY1EDK2" {
            return;
        }
        // У архивной платы два диапазона в MCFG. В выгрузке с
        // проверенными статусами Linux для ADR 074 были ещё два.
        // В обоих случаях ожидаются только описанные здесь окна.
        let expected: Vec<_> = [(0x00, 0x1f), (0x30, 0x4f), (0x60, 0x7f), (0xc0, 0xff)]
            .into_iter()
            .filter(|&(f, l)| {
                a.ecam_ranges().any(|(seg, start, end, base)| {
                    seg == 0 && start <= f && end >= l && base == 0x2000_0000
                })
            })
            .map(|(f, l)| {
                (
                    u32::from(f),
                    u32::from(l),
                    0x2000_0000 + (u64::from(f) << 20),
                )
            })
            .collect();
        assert!(expected.contains(&(0x30, 0x4f, 0x2300_0000)));
        assert!(expected.contains(&(0x60, 0x7f, 0x2600_0000)));
        let mut dt = vec![0; 128 << 10];
        let n = a.build_dt(&mut dt).unwrap();
        dt.truncate(n);
        assert_eq!(
            roots(&dt)
                .unwrap()
                .iter()
                .map(|r| (r.first, r.last, r.ecam.0))
                .collect::<Vec<_>>(),
            expected
        );
        s.bind_tree(&dt, true);
        let dir = std::env::temp_dir().join(format!(
            "aid-board-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("ACPI.BIN"), &raw).unwrap();
        std::fs::write(dir.join("platform.bin"), s.finish(false)).unwrap();
        std::fs::write(dir.join("BOARD.DTB"), &dt).unwrap();
        let mut report = Report::new("board");
        let data = inspect(&dir, &mut report, false, None).unwrap();
        assert!(matches!(data.get("roots"),Some(Json::Arr(items)) if items.len()==expected.len()));
        assert!(
            matches!(data.get("xhci"),Some(Json::Arr(items)) if items.len()==10 && items.iter().all(|u|u.get("status")==Some(&Json::from("enabled"))))
        );
        assert_eq!(data.get("pci_complete"), Some(&Json::from(false)));
        let Some(Json::Arr(units)) = data.get("firmware_smmus") else {
            panic!()
        };
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].get("base"), Some(&Json::from(0x0b1b_0000u64)));
        let Some(Json::Arr(clients)) = units[0].get("clients") else {
            panic!()
        };
        assert_eq!(clients.len(), 15);
        let marks = clients
            .iter()
            .find(|c| c.get("rmr_flags") == Some(&Json::from(0x11u32)))
            .unwrap();
        let Some(Json::Arr(streams)) = marks.get("streams") else {
            panic!()
        };
        let expected = [0, 1, 6, 7, 12, 13, 18, 19, 24, 25]
            .map(|i| Json::obj().with("first", i as u32).with("count", 1u32));
        assert_eq!(streams, &expected);
        let Some(Json::Arr(memory)) = marks.get("memory") else {
            panic!()
        };
        assert_eq!(memory.len(), 1);
        assert_eq!(memory[0].get("base"), Some(&Json::from(0x8480_0000u64)));
        assert_eq!(memory[0].get("size"), Some(&Json::from(8u64 << 20)));
        // Как на плате в девятом запуске, наличие записей в снимке
        // при неполном опросе не разрешает даже одно чтение ECAM.
        assert!(s.push(Function {
            segment: 0,
            bus: 0x30,
            device: 0,
            function: 0,
            header: 1,
            command: 7,
            vendor: 0x17cd,
            product: 0x100,
            class_revision: 0x0604_0000,
        }));
        std::fs::write(dir.join("platform.bin"), s.finish(false)).unwrap();
        let cpu_log = a
            .cpus()
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let state = if i == 0 { "boot" } else { "probed" };
                format!("@aid:cpu n={i} mpidr={id:#x} state={state}\n")
            })
            .collect::<String>();
        let log = format!(
            "{cpu_log}@aid:pci-observe state=unavailable listed=0 matched=0 skipped=0 different=0\n"
        );
        let data = inspect(&dir, &mut report, false, Some(&log)).unwrap();
        assert_eq!(data.get("pci_saved"), Some(&Json::from(1u64)));
        assert_eq!(data.get("pci_listed"), Some(&Json::from(0u64)));
        assert_eq!(data.get("pci_accepted"), Some(&Json::from(0u64)));
        assert_eq!(
            data.get("bsp").unwrap().get("mpidr"),
            Some(&Json::from(a.cpus()[0]))
        );
        let bad = log.replace("state=boot", "state=probed");
        assert!(inspect(&dir, &mut report, false, Some(&bad)).is_err());
        // Даже при повторной привязке снимка изменение MPIDR в дереве
        // выявляется по исходной MADT.
        let mut other = dt.clone();
        let first = Fdt::new(&other)
            .unwrap()
            .find_node("/cpus")
            .unwrap()
            .children()
            .find(|c| c.device_type() == Some("cpu"))
            .unwrap()
            .property("reg")
            .unwrap()
            .value;
        let offset = first.as_ptr() as usize - other.as_ptr() as usize;
        other[offset + 7] ^= 1;
        s.bind_tree(&other, true);
        std::fs::write(dir.join("platform.bin"), s.finish(false)).unwrap();
        std::fs::write(dir.join("BOARD.DTB"), &other).unwrap();
        assert!(
            inspect(&dir, &mut report, false, Some(&log))
                .unwrap_err()
                .contains("MPIDR")
        );
        // Даже при новой согласованной сумме изменение владельца в DT
        // выявляется сопоставлением с исходной таблицей IORT.
        let label = b"\\_SB_.DPU0\0";
        let at = dt.windows(label.len()).position(|v| v == label).unwrap();
        dt[at + label.len() - 2] = b'9';
        s.bind_tree(&dt, true);
        std::fs::write(dir.join("platform.bin"), s.finish(false)).unwrap();
        std::fs::write(dir.join("BOARD.DTB"), &dt).unwrap();
        assert!(
            inspect(&dir, &mut report, false, None)
                .unwrap_err()
                .contains("IORT")
        );
        dt[12] ^= 1;
        std::fs::write(dir.join("BOARD.DTB"), &dt).unwrap();
        assert!(
            inspect(&dir, &mut report, false, None)
                .unwrap_err()
                .contains("снимку")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
