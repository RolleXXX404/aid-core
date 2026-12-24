// SPDX-License-Identifier: Apache-2.0
//! Следы двух входов в aid-boot и топология текущей загрузки (ADR 121).
use super::{Fdt, Json, Path, Report, read};
use crate::qemu::Event;
use aid_bootinfo::memlog;

mod probes;

/// ACPI-мост сохраняет порядок включённых GICC. В журнале ядра
/// номер ЦП может отличаться при перестановке BSP (ADR 099).
pub(super) fn check_cpus(
    madt: &[u64],
    tree: &[u8],
    log: Option<&str>,
    data: &mut Json,
    report: &mut Report,
) -> Result<(), String> {
    let dt = Fdt::new(tree).map_err(|_| "неверное дерево устройств")?;
    let cpus = dt.find_node("/cpus").ok_or("в BOARD.DTB нет /cpus")?;
    let mut ids = madt.iter();
    for node in cpus
        .children()
        .filter(|n| n.is_enabled() && n.device_type() == Some("cpu"))
    {
        let reg = node.property("reg").ok_or("в BOARD.DTB у ЦП нет reg")?;
        let mut cells = node.reg();
        let Some((id, _)) = cells.next() else {
            return Err("нет MPIDR в BOARD.DTB".into());
        };
        if reg.value.len() != 8 || cells.next().is_some() || ids.next() != Some(&id) {
            return Err("MPIDR в BOARD.DTB расходятся с порядком включённых ЦП в MADT".into());
        }
    }
    if ids.len() != 0 {
        return Err("в BOARD.DTB пропущены ЦП из MADT".into());
    }
    report.ok(
        "MADT",
        format!("MPIDR совпали с BOARD.DTB у {} ЦП", madt.len()),
    );
    if let Some(text) = log
        && let Some(bsp) = boot_cpu(madt, text)?
    {
        report.ok(
            "BSP",
            format!(
                "в журнале ЦП {}, MPIDR {:#x}, позиция в MADT {}",
                bsp.index, bsp.mpidr, bsp.madt_index
            ),
        );
        data.set(
            "bsp",
            Json::obj()
                .with("index", bsp.index)
                .with("mpidr", bsp.mpidr)
                .with("madt_index", bsp.madt_index),
        );
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct BootCpu {
    index: usize,
    mpidr: u64,
    madt_index: usize,
}

fn boot_cpu(madt: &[u64], log: &str) -> Result<Option<BootCpu>, String> {
    let mut seen = vec![false; madt.len()];
    let mut bsp = None;
    let mut count = 0;
    for line in log.lines().filter(|l| l.starts_with("@aid:cpu ")) {
        let event = Event::parse(line).ok_or("нет записи ЦП")?;
        let unique = |key| event.fields.iter().filter(|(k, _)| k == key).count() == 1;
        if !["n", "mpidr", "state"].into_iter().all(unique) {
            return Err("неполная запись ЦП или повтор поля".into());
        }
        let index = event
            .get("n")
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or("нет номера ЦП")?;
        let mpidr = event
            .get("mpidr")
            .and_then(memlog::parse_hex)
            .ok_or("нет MPIDR")?;
        let i = madt
            .iter()
            .position(|&id| id == mpidr)
            .ok_or("MPIDR журнала отсутствует в MADT")?;
        if index != count || seen[i] {
            return Err("повтор MPIDR или пропуск номера ЦП в журнале".into());
        }
        seen[i] = true;
        count += 1;
        if event.get("state") == Some("boot") {
            if bsp.is_some() {
                return Err("в журнале два загрузочных ЦП".into());
            }
            bsp = Some(BootCpu {
                index,
                mpidr,
                madt_index: i,
            });
        }
    }
    // --log принимает и фрагмент наблюдения PCI без записей ЦП.
    // Ядро берёт первые MAX_CORES устройств, включая не ответившие.
    if count > 0
        && (bsp.is_none() || count != madt.len().min(128) || seen[..count].contains(&false))
    {
        return Err("в журнале неполный набор MPIDR или пропущен BSP".into());
    }
    Ok(bsp)
}

fn disk_log(bytes: &[u8]) -> (&'static str, Option<u64>) {
    let Some(head) = bytes
        .split(|&b| b == b'\n')
        .next()
        .and_then(|h| std::str::from_utf8(h).ok())
        .and_then(|s| s.strip_prefix("aid-boot: id="))
    else {
        return ("unknown", None);
    };
    let Some((word, rest)) = head.split_once(' ') else {
        return ("unknown", None);
    };
    let Some(id) = memlog::parse_hex(word) else {
        return ("unknown", None);
    };
    let kind = if rest.starts_with("no kernel log at ") {
        "no_header"
    } else if rest.starts_with("kernel log region ") && rest.contains("is not claimable") {
        "not_claimed"
    } else if rest.starts_with("kernel log of the previous boot: ") {
        if rest.contains(", checksum=MISMATCH") {
            "checksum_mismatch"
        } else if rest.contains(", checksum=ok, truncated,") {
            "truncated"
        } else if rest.contains(", checksum=ok, region ")
            && std::str::from_utf8(bytes)
                .ok()
                .and_then(crate::run::esp_log_body)
                .is_some()
        {
            "saved"
        } else {
            "invalid"
        }
    } else {
        "unknown"
    };
    (kind, Some(id))
}

pub(super) fn check_files(dir: &Path, data: &mut Json, report: &mut Report) -> Result<(), String> {
    let pending = read(dir, "PENDING.TXT", 4096)?;
    let stop = read(dir, "STOP.TXT", 4096)?.is_some();
    let map2 = read(dir, "MEMMAP2.TXT", 1 << 20)?.is_some();
    let log = read(dir, "LOG.TXT", 2 << 20)?;
    if pending.is_none() && !stop && !map2 && log.is_none() {
        return Ok(());
    }
    let marker = pending
        .as_deref()
        .and_then(|b| memlog::parse_pending(b, 1 << 20, 64 << 10));
    let pending_id = marker.as_ref().map(|p| p.id);
    let (kind, id) = log.as_deref().map_or(("absent", None), disk_log);
    let map = read(dir, "MEMMAP.TXT", 1 << 20)?;
    let before = marker.as_ref().map(probes::pending);
    let after = log.as_deref().and_then(|b| probes::retention(b, id?));
    let matches_map = |addresses: &[u64]| probes::in_map(map.as_deref()?, addresses);
    let pending_map = before.as_deref().and_then(matches_map);
    let log_map = after.as_deref().and_then(matches_map);
    let same = before.as_ref().zip(after.as_ref()).map(|(a, b)| a == b);
    data.set(
        "esp_log",
        Json::obj()
            .with("pending", pending.is_some())
            .with("pending_id", pending_id)
            .with("stop", stop)
            .with("memmap2", map2)
            .with("log", kind)
            .with("log_id", id)
            .with("pending_matches_map", pending_map)
            .with("log_matches_map", log_map)
            .with("same_probes", same),
    );
    if pending.is_some() {
        let detail = match (pending_id, id) {
            (None, _) => "формат PENDING.TXT не распознан",
            (Some(p), Some(l)) if p != l => "метки PENDING.TXT и LOG.TXT различаются",
            _ if pending_map == Some(false) && log_map == Some(true) => {
                "адреса проб в LOG.TXT подтверждены картой MEMMAP.TXT, а в PENDING.TXT расходятся с ней. Проверьте разделение запусков"
            }
            _ if pending_map == Some(false) => {
                "адреса из PENDING.TXT не подтверждены картой MEMMAP.TXT"
            }
            _ if same == Some(false) => {
                "метки совпали, но адреса проб в PENDING.TXT и LOG.TXT различаются"
            }
            (Some(_), Some(_)) => "метки совпали, PENDING.TXT остался на носителе",
            _ => "есть PENDING.TXT, сохранение журнала при повторном входе не подтверждено",
        };
        report.warn("AID-BRD-0003", detail);
        if log.is_none() {
            return Ok(());
        }
    }
    if log_map == Some(false) {
        report.warn(
            "AID-BRD-0003",
            "адреса проб из LOG.TXT расходятся с картой MEMMAP.TXT",
        );
    }
    let detail = match kind {
        "saved" if stop && map2 => {
            if log_map == Some(false) || pending.is_some() {
                return Ok(());
            }
            report.ok(
                "ESP",
                "загрузчик сохранил LOG.TXT, длина проверена, есть MEMMAP2.TXT и STOP.TXT",
            );
            return Ok(());
        }
        "saved" => "есть LOG.TXT, но отсутствует MEMMAP2.TXT или STOP.TXT",
        "no_header" => "загрузчик не обнаружил заголовок журнала в ОЗУ после сброса",
        "not_claimed" => "загрузчик не смог занять прежний буфер ОЗУ",
        "checksum_mismatch" => "загрузчик сообщил о расхождении контрольной суммы",
        "truncated" => "буфер журнала заполнен, часть вывода отсутствует",
        "invalid" => "длина или структура LOG.TXT расходится с заголовком",
        "absent" => "нет LOG.TXT после сброса",
        _ => "заголовок LOG.TXT не распознан",
    };
    report.warn("AID-BRD-0003", detail);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const ONE: &str = "@aid:cpu n=0 mpidr=0x0 state=probed";
    const BSP: &str = "@aid:cpu n=1 mpidr=0xa00 state=boot";
    const REC: &str = "aid-boot: id=0x2 kernel log of the previous boot: state=done, bytes=20, checksum=ok, region 0x800000\naid-boot: RAM retention after the reset\n\n@aid:done status=ok\n";

    fn run(log: &str) -> Result<Option<BootCpu>, String> {
        boot_cpu(&[0xa00, 0], log)
    }

    #[test]
    fn bsp_index_and_madt_position_are_independent() {
        let good = format!("{ONE}\n{BSP}\n@aid:user text=\"@aid:cpu n=2 mpidr=0xff state=boot\"");
        assert_eq!(
            run(&good).unwrap(),
            Some(BootCpu {
                index: 1,
                mpidr: 0xa00,
                madt_index: 0
            })
        );
        assert_eq!(run("@aid:pci-observe state=unavailable").unwrap(), None);
        for bad in [
            ONE.to_string(),
            good.replace("probed", "boot"),
            good.replace("state=boot", "state=probed"),
            good.replace("0xa00", "0x0"),
            good.replace("0xa00", "0xff"),
            good.replace("n=1", "n=0"),
            good.replace("n=1", "n=1 n=1"),
            good.replace("n=1", "n=18446744073709551616"),
        ] {
            assert!(run(&bad).is_err(), "{bad}");
        }
        let madt = (0..129u64).collect::<Vec<_>>();
        let mut lines = (0..128)
            .map(|n| format!("@aid:cpu n={n} mpidr={n:#x} state=probed\n"))
            .collect::<String>();
        lines = lines.replacen("probed", "boot", 1);
        assert!(boot_cpu(&madt, &lines).unwrap().is_some());
        assert!(boot_cpu(&madt, &lines.replace("0x7f", "0x80")).is_err());
    }

    #[test]
    fn log_metadata_does_not_assert_kernel_success() {
        assert_eq!(disk_log(REC.as_bytes()), ("saved", Some(2)));
        assert_eq!(disk_log(format!("{REC}tail").as_bytes()).0, "invalid");
        assert_eq!(
            disk_log(REC.replace("checksum=ok", "checksum=MISMATCH").as_bytes()).0,
            "checksum_mismatch"
        );
        assert_eq!(
            disk_log(
                REC.replace("ok, region", "ok, truncated, region")
                    .as_bytes()
            )
            .0,
            "truncated"
        );
        assert_eq!(
            disk_log(b"aid-boot: id=0x3 no kernel log at 0x4000: ...\n"),
            ("no_header", Some(3))
        );
        assert_eq!(
            disk_log(b"aid-boot: id=0x4 kernel log region 0x4000 is not claimable").0,
            "not_claimed"
        );
        assert_eq!(disk_log(b"@aid:done status=ok\n").0, "unknown");
        assert_eq!(disk_log(b"\xff\n").0, "unknown");
        let seeds = [
            REC.as_bytes().to_vec(),
            format!("{ONE}\n{BSP}").into_bytes(),
        ];
        aid_mutfuzz::run("board-session", &seeds, 1500, aid_mutfuzz::as_is, |b| {
            let (kind, id) = disk_log(b);
            if kind == "saved" {
                assert!(id.is_some());
                assert!(crate::run::esp_log_body(std::str::from_utf8(b).unwrap()).is_some());
            }
            if let Ok(s) = std::str::from_utf8(b)
                && let Ok(Some(cpu)) = run(s)
            {
                assert!(cpu.index < 2);
                assert_eq!([0xa00, 0][cpu.madt_index], cpu.mpidr);
            }
        });
    }

    #[test]
    fn pending_marker_is_not_a_completed_second_boot() {
        let dir = std::env::temp_dir().join(format!(
            "aid-boot-files-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let check = || {
            let mut r = Report::new("board");
            let mut data = Json::obj();
            check_files(&dir, &mut data, &mut r).unwrap();
            assert!(r.findings.iter().all(|f| f.code == "AID-BRD-0003"));
            (data, r.findings.len())
        };
        assert_eq!(check(), (Json::obj(), 0));
        let pending = dir.join("pending.txt");
        fs::write(&pending, b"0xbfef0000 0x100000 0x1\n").unwrap();
        let (data, warnings) = check();
        assert_eq!(warnings, 1);
        let state = data.get("esp_log").unwrap();
        assert_eq!(state.get("pending_id"), Some(&Json::from(1u64)));
        assert_eq!(state.get("log"), Some(&Json::from("absent")));
        fs::write(dir.join("log.txt"), REC).unwrap();
        fs::write(dir.join("MEMMAP2.TXT"), b"map").unwrap();
        fs::write(dir.join("STOP.TXT"), b"stop").unwrap();
        assert_eq!(check().1, 1);
        fs::remove_file(pending).unwrap();
        assert_eq!(check().1, 0);
        fs::write(
            dir.join("log.txt"),
            b"aid-boot: id=0x1 no kernel log at 0x800000\n",
        )
        .unwrap();
        assert_eq!(check().1, 1);
        fs::write(
            dir.join("log.txt"),
            b"aid-boot: id=0x1 no kernel log at 0xbfef0000\naid-boot: RAM retention after the reset: id=0x1 buffer 0xbfef0000: 0% intact; probe 0x7f9860000: 0% intact; MOR absent\n",
        )
        .unwrap();
        fs::write(
            dir.join("MEMMAP.TXT"),
            b"type base pages attr (UEFI memory map before the kernel)\n0x80004149 0xbfef0000 0x100 0xe\n0x80004149 0x7f9860000 0x10 0xe\n",
        )
        .unwrap();
        fs::write(
            dir.join("pending.txt"),
            b"0xbfef0000 0x100000 0x1\nprobe 0x7f9870000 0x10000\n",
        )
        .unwrap();
        let (data, warnings) = check();
        assert_eq!(warnings, 2);
        let state = data.get("esp_log").unwrap();
        assert_eq!(state.get("pending_id"), state.get("log_id"));
        assert_eq!(state.get("log"), Some(&Json::from("no_header")));
        assert_eq!(state.get("same_probes"), Some(&Json::from(false)));
        assert_eq!(state.get("pending_matches_map"), Some(&Json::from(false)));
        assert_eq!(state.get("log_matches_map"), Some(&Json::from(true)));
        fs::remove_dir_all(dir).unwrap();
    }
}
