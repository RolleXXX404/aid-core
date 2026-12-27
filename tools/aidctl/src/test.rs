// SPDX-License-Identifier: Apache-2.0
//! `aidctl test`: модульные тесты хоста и интеграционная матрица в QEMU.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use aid_hwgraph::IsaLevel;

use crate::json::Json;
use crate::matrix::{CASES, Case, KVM_CASES, Transports};
use crate::qemu::{self, Machine};
use crate::report::{Report, Severity};
use crate::run::{self, Expected};
use crate::{kbuild, util};

mod workloads;

pub const HOST_CRATES: [&str; 23] = [
    "aid-abi",
    "aid-bootinfo",
    "aid-fbcon",
    "aid-acpidt",
    "aid-bootpkg",
    "aid-cap",
    "aid-sched",
    "aid-elf",
    "aid-hwgraph",
    "aid-fdt",
    "aid-mm",
    "aid-time",
    "aid-sync",
    "aid-virtq",
    "aid-driver",
    "aid-usb",
    "aid-storage",
    "aid-term",
    "aid-qr",
    "aid-trace",
    "aid-diag",
    "aid-mutfuzz",
    "aidctl",
];

/// Число перед словом `key` в строке `test result: ok. 20 passed; 0 failed; …`.
fn count(line: &str, key: &str) -> u64 {
    let words: Vec<&str> = line
        .split([' ', ';', '.'])
        .filter(|w| !w.is_empty())
        .collect();
    words
        .windows(2)
        .find(|w| w[1] == key)
        .and_then(|w| w[0].parse().ok())
        .unwrap_or(0)
}

pub fn unit(root: &Path) -> Report {
    let mut r = Report::new("test unit");
    let mut cmd = Command::new(util::cargo());
    cmd.current_dir(root)
        .args(["test", "-q", "-j", &util::jobs().to_string()]);
    for krate in HOST_CRATES {
        cmd.args(["-p", krate]);
    }
    let Some(out) = util::capture(&mut cmd) else {
        r.error(
            "AID-ENV-0001",
            format!("не удалось запустить {}", util::cargo()),
        );
        return r;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (mut passed, mut failed) = (0, 0);
    for line in stdout.lines().filter(|l| l.starts_with("test result:")) {
        passed += count(line, "passed");
        failed += count(line, "failed");
    }
    if out.status.success() {
        r.ok(
            "модульные тесты",
            format!("прошли {passed} ({})", HOST_CRATES.join(", ")),
        );
    } else {
        let mut details: Vec<String> = stdout
            .lines()
            .filter(|l| l.contains("FAILED") || l.contains("panicked"))
            .take(12)
            .map(str::to_string)
            .collect();
        if details.is_empty() {
            details = util::error_lines(&stderr, 12);
        }
        r.error(
            "AID-TST-0001",
            format!("модульные тесты: прошли {passed}, упали {failed}"),
        )
        .details = details;
    }
    r.data = Json::obj().with("passed", passed).with("failed", failed);
    r
}

/// Кейсы из `AIDCTL_CASES` (имена через запятую): только они — для мутантов и разбора одного
/// кейса. Неизвестное имя — отказ: опечатка не должна давать зелёную матрицу без кейсов.
fn case_filter(cases: &[Case], spec: &str) -> Result<Vec<&'static str>, Vec<String>> {
    let mut names = Vec::new();
    let mut unknown = Vec::new();
    for name in spec.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        match cases.iter().find(|c| c.name == name) {
            Some(c) => names.push(c.name),
            None => unknown.push(name.to_string()),
        }
    }
    if unknown.is_empty() { Ok(names) } else { Err(unknown) }
}

pub fn integ(root: &Path, release: bool, echo: bool) -> Report {
    let mut cases = CASES.to_vec();
    if kbuild::std_probe().is_some() {
        cases.push(crate::matrix::STD_SERVICE);
    }
    if kbuild::wasm_probe().is_some() {
        cases.extend(crate::matrix::WASM_CASES);
    }
    matrix(root, release, echo, "test integ", &cases)
}

pub fn kvm(root: &Path, release: bool, echo: bool) -> Report {
    matrix(root, release, echo, "test kvm", KVM_CASES)
}

/// Эталоны гостевых программ проверяются отдельно от обычного
/// загрузочного пакета. Имена и состав не зависят от AIDCTL_CASES.
pub fn applications(root: &Path, suite: &str, release: bool, echo: bool) -> Report {
    let sdk = kbuild::std_probe().is_some();
    let host = kbuild::wasm_probe().is_some();
    let module = std::env::var_os("AID_WASM_MODULE").is_some();
    let title = format!("test {suite}");
    let cases = match suite {
        "sdk" if sdk && !host && !module => CASES.iter()
            .filter(|c| matches!(c.name, "fat32-write" | "exfat-write"))
            .copied().chain([crate::matrix::STD_SERVICE]).collect::<Vec<_>>(),
        "wasm" | "wasm-kvm" if host && module && !sdk => crate::matrix::WASM_CASES
            .into_iter().map(|case| if suite == "wasm-kvm" {
                Case { cpu: "host", el2: false, ..case }
            } else { case }).collect(),
        _ => {
            let mut r = Report::new(&title);
            r.error("AID-BLD-0002", if suite == "sdk" {
                "test sdk требует только AID_STD_PROBE (tools/aidstd.py --test)"
            } else {
                "test wasm требует только AID_WASM_PROBE и AID_WASM_MODULE (tools/aidwasm.py --test)"
            });
            return r;
        }
    };
    matrix(root, release, echo, &title, &cases)
}

fn matrix(root: &Path, release: bool, echo: bool, name: &str, cases: &[Case]) -> Report {
    let mut r = Report::new(name);
    let Some((ver, _)) = qemu::version() else {
        r.error(
            "AID-ENV-0003",
            format!(
                "не найден {} — интеграционные тесты не запускались",
                qemu::binary()
            ),
        );
        return r;
    };
    let models = qemu::cpu_models().unwrap_or_default();
    let mut images: HashMap<IsaLevel, (PathBuf, PathBuf, PathBuf)> = HashMap::new();
    let mut results = Vec::new();
    let only = match std::env::var("AIDCTL_CASES").map(|spec| case_filter(cases, &spec)) {
        Ok(Ok(names)) if !names.is_empty() => {
            r.warn(
                "AID-TST-0015",
                format!("матрица не полная — только AIDCTL_CASES: {}", names.join(", ")),
            );
            Some(names)
        }
        Ok(Err(unknown)) => {
            r.error("AID-TST-0014", format!("AIDCTL_CASES: нет кейсов {}", unknown.join(", ")));
            return r;
        }
        _ => None,
    };
    for case in cases {
        if only.as_ref().is_some_and(|names| !names.contains(&case.name)) {
            continue;
        }
        // Доступность KVM проверяет запуск с -accel kvm. Пропускать все
        // кейсы с успешным выходом при отсутствии host нельзя.
        if case.cpu != "host" && !models.iter().any(|m| m == case.cpu) {
            r.warn(
                "AID-TST-0004",
                format!(
                    "{}: модели {} нет в QEMU {}.{}.{}",
                    case.name, case.cpu, ver.0, ver.1, ver.2
                ),
            );
            results.push(Json::obj().with("case", case.name).with("skipped", true));
            continue;
        }
        if release && case.debug_only {
            r.warn(
                "AID-TST-0007",
                format!("{}: кейс только для отладочного ядра", case.name),
            );
            results.push(Json::obj().with("case", case.name).with("skipped", true));
            continue;
        }
        let level = case.level.unwrap_or_else(|| run::auto_level(case.cpu));
        let (elf, image, package) = match images.get(&level) {
            Some(paths) => paths.clone(),
            None => match kbuild::build(root, level, release, &mut r) {
                Some(b) => {
                    images.insert(level, (b.elf.clone(), b.image.clone(), b.package.clone()));
                    (b.elf, b.image, b.package)
                }
                None => continue,
            },
        };
        let mut machine = Machine {
            cpu: case.cpu.to_string(),
            smp: case.smp,
            clusters: case.clusters,
            numa: case.numa,
            rng: case.rng,
            net_pair: case.net_pair,
            gpu: case.gpu,
            keyboard: case.keyboard,
            gic: case.gic,
            secure: case.secure,
            el2: case.el2,
            append: if case.service.is_some() {
                run::bootargs(Some(case.selftest), false, &format!("{} aid.init=service", case.append))
            } else {
                run::bootargs(Some(case.selftest), false, case.append)
            },
            // Цепочка проверки ОЗУ — несколько перезагрузок прошивки до ядра; показ QR — страницы
            // по кругу.
            // 64 vCPU под TCG на телефоне: init кончает за ≈ 115 с (2026-11-13), прочие кейсы — до
            // ≈ 60 с, `uefi-qr` — ≈ 375 с вместе с показом QR. Срок — сторож зависания, а не замер:
            // с запасом на нагруженный хост (до ×2,5).
            timeout: Duration::from_secs(if case.ramtest || case.qr || case.icount {
                900
            } else if case.smp >= 32 {
                300
            } else {
                150
            }),
            mem_mib: if case.mem_mib != 0 {
                case.mem_mib
            } else {
                Machine::default().mem_mib
            },
            initrd: Some(package.clone()),
            serial_steps: case.service.map_or(&[], |s| s.steps),
            smmu: case.smmu,
            edu_pair: case.edu_pair,
            pci_bars: case.pci_bars,
            four_pci_roots: case.four_pci_roots,
            pci_port: case.pci_port,
            reboot: case.esp_log,
            acpi: case.acpi,
            icount: case.icount,
            ..Machine::default()
        };
        let expected = if let Some(spec) = case.service {
            Expected::Service(spec)
        } else if case.watchdog {
            Expected::Watchdog
        } else if case.transports == Transports::MissingConsole {
            Expected::MissingConsole
        } else {
            Expected::from_selftest(case.selftest)
        };
        let std_files =
            kbuild::std_probe().is_some() && matches!(case.name, "fat32-write" | "exfat-write");
        if std_files {
            machine.append.push_str(" aid.std_test=1");
        }
        if case.transports == Transports::Standard
            && !expected.setup_virtio(root, &mut machine, case.uefi)
        {
            r.error(
                "AID-ENV-0011",
                format!("{}: не созданы файлы консоли или образ диска", case.name),
            );
            results.push(Json::obj().with("case", case.name).with("ok", false));
            continue;
        }
        let esp = root
            .join("target")
            .join("aidctl")
            .join(format!("esp-{}", case.name));
        if case.uefi
            && !run::setup_uefi(
                root,
                &mut machine,
                (&image, &package),
                release,
                &esp,
                case.cpu != "host",
                &mut r,
            )
        {
            results.push(Json::obj().with("case", case.name).with("skipped", true));
            continue;
        }
        if echo {
            println!(
                "── кейс {} ({}, smp {}, GICv{}, EL{})",
                case.name,
                case.cpu,
                case.smp,
                case.gic,
                if case.el2 { 2 } else { 1 }
            );
        }
        let qr_dir = root.join("target").join("aidctl").join(format!("qr-{}", case.name));
        if case.qr {
            machine.screenshots = Some(run::qr_screens(&qr_dir));
        }
        let started = Instant::now();
        let outcome = qemu::run(&machine, &image, &[], echo);
        let mut sub = Report::new(case.name);
        let data = run::analyze(root, &elf, &outcome, expected, &mut sub);
        // Проверка SError останавливает машину при первом входе из EL0.
        // Маркер старта init уже есть, драйверы в этом кейсе не запускаются.
        if outcome.event("init").is_some() && expected == Expected::Clean {
            if run::dma_allowed(&machine) {
                run::check_console(root, &machine.console, &mut sub);
                run::check_disk(root, &machine, &mut sub);
                run::check_gpu(root, &machine, &mut sub);
            } else {
                run::check_no_dma(root, &machine, &mut sub);
            }
        }
        if case.esp_log {
            run::check_esp_log(&esp, expected, &mut sub);
        }
        if matches!(case.name, "uefi-platform" | "uefi-pci-observe") {
            let trace = (case.name == "uefi-pci-observe").then(|| outcome.lines.join("\n"));
            crate::board::check_qemu(&esp.join("AID"), &mut sub, trace.as_deref());
        }
        if matches!(case.name, "uefi-pci-observe" | "uefi-standalone")
            && (outcome.event("its").is_some()
                || outcome.event("smmu").is_some()
                || outcome
                    .events_named("proc-spawn")
                    .any(|e| e.get("name") == Some("pcid"))
                || case.name == "uefi-standalone" && outcome.event("pci-read").is_some())
        {
            sub.error(
                "AID-BRD-0001",
                "в режиме наблюдения запущена настройка PCIe или чтение без списка UEFI",
            );
        }
        if case.ramtest {
            run::check_ramtest(&esp, &mut sub);
        }
        if case.qr {
            run::check_qr(root, &qr_dir, &outcome, case.qr_expect, &mut sub);
        }
        if !case.order.is_empty()
            && let Some(why) = run::order_problem(&outcome.events, case.order)
        {
            sub.error("AID-TST-0016", why);
        }
        let mut failures = Vec::new();
        if case.selftest == "serror"
            && (outcome.events_named("init").any(|e| e.get("exit").is_some())
                || outcome.event("proc-exit").is_some()
                || outcome.event("exception-msg").is_some())
        {
            failures.push("SError ошибочно передан обработчику процесса".to_string());
        }
        if case.service.is_some_and(|s| s.power_by == "shell")
            && let Err(why) = check_services(case.name, &outcome.events)
        {
            failures.push(why.into());
        }
        if let Err(why) = check_smp(&outcome.events) {
            failures.push(why.into());
        }
        if let Err(why) = check_boot_stack(&outcome.events) {
            sub.error("AID-RUN-0006", why);
        }
        if let Err(why) = check_vm_steps(case.name, &outcome.events) {
            failures.push(why.into());
        }
        if let Err(why) = check_file_views(case.name, &outcome.events) {
            failures.push(why.into());
        }
        if let Err(why) = workloads::check(case.name, &outcome.events) {
            failures.push(why.into());
        }
        for f in sub
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
        {
            failures.push(format!("{} {}", f.code, f.message));
            failures.extend(f.details.iter().map(|d| format!("  {d}")));
        }
        for (event, key, want) in case.expect {
            let got: Vec<&str> = outcome
                .events_named(event)
                .filter_map(|e| e.get(key))
                .collect();
            if !got.contains(want) {
                let got = if got.is_empty() {
                    "—".to_string()
                } else {
                    got.join(", ")
                };
                failures.push(format!("ожидалось {event}.{key}={want}, получено {got}"));
            }
        }
        if std_files && let Err(why) = check_std(&outcome.events) {
            failures.push(why.into());
        }
        if matches!(case.name, "wasm-services" | "service-wasm")
            && let Err(why) = check_wasm(case.name, &outcome.events)
        {
            failures.push(why.into());
        }
        if let Some(symbol) = case.crash_symbol {
            let found = matches!(data.get("backtrace"), Some(Json::Arr(frames))
                if frames.iter().any(|f| matches!(f, Json::Str(s) if s.contains(symbol))));
            if !found {
                failures.push(format!("в бэктрейсе нет «{symbol}»"));
            }
        }
        let secs = started.elapsed().as_secs_f32();
        if failures.is_empty() {
            let what = match expected {
                Expected::Clean => run::boot_summary(&outcome),
                Expected::MissingConsole => {
                    "отказ init из-за отсутствующей консоли сохранён на ESP".to_string()
                }
                Expected::Service(spec) => run::service_summary(spec),
                Expected::Watchdog => {
                    "сторож среды сработал: сводка, хвост самописца и итог напечатаны".to_string()
                }
                _ => "сбой самопроверки пойман и символизирован, как ожидалось".to_string(),
            };
            r.ok(
                &format!("кейс {}", case.name),
                format!("{what} · {secs:.1} с"),
            );
        } else {
            // Провалы, о которых сообщили сами программы EL0 (init печатает «ПРОВАЛ: …»).
            failures.extend(
                outcome
                    .events_named("user")
                    .filter_map(|e| e.get("text"))
                    .filter(|t| t.starts_with("ПРОВАЛ") || t.contains("завершился с кодом"))
                    .take(8)
                    .map(|t| format!("программа: {t}")),
            );
            failures.extend(
                outcome
                    .lines
                    .iter()
                    .rev()
                    .take(4)
                    .rev()
                    .map(|l| format!("лог: {l}")),
            );
            r.error("AID-TST-0002", format!("кейс {} не прошёл", case.name))
                .details = failures.clone();
        }
        results.push(
            Json::obj()
                .with("case", case.name)
                .with("ok", failures.is_empty())
                .with("cpu", case.cpu)
                .with("level", level.name())
                .with("profile", if release { "release" } else { "debug" })
                .with("machine", run::machine_json(&machine, &image))
                .with("seconds", format!("{secs:.2}"))
                .with("data", data),
        );
    }
    r.data = Json::obj()
        .with("qemu", format!("{}.{}.{}", ver.0, ver.1, ver.2))
        .with("expected", cases.iter().map(|c| Json::from(c.name)).collect::<Vec<_>>())
        .with("filtered", only.is_some())
        .with("cases", results);
    r
}

/// Свидетельство ядра: оба клиента ФС живы одновременно. Выходы
/// сопоставляются с текущим использованием слота, в том числе при trap.
fn check_wasm(case: &str, events: &[qemu::Event]) -> Result<(), &'static str> {
    let files = case == "wasm-services";
    let expected: &[(&str, &str)] = if files {
        &[("8", "0"), ("8", "0"), ("5", "125"), ("4", "0"), ("4", "124"), ("4", "125"), ("4", "37")]
    } else {
        &[("5", "0"), ("5", "130"), ("5", "124"), ("5", "0")]
    };
    let mut active = HashMap::new();
    let mut count = 0;
    for event in events {
        let Some(pid) = event.get("pid") else { continue };
        match event.name.as_str() {
            "proc-create" | "proc-spawn" if active.contains_key(pid) => {
                return Err("WASI: повторное занятие слота без выхода");
            }
            "proc-spawn" if event.get("name") == Some("wasm") => {
                let &(caps, code) = expected.get(count).ok_or("WASI: лишний процесс")?;
                let peers = usize::from(files && count == 1);
                if active.len() != peers || event.get("caps") != Some(caps) {
                    return Err("WASI: неверный набор прав или порядок запуска клиентов");
                }
                active.insert(pid, code);
                count += 1;
            }
            "proc-exit" => {
                if let Some(code) = active.remove(pid)
                    && (event.get("code") != Some(code) || event.get("leaked_pages") != Some("0"))
                {
                    return Err("WASI: неожиданный код выхода или незакрытые страницы");
                }
            }
            _ => {}
        }
    }
    if !active.is_empty() || count != expected.len() {
        return Err("WASI: неполный набор процессов");
    }
    Ok(())
}

/// Три запуска с каталогом, один без него, потоки и терминал. Строки
/// программы не подтверждают ни передачу прав, ни её завершение.
fn check_std(events: &[qemu::Event]) -> Result<(), &'static str> {
    let mut gifts = ["5", "5", "5", "4", "7", "5"].into_iter();
    let mut active = None;
    for e in events {
        match e.name.as_str() {
            "proc-spawn" | "proc-create" if active.is_some() && e.get("pid") == active => {
                return Err("std::fs: повторное использование pid без завершения клиента");
            }
            "proc-spawn" if e.get("name") == Some("stdcheck") => {
                let caps = gifts.next().ok_or("std::fs: лишний запуск клиента")?;
                if active.is_some() || e.get("caps") != Some(caps) {
                    return Err("std::fs: неверный порядок или набор прав клиента");
                }
                active = Some(e.get("pid").ok_or("std::fs: нет pid клиента")?);
            }
            "proc-exit" if active.is_some() && e.get("pid") == active => {
                if e.get("code") != Some("0") || e.get("leaked_pages") != Some("0") {
                    return Err("std::fs: ошибка или утечка страниц в клиенте");
                }
                active = None;
            }
            _ => {}
        }
    }
    if active.is_some() || gifts.next().is_some() {
        return Err("aid-std: нет полного цикла записи, чтения, RAM-ФС, отказа, потоков и терминала");
    }
    Ok(())
}

/// У нового сеанса новый процесс fs. Учитываем только события ядра.
/// Обычная оболочка получает 11 дескрипторов. На выбранном
/// терминале ей добавляется ровно одна запечатанная ссылка.
fn check_session_files(case: &str, events: &[qemu::Event]) -> Result<(), &'static str> {
    let (epochs, others) = match case {
        "service-mixed" | "kvm-mixed" | "service-uart-rearm" | "kvm-uart-rearm" => (1, 1),
        "service-files" => (2, 1),
        "service-files-stop" | "service-files-sak" | "service-files-uefi" => (2, 0),
        "service-files-three" => (1, 3),
        _ => return Ok(()),
    };
    let (mut mounts, mut clients, mut plain) = (0, 0, 0);
    let mut active = None;
    for e in events {
        match e.name.as_str() {
            "proc-create" | "proc-spawn" if active.is_some() && e.get("pid") == active => {
                return Err("RAM-ФС: pid тома переиспользован до его завершения");
            }
            "proc-spawn" if e.get("name") == Some("fs") => {
                if active.is_some() || e.get("caps") != Some("3") {
                    return Err("RAM-ФС: одновременно два тома или неверный набор прав");
                }
                active = Some(e.get("pid").ok_or("RAM-ФС: нет pid процесса")?);
                mounts += 1;
            }
            "proc-spawn" if e.get("name") == Some("shell") => match e.get("caps") {
                Some("11") => plain += 1,
                Some("12") if active.is_some() && clients + 1 == mounts => clients += 1,
                _ => return Err("RAM-ФС: ожидалась одна оболочка со ссылкой на том"),
            },
            "proc-exit" if active.is_some() && e.get("pid") == active => {
                if e.get("code") != Some("0") || e.get("leaked_pages") != Some("0") {
                    return Err("RAM-ФС: том не освободил память или завершился с ошибкой");
                }
                active = None;
            }
            _ => {}
        }
    }
    if (mounts, clients, plain) != (epochs, epochs, others) || active.is_none() {
        return Err("RAM-ФС: число томов и сеансов не совпало со сценарием");
    }
    Ok(())
}

/// Учитываем начала и исходы по событиям ядра. Строки о проверке
/// полномочий принимает только от программы, которая сделала вызов.
fn check_services(name: &str, events: &[qemu::Event]) -> Result<(), &'static str> {
    check_session_files(name, events)?;
    let count = |program: &str| {
        events
            .iter()
            .filter(|e| e.name == "proc-spawn" && e.get("name") == Some(program))
            .count()
    };
    let reports = |program: &str, value: &str| {
        events
            .iter()
            .filter(|e| {
                e.name == "user" && e.get("name") == Some(program) && e.get("text") == Some(value)
            })
            .count()
    };
    let batches = if name == "service-reboot-log" { 2 } else { 1 };
    let supervisor_restarts = usize::from(name == "service-supervisor-restart");
    let device_restarts = usize::from(name == "service-devmgr-restart");
    let supervisors = batches + supervisor_restarts;
    let managers = supervisors + device_restarts;
    if count("supervisor") != supervisors
        || reports("supervisor", "@supervisor ready=1 claim=0") != supervisors
        || count("devmgr") != managers
        || reports("devmgr", "@devmgr ready=1 claim=1 dma=0 power=0") != managers
    {
        return Err("надзор: не подтверждены запуски и границы прав supervisor/devmgr");
    }
    let first = |program: &str| {
        events
            .iter()
            .position(|e| e.name == "proc-spawn" && e.get("name") == Some(program))
    };
    if !matches!((first("supervisor"),first("tty"),first("devmgr")), (Some(s),Some(t),Some(d)) if s<t && t<d)
    {
        return Err("надзор: порядок запуска supervisor, tty и devmgr нарушен");
    }
    for (program, n) in [
        ("supervisor", supervisor_restarts),
        ("devmgr", device_restarts),
    ] {
        if n == 0 {
            continue;
        }
        let start = first(program).ok_or("надзор: нет проверяемой службы")?;
        let pid = events[start].get("pid").ok_or("надзор: нет pid")?;
        let exited = events[start + 1..]
            .iter()
            .take_while(|e| {
                e.name != "proc-spawn"
                    || (e.get("pid") != Some(pid) && e.get("name") != Some(program))
            })
            .any(|e| {
                e.name == "proc-exit"
                    && e.get("pid") == Some(pid)
                    && e.get("code") == Some("95")
                    && e.get("leaked_pages") == Some("0")
            });
        if !exited {
            return Err("надзор: старое поколение не завершилось без утечек до повторного запуска");
        }
    }
    if device_restarts != 0
        && (count("tty") != 1
            || count("uart") != 1
            || reports("devmgr", "@devmgr fault=after-claim") != 1
            || reports("supervisor", "@supervisor reconnect=devmgr") != 1)
    {
        return Err("надзор: при потере devmgr должен смениться только менеджер");
    }
    if name == "service-vcon-reset"
        && (count("tty") != 1 || count("vcon") != 2 || count("uart") != 1
            || reports("supervisor", "@driver-stop reason=reset-failed") != 1
            || reports("init", "@init-queue reset=1 previous=returned") != 1)
    {
        return Err("надзор: сбросить очередь и сменить только vcon");
    }
    if supervisor_restarts != 0
        && (count("tty") != 2
            || count("vcon") != 2
            || reports("supervisor", "@supervisor fault=after-ready") != 1
            || reports("init", "@init-restart service=supervisor") != 1
            || reports("init", "@init-queue reset=1 previous=returned") != 1)
    {
        return Err("надзор: нет возврата очереди virtio-console после сброса того же транспорта");
    }
    Ok(())
}

/// Ранний замер должен предшествовать запуску вторичных ЦП.
/// Сводка при выходе init учитывает и его (ADR 119).
fn check_boot_stack(events: &[qemu::Event]) -> Result<(), &'static str> {
    let mut early = None;
    let mut measured = false;
    for event in events {
        let num = |key| event.get(key).and_then(|v| v.parse::<u64>().ok());
        match event.name.as_str() {
            "stack-bsp" => {
                let used = num("used").ok_or("нет глубины загрузочного стека")?;
                let size = num("size").ok_or("нет размера загрузочного стека")?;
                if early.is_some() || used == 0 || used >= size {
                    return Err("некорректный или повторный замер стека BSP");
                }
                early = Some((used, size));
            }
            "smp-plan" if early.is_none() => return Err("подготовка SMP без замера стека BSP"),
            "stack" => {
                let (used, size) = early.ok_or("нет раннего замера стека BSP")?;
                if measured
                    || num("size") != Some(size)
                    || num("peak").is_none_or(|p| p < used || p >= size)
                {
                    return Err("пик стека расходится с ранним замером BSP");
                }
                measured = true;
            }
            "init" if event.get("exit").is_some() && !measured => {
                return Err("нет сводки стеков при выходе init");
            }
            "done" => {
                early = None;
                measured = false;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Независимая сверка журналов обеих фаз S9, включая повторную
/// загрузку. Отказ до CPU_ON не может увеличить число удержанных стеков.
fn check_smp(events: &[qemu::Event]) -> Result<(), &'static str> {
    fn num(e: &qemu::Event, key: &str) -> Result<u64, &'static str> {
        e.get(key)
            .and_then(|v| v.parse().ok())
            .ok_or("SMP: отсутствует числовое поле")
    }
    let mut rolled = 0u128;
    let mut plan = None;
    for e in events {
        match e.name.as_str() {
            "smp-rollback" => {
                let index = u32::try_from(num(e, "index")?).map_err(|_| "SMP: неверное ЦП-ядро")?;
                let bit = 1u128.checked_shl(index).ok_or("SMP: неверное ЦП-ядро")?;
                if rolled & bit != 0
                    || plan.is_some()
                    || e.get("restored") != Some("1")
                    || num(e, "before")? != num(e, "after")?
                {
                    return Err("SMP: кадры не возвращены или нарушен порядок отката");
                }
                rolled |= bit;
            }
            "smp-plan" => {
                let prepared = num(e, "prepared")?;
                let refused = num(e, "refused")?;
                if plan.is_some()
                    || num(e, "sealed")? != 1
                    || num(e, "guards")? != prepared
                    || refused != u64::from(rolled.count_ones())
                {
                    return Err("SMP: неверная фаза, число стеков или защитных областей");
                }
                plan = Some((prepared, refused));
            }
            "smp" => {
                let (prepared, refused) = plan.take().ok_or("SMP: запуск без закрытого плана")?;
                let online = num(e, "online")?;
                let held = num(e, "held")?;
                if online == 0
                    || (online - 1).checked_add(held) != Some(prepared)
                    || refused.checked_add(held) != Some(num(e, "failed")?)
                {
                    return Err(
                        "SMP: расходятся числа подготовленных, запущенных и удержанных стеков",
                    );
                }
                rolled = 0;
            }
            _ => {}
        }
    }
    if rolled != 0 || plan.is_some() {
        return Err("SMP: нет итога запуска");
    }
    Ok(())
}

fn check_file_views(name: &str, events: &[qemu::Event]) -> Result<(), &'static str> {
    if !events
        .iter()
        .any(|e| e.name == "init" && e.get("exit").is_some())
    {
        return Ok(());
    }
    let mut evict = events.iter().filter(|e| e.name == "@pager-evict");
    let event = evict
        .next()
        .ok_or("нет результата вытеснения чистых страниц")?;
    if evict.next().is_some()
        || event.get("readers") != Some("2")
        || ["ring", "dirty_busy", "retry"]
            .iter()
            .any(|k| event.get(k) != Some("1"))
    {
        return Err("нет подтверждения повторного чтения или сохранности грязной страницы");
    }
    let disk = match name {
        "fat32-write" | "kvm-fat32-write" => Some("fat32"),
        "exfat-write" | "kvm-exfat-write" => Some("exfat"),
        _ => None,
    };
    let mut seen = [false; 2];
    for event in events.iter().filter(|e| e.name == "@file-view") {
        let index = match event.get("volume") {
            Some("ram") => 0,
            Some(v) if Some(v) == disk => 1,
            _ => return Err("неожиданный том проверки файловых отображений"),
        };
        if seen[index]
            || event.get("readers") != Some("2")
            || ["write", "window", "resize", "append", "rename"]
                .iter()
                .any(|k| event.get(k) != Some("1"))
        {
            return Err("неполный или повторный отчёт файловых отображений");
        }
        seen[index] = true;
    }
    if seen != [true, disk.is_some()] {
        return Err("не проверены все изменяемые тома");
    }
    Ok(())
}

fn check_reclaim(exercise: bool, events: &[qemu::Event]) -> Result<(), &'static str> {
    let mut reports = events.iter().filter(|e| e.name == "vm-reap");
    let r = reports.next().ok_or("нет сводки разбора VM")?;
    if reports.next().is_some() {
        return Err("сводка разбора VM повторилась");
    }
    let n = |key| {
        r.get(key)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("нет числового поля разбора VM")
    };
    let (started, done, steps) = (n("started")?, n("completed")?, n("steps")?);
    let (windows, peak, late) = (n("windows")?, n("peak_ns")?, n("over_10us")?);
    let (returned, armed, fired) = (n("returns")?, n("armed")?, n("fired")?);
    // Завершение процесса открывает окно, если на том же ЦП уже
    // разбирается другой процесс. Последний шаг очереди окна не открывает.
    if started != done
        || done > steps
        || (steps == 0) != (started == 0)
        || windows > steps.saturating_sub(1)
        || windows < steps - done
        || late > steps
        || (late != 0) != (peak > 10_000)
        || returned > windows
        || armed > returned
        || fired.checked_add(n("cancelled")?) != Some(armed)
    {
        return Err("не сходится баланс отложенного разбора VM и его таймеров");
    }
    if exercise && (fired == 0 || returned == 0) {
        return Err("нет подтверждения работы EL0 и прерывания таймера между шагами разбора VM");
    }
    Ok(())
}

/// Сводка нужна у каждого завершённого init. В службе и при ранней
/// панике выхода init нет. Контрольная загрузка требует IRQ на том же
/// ЦП и явного прерывания незавершённой операции завершением процесса.
fn check_vm_steps(name: &str, events: &[qemu::Event]) -> Result<(), &'static str> {
    let exercise = matches!(name, "vm-steps-4k" | "vm-steps-16k");
    if !exercise
        && !events
            .iter()
            .any(|e| e.name == "init" && e.get("exit").is_some())
    {
        return Ok(());
    }
    let mut tlbi = events.iter().filter(|e| e.name == "vm-tlbi");
    let t = tlbi.next().ok_or("нет сводки сбросов TLB при разборе")?;
    let read = |key| t.get(key).and_then(|v| v.parse::<u64>().ok());
    if tlbi.next().is_some()
        || !matches!((read("flushes"),read("joined")), (Some(f),Some(j))
        if (f!=0 || j==0) && (!exercise || j!=0))
    {
        return Err("нет подтверждения сбросов TLB при разборе");
    }
    let mut reports = events.iter().filter(|e| e.name == "vm-work");
    let r = reports.next().ok_or("нет сводки операций VM")?;
    if reports.next().is_some() {
        return Err("сводка операций VM повторилась");
    }
    let n = |key| {
        r.get(key)
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("нет числового поля операции VM")
    };
    let (started, done, cancelled) = (n("started")?, n("completed")?, n("cancelled")?);
    let (steps, windows, late) = (n("steps")?, n("windows")?, n("over_10us")?);
    let peak = n("peak_ns")?;
    let (probes, timers, rollbacks) = (n("probes")?, n("timers")?, n("rollbacks")?);
    if done.checked_add(cancelled) != Some(started)
        || done.checked_add(windows) != Some(steps)
        || late > steps
        || (late != 0) != (peak > 10_000)
        || rollbacks > started
        || probes > timers
        || probes > windows
    {
        return Err("не сходится баланс шагов и завершений VM");
    }
    if exercise && (probes == 0 || cancelled != 1 || rollbacks == 0 || windows == 0 || peak == 0) {
        return Err("нет подтверждения прерывания, отката или отмены операции VM");
    }
    if !exercise && probes != 0 {
        return Err("проверочный таймер VM сработал вне своего сценария");
    }
    check_reclaim(exercise, events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ram_disk_requires_a_new_server_for_each_session() {
        let line = |s: &str| qemu::Event::parse(s).unwrap();
        let start = [
            line("@aid:proc-spawn pid=6 name=fs caps=3"),
            line("@aid:proc-spawn pid=7 name=shell caps=12"),
            line("@aid:proc-spawn pid=8 name=shell caps=11"),
            line("@aid:proc-exit pid=7 code=0 leaked_pages=0"),
            line("@aid:proc-exit pid=6 code=0 leaked_pages=0"),
            line("@aid:proc-spawn pid=6 name=fs caps=3"),
            line("@aid:proc-spawn pid=7 name=shell caps=12"),
        ];
        let check = |events: &[qemu::Event]| check_session_files("service-files", events);
        assert!(check(&start).is_ok());
        assert!(check(&start[..5]).is_err());
        for (i, event) in [
            (0, "@aid:proc-spawn pid=6 name=fs caps=4"),
            (1, "@aid:proc-spawn pid=7 name=shell caps=11"),
            (2, "@aid:proc-spawn pid=8 name=shell caps=12"),
            (4, "@aid:proc-exit pid=6 code=0 leaked_pages=1"),
            (4, "@aid:proc-exit pid=6 code=1 leaked_pages=0"),
            (4, "@aid:proc-exit pid=8 code=0 leaked_pages=0"),
            (5, "@aid:user name=shell text=\"fs ready\""),
        ] {
            let mut bad = start.clone();
            bad[i] = line(event);
            assert!(check(&bad).is_err());
        }
    }

    #[test]
    fn std_requires_each_kernel_exit_and_a_run_without_a_root() {
        let line = |s: &str| qemu::Event::parse(s).unwrap();
        let mut events = Vec::new();
        for n in [5, 5, 5, 4, 7, 5] {
            events.push(line(&format!("@aid:proc-spawn pid=2 name=stdcheck caps={n}")));
            events.push(line("@aid:proc-exit pid=2 code=0 leaked_pages=0"));
        }
        assert_eq!(check_std(&events), Ok(()));
        for n in 0..events.len() {
            assert!(check_std(&events[..n]).is_err());
        }
        for (i, event) in [
            (0, "@aid:user name=stdcheck text=\"@aid-std mode=write bytes=32\""),
            (1, "@aid:proc-exit pid=2 code=1 leaked_pages=0"),
            (3, "@aid:proc-exit pid=2 code=0 leaked_pages=1"),
            (5, "@aid:proc-exit pid=3 code=0 leaked_pages=0"),
            (6, "@aid:proc-spawn pid=2 name=stdcheck caps=5"),
            (8, "@aid:proc-spawn pid=2 name=stdcheck caps=6"),
            (11, "@aid:proc-exit pid=2 code=1 leaked_pages=0"),
        ] {
            let mut bad = events.clone();
            bad[i] = line(event);
            assert!(check_std(&bad).is_err());
        }
    }

    #[test]
    fn separate_services_require_kernel_events_and_attributed_checks() {
        let line = |s: &str| qemu::Event::parse(s).unwrap();
        let ok = [
            line("@aid:proc-spawn name=supervisor pid=1"),
            line("@aid:user name=supervisor text=\"@supervisor ready=1 claim=0\""),
            line("@aid:proc-spawn name=tty pid=2"),
            line("@aid:proc-spawn name=devmgr pid=3"),
            line("@aid:user name=devmgr text=\"@devmgr ready=1 claim=1 dma=0 power=0\""),
        ];
        assert_eq!(check_services("service-uart", &ok), Ok(()));
        assert_eq!(
            check_services("service-reboot-log", &[ok.clone(), ok.clone()].concat()),
            Ok(())
        );
        let mut bad = ok.clone();
        bad.swap(0, 2);
        assert!(check_services("service-uart", &bad).is_err());
        bad = ok.clone();
        bad[1] = line("@aid:user name=init text=\"@supervisor ready=1 claim=0\"");
        assert!(check_services("service-uart", &bad).is_err());
        assert!(check_services("service-supervisor-restart", &ok).is_err());

        let mut retry = ok.to_vec();
        retry.extend([
            line("@aid:user name=devmgr text=\"@devmgr fault=after-claim\""),
            line("@aid:proc-exit pid=3 code=95 leaked_pages=0"),
            line("@aid:user name=supervisor text=\"@supervisor reconnect=devmgr\""),
            ok[3].clone(),
            ok[4].clone(),
            line("@aid:proc-spawn name=uart pid=4"),
        ]);
        assert_eq!(check_services("service-devmgr-restart", &retry), Ok(()));
        retry[6] = line("@aid:proc-exit pid=3 code=95 leaked_pages=1");
        assert!(check_services("service-devmgr-restart", &retry).is_err());
        retry[6] = line("@aid:proc-exit pid=3 code=95 leaked_pages=0");
        retry.swap(6, 8);
        assert!(check_services("service-devmgr-restart", &retry).is_err());
    }

    #[test]
    fn file_views_require_each_volume_and_the_real_pager() {
        let init = qemu::Event::parse("@aid:init exit=0").unwrap();
        let user = |s: &str| {
            qemu::Event::parse_all(&format!("@aid:user name=init text=\"{s}\""))
                .pop()
                .unwrap()
        };
        let evict = user("@pager-evict readers=2 ring=1 dirty_busy=1 retry=1");
        let ram = "@file-view volume=ram readers=2 write=1 window=1 resize=1 append=1 rename=1";
        let disk = user(&ram.replace("ram", "fat32"));
        let event = [init.clone(), evict.clone(), user(ram), disk.clone()];
        assert!(check_file_views("fat32-write", &event).is_ok());
        assert!(check_file_views("kvm-fat32-write", &event).is_ok());
        assert!(check_file_views("kvm-exfat-write", &event).is_err());
        assert!(check_file_views("exfat-write", &event).is_err());
        assert!(check_file_views("fat32-write", &event[..3]).is_err());
        assert!(check_file_views("qemu", &event[..3]).is_ok());
        assert!(check_file_views("qemu", &[init.clone(), user(ram)]).is_err());
        assert!(
            check_file_views(
                "fat32-write",
                &[init.clone(), evict.clone(), disk.clone(), disk]
            )
            .is_err()
        );
        assert!(
            check_file_views(
                "qemu",
                &[init, evict, user(&ram.replace("resize=1", "resize=0"))]
            )
            .is_err()
        );
    }

    #[test]
    fn vm_reclaim_accounts_for_every_process_and_timer() {
        let line = "@aid:vm-reap started=2 completed=2 steps=18 windows=16 peak_ns=15201 over_10us=1 returns=8 armed=6 fired=5 cancelled=1";
        let check = |s: &str| check_reclaim(true, &[qemu::Event::parse(s).unwrap()]);
        assert_eq!(check(line), Ok(()));
        assert!(check(&line.replace("windows=16", "windows=17")).is_ok());
        for bad in [
            line.replace("completed=2", "completed=1"),
            line.replace("steps=18", "steps=1"),
            line.replace("steps=18", "steps=9"),
            line.replace("windows=16", "windows=15"),
            line.replace("windows=16", "windows=18"),
            line.replace("peak_ns=15201", "peak_ns=5201"),
            line.replace("returns=8", "returns=5"),
            line.replace("cancelled=1", "cancelled=2"),
            line.replace("fired=5", "fired=18446744073709551615"),
            line.replace("fired=5 cancelled=1", "fired=0 cancelled=6"),
        ] {
            assert!(check(&bad).is_err());
        }
        let r = qemu::Event::parse(line).unwrap();
        assert!(check_reclaim(false, &[]).is_err());
        assert!(check_reclaim(false, &[r.clone(), r]).is_err());
    }

    #[test]
    fn vm_accounting_requires_real_progress_and_cancellation() {
        let line = "@aid:vm-work started=12 completed=11 cancelled=1 steps=99 windows=88 peak_ns=15201 over_10us=10 timers=12 probes=9 rollbacks=1";
        let reap = "@aid:vm-reap started=1 completed=1 steps=8 windows=7 peak_ns=512 over_10us=0 returns=5 armed=3 fired=3 cancelled=0";
        let check = |s: &str| {
            check_vm_steps(
                "vm-steps-4k",
                &[
                    qemu::Event::parse(s).unwrap(),
                    qemu::Event::parse(reap).unwrap(),
                    qemu::Event::parse("@aid:vm-tlbi flushes=2 joined=5").unwrap(),
                ],
            )
        };
        assert_eq!(check(line), Ok(()));
        for bad in [
            line.replace("completed=11", "completed=10"),
            line.replace("windows=88", "windows=87"),
            line.replace("over_10us=10", "over_10us=0"),
            line.replace("probes=9", "probes=0"),
            line.replace("timers=12", "timers=7"),
            line.replace("rollbacks=1", "rollbacks=0"),
            line.replace("completed=11", "completed=18446744073709551615"),
        ] {
            assert!(check(&bad).is_err());
        }
        assert!(check_vm_steps("vm-steps-16k", &[]).is_err());
        assert!(
            check_vm_steps(
                "uefi-dt",
                &[qemu::Event::parse("@aid:init exit=0").unwrap()]
            )
            .is_err()
        );
    }

    #[test]
    fn boot_stack_peak_includes_early_frames_per_boot() {
        let line = |s: &str| qemu::Event::parse(s).unwrap();
        let boot = [
            line("@aid:stack-bsp used=22000 size=65536"),
            line("@aid:smp-plan sealed=1"),
            line("@aid:stack peak=23000 size=65536 core=1"),
            line("@aid:init exit=0"),
            line("@aid:done status=ok"),
        ];
        assert_eq!(
            check_boot_stack(&[boot.clone(), boot.clone()].concat()),
            Ok(())
        );
        assert_eq!(check_boot_stack(&boot[..2]), Ok(())); // служба без выхода init
        assert!(check_boot_stack(&boot[1..]).is_err());
        assert!(check_boot_stack(&[boot[0].clone(), boot[3].clone()]).is_err());
        for (i, text) in [
            (0, "@aid:stack-bsp used=0 size=65536"),
            (0, "@aid:stack-bsp used=65536 size=65536"),
            (2, "@aid:stack peak=21992 size=65536"),
            (2, "@aid:stack peak=23000 size=32768"),
            (2, "@aid:stack peak=65536 size=65536"),
            (2, "@aid:stack size=65536"),
        ] {
            let mut bad = boot.clone();
            bad[i] = line(text);
            assert!(check_boot_stack(&bad).is_err(), "{text}");
        }
    }

    #[test]
    fn smp_start_requires_prior_seal_and_accounts_for_every_stack() {
        let line = |s: &str| qemu::Event::parse(s).unwrap();
        let rollback = line("@aid:smp-rollback index=1 before=80 after=80 restored=1");
        let plan = line("@aid:smp-plan sealed=1 prepared=2 guards=2 refused=1");
        let started = line("@aid:smp online=3 failed=1 held=0");
        let ok = [rollback.clone(), plan.clone(), started.clone()];
        assert_eq!(check_smp(&ok), Ok(()));
        assert_eq!(check_smp(&[ok.clone(), ok.clone()].concat()), Ok(()));
        for (slot, changed) in [
            (0, "@aid:smp-rollback index=1 before=80 after=79 restored=1"),
            (1, "@aid:smp-plan sealed=0 prepared=2 guards=2 refused=1"),
            (1, "@aid:smp-plan sealed=1 prepared=2 guards=1 refused=1"),
            (2, "@aid:smp online=3 failed=1 held=1"),
            (2, "@aid:smp online=2 failed=1 held=0"),
        ] {
            let mut bad = ok.clone();
            bad[slot] = line(changed);
            assert!(check_smp(&bad).is_err());
        }
        assert!(check_smp(&[started, plan, rollback]).is_err());
        assert_eq!(
            check_smp(&[
                line("@aid:smp-plan sealed=1 prepared=3 guards=3 refused=0"),
                line("@aid:smp online=3 failed=1 held=1")
            ]),
            Ok(())
        );
    }

    #[test]
    fn counts_from_test_summary() {
        let line = "test result: FAILED. 6 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.17s";
        assert_eq!((count(line, "passed"), count(line, "failed")), (6, 2));
    }

    #[test]
    fn kvm_cases_are_explicit_and_separate_from_tcg() {
        assert!(!KVM_CASES.is_empty());
        assert!(KVM_CASES.iter().all(|c| c.cpu == "host" && !c.icount && !c.el2 && !c.debug_only));
        assert!(CASES.iter().all(|c| c.cpu != "host"));
        for c in KVM_CASES {
            assert_eq!(case_filter(KVM_CASES, c.name), Ok(vec![c.name]));
            assert!(case_filter(CASES, c.name).is_err());
        }
        assert!(case_filter(KVM_CASES, CASES[0].name).is_err());
    }

    #[test]
    fn wasm_requires_concurrent_clients_and_full_reclaim() {
        let lines = [
            "@aid:proc-spawn pid=4 name=wasm caps=8",
            "@aid:proc-spawn pid=5 name=wasm caps=8",
            "@aid:proc-exit pid=5 code=0 leaked_pages=0",
            "@aid:proc-exit pid=4 code=0 leaked_pages=0",
            "@aid:proc-spawn pid=4 name=wasm caps=5",
            "@aid:proc-exit pid=4 code=125 leaked_pages=0",
            "@aid:proc-spawn pid=4 name=wasm caps=4",
            "@aid:proc-exit pid=4 code=0 leaked_pages=0",
            "@aid:proc-spawn pid=4 name=wasm caps=4",
            "@aid:proc-exit pid=4 code=124 leaked_pages=0",
            "@aid:proc-spawn pid=4 name=wasm caps=4",
            "@aid:proc-exit pid=4 code=125 leaked_pages=0",
            "@aid:proc-spawn pid=4 name=wasm caps=4",
            "@aid:proc-exit pid=4 code=37 leaked_pages=0",
        ];
        let events: Vec<_> = lines.iter().filter_map(|s| qemu::Event::parse(s)).collect();
        assert_eq!(check_wasm("wasm-services", &events), Ok(()));
        for (index, value) in [
            (1, "@aid:proc-spawn pid=4 name=wasm caps=8"),
            (3, "@aid:proc-exit pid=4 code=0 leaked_pages=1"),
            (5, "@aid:proc-exit pid=4 code=0 leaked_pages=0"),
            (9, "@aid:proc-exit pid=4 code=0 leaked_pages=0"),
            (10, "@aid:proc-spawn pid=4 name=wasm caps=5"),
        ] {
            let mut bad = events.clone();
            bad[index] = qemu::Event::parse(value).unwrap();
            assert!(check_wasm("wasm-services", &bad).is_err());
        }
        assert!(check_wasm("wasm-services", &events[..13]).is_err());
    }

    #[test]
    fn case_filter_takes_known_names_and_refuses_typos() {
        let (a, b) = (CASES[0].name, CASES[CASES.len() - 1].name);
        assert_eq!(case_filter(CASES, &format!("{a}, {b},")), Ok(vec![a, b]));
        assert_eq!(case_filter(CASES, ""), Ok(vec![]));
        assert_eq!(case_filter(CASES, &format!("{a},нет-такого")), Err(vec!["нет-такого".to_string()]));
    }
}
