// SPDX-License-Identifier: Apache-2.0
//! aidctl — отладочная утилита AID (debugCLI, раздел 18.7 AID-Kernel-Design.md).
//!
//! Контракт: отчёт для человека или JSON (`--json`); находки со стабильными
//! кодами (`aidctl explain <код>`); коды выхода: 0 — порядок, 1 — есть ошибки,
//! 2 — ошибка использования, 3 — сбой самой утилиты. Последний отчёт —
//! `target/aidctl/last-report.json`.

mod audit;
mod board;
mod catalog;
mod diag;
mod doctor;
mod elf;
mod esp;
mod fat;
mod gdb;
mod json;
mod kbuild;
mod lab;
mod matrix;
mod qemu;
mod report;
mod run;
mod runtime;
mod screen;
mod symbolize;
mod test;
mod trace;
mod util;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use aid_hwgraph::IsaLevel;

use crate::json::Json;
use crate::report::Report;
use crate::run::RunOptions;

const USAGE: &str = "\
Использование: aidctl [--json] <команда> [параметры]

Команды:
  doctor                    проверить окружение: Rust, цель ядра, QEMU, gdb, память
  check                     быстро: модульные тесты, clippy (ядро и хост), unsafe-audit
  build [--level a0..a3|all] [--release]
                            собрать образы arm64 Image в target/aid/
  run [параметры машины]    собрать и запустить ядро в QEMU virt
  console [--kvm] [--smp N] открыть оболочку на UART, выход через poweroff или Ctrl+A, x
  board КАТАЛОГ [--log ФАЙЛ] сверить ACPI.BIN, PLATFORM.BIN, BOARD.DTB и наблюдения ECAM
  host МЕТКА [--board JSON]  состояние Linux; сопоставить с отдельным отчётом aidctl board
  esp [--level L] [--release] [--out КАТАЛОГ] [--append \"параметры\"]
                            ESP для настоящей платы (UEFI, раздел 5.1): aid-boot, ядро и
                            пакет — скопировать на раздел FAT32 (карта, флешка, NVMe)
  compare-esp ПЕРВЫЙ ВТОРОЙ побайтно сверить все пять файлов двух сборок ESP
  image КАТАЛОГ --out ФАЙЛ  новый обычный файл диска MBR с FAT32 из каталога ESP
  run all [--release]       doctor + check + сборка всех уровней + матрица QEMU
  record МЕТКА [--repeat N] -- КОМАНДА
                            сохранить серию запусков, состав исходников, конфигурации и метрики
  compare БАЗА СЕРИЯ        сравнить две серии на одинаковой конфигурации
  verify МЕТКА [--suite all|integ|kvm|kvm-release|sdk|wasm|wasm-kvm|release|a2] [--require-clean]
                            сверить целостность серии и полный набор сценариев без пропусков
                            a2 требует --image ФАЙЛ: сверка с проверенным в QEMU образом платы
  fuzz [--seed N] [--time СЕК] [--iters M] [--threads T] [параметры машины]
                            прогнать фаззер системных вызовов (user/fuzz) дольше и по
                            зерну из строки @fuzz: пересобирает его с AID_FUZZ_* и запускает
  test [unit|integ]         модульные тесты хоста и/или интеграционная матрица TCG
  test kvm                  отдельный прогон KVM на Linux arm64 (требуется EDK2)
  test sdk|wasm|wasm-kvm    только матрица встроенного примера внешнего SDK или Wasmi
  gdb [параметры машины]    QEMU на паузе и gdb с символами ядра
  symbolize <адрес>… [--level L] [--release] [--exact]
                            адреса из @aid:bt → функция и строка (вычитает 4)
  lab bench [--debug] [--profile] [--save] [--level L]
                            AID Labs: замер в инструкциях (QEMU -icount) — IPC, кольца,
                            --profile — гистограммы; release по умолчанию; --save — базовая линия
  lab trace ipc|ring|ipccap|ringipc|sys [--debug] [--level L] [--limit N]
                            AID Labs: пошаговая трасса окна — раскладка по функциям и строкам
  qr <видео|снимки>… [--session 0xНОМЕР] [--out ФАЙЛ]
                            журнал ядра из QR-кодов с экрана платы (ADR 049) → LOG-QR.TXT
  trace [журнал…] [--out ФАЙЛ]
                            записи @aid:trace (хвост самописца, ADR 053) → трасса Chrome
                            для ui.perfetto.dev (по умолчанию — из last-report.json)
  diag [журнал…]            аварийные сводки ядра (@aid:diag, ADR 060) таблицами — из порта,
                            LOG.TXT, журнала из QR (по умолчанию — из last-report.json)
  unsafe-audit              бюджет unsafe и комментарии SAFETY
  explain [код]             объяснить код находки; без кода — список

Параметры машины:
  --cpu МОДЕЛЬ (cortex-a53)   --smp N (4)   --clusters N   --gic 2|3 (3)
  --kvm (Linux arm64 с /dev/kvm, ЦП host, вход в EL1, несовместим с --icount)
  --numa N (N равных узлов NUMA, число ЦП-ядер и МиБ делится на N)
  --el1 (вход в EL1, без EL2)   --mem МиБ (512)   --level a0..a3 (по модели ЦП)
  --release   --selftest brk,irq,lpi,smmu,panic,undef,stackend,stackguard|none   --halt   --timeout СЕК (150)
  --uefi (через EDK2 и aid-boot, ESP из каталога — путь платы, раздел 5.1)
  AID_QEMU — путь к QEMU, AID_QEMU_EFI — путь к файлу прошивки EDK2.
  --acpi (путь UEFI, прошивка в режиме ACPI: дерево строит aid-boot из таблиц, ADR 044)
  --service (aid.init=service: без проверок init, оболочка на UART; сценарий — в порт)
  --smmu (SMMUv3 и устройство edu на PCIe; с --selftest …,smmu — проверка DMA через домен)
  --rng (virtio-rng с ограничением на число байтов за один период)
  --net-pair (два virtio-net на изолированном концентраторе QEMU)
  --gpu (virtio-gpu, проверка контрольного кадра на экране QEMU)
  --keyboard (служба через UEFI, клавиатура virtio-input, ввод и проверка экрана ramfb)
  --usb-keyboard (тот же сценарий с USB HID через PCI xHCI и SMMUv3, нужен GICv3)
  --edu-pair (SMMUv3 и две функции edu с общим StreamID и DeviceID: aid.pci_rid_mask=0xfff8)
  --esp-log (путь UEFI с aid.log=esp: журнал ядра в ОЗУ, тёплая перезагрузка, aid-boot
             сохраняет его в AID/LOG.TXT на ESP — проверка записи журнала для настоящей платы)
  --qr (UEFI, журнал ESP, проверка QR с экрана; для длинной записи задайте --timeout 900)
  --verify-image ФАЙЛ (только run с --esp-log или --qr: перед запуском сравнить
                        свежий диск QEMU с указанным образом целиком, оригинал только читать)
  --icount (QEMU -icount shift=0: время гостя — инструкция за наносекунду; калибровка
            ЦП-ядер без шума TCG, ADR 052)
  --append \"параметры ядра\"

Коды выхода: 0 — порядок, 1 — есть ошибки, 2 — ошибка использования, 3 — сбой aidctl.";

/// Разбор параметров без внешних крейтов.
struct Args {
    items: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        match self.items.iter().position(|a| a == name) {
            Some(i) => {
                self.items.remove(i);
                true
            }
            None => false,
        }
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, String> {
        if let Some(i) = self.items.iter().position(|a| a == name) {
            if i + 1 >= self.items.len() {
                return Err(format!("{name}: нужно значение"));
            }
            let value = self.items.remove(i + 1);
            self.items.remove(i);
            return Ok(Some(value));
        }
        let prefix = format!("{name}=");
        Ok(self
            .items
            .iter()
            .position(|a| a.starts_with(&prefix))
            .map(|i| self.items.remove(i)[prefix.len()..].to_string()))
    }

    fn number(&mut self, name: &str, default: u32) -> Result<u32, String> {
        match self.value(name)? {
            Some(v) => v
                .parse()
                .map_err(|_| format!("{name}: ожидается число, получено «{v}»")),
            None => Ok(default),
        }
    }

    fn level(&mut self) -> Result<Option<IsaLevel>, String> {
        match self.value("--level")? {
            Some(v) => IsaLevel::parse(&v)
                .map(Some)
                .ok_or_else(|| format!("--level: неизвестный уровень «{v}» (a0..a3)")),
            None => Ok(None),
        }
    }

    /// Остаток — позиционные аргументы; неизвестный `--параметр` — ошибка.
    fn finish(self) -> Result<Vec<String>, String> {
        match self.items.iter().find(|a| a.starts_with("--")) {
            Some(opt) => Err(format!("неизвестный параметр {opt}")),
            None => Ok(self.items),
        }
    }
}

fn run_options(args: &mut Args, echo: bool) -> Result<RunOptions, String> {
    let defaults = qemu::Machine::default();
    let gic = match args.number("--gic", 3)? {
        g @ (2 | 3) => g as u8,
        g => return Err(format!("--gic: {g} (бывает 2 или 3)")),
    };
    // Флаги читаются один раз: разбор забирает аргументы.
    let edu_pair = args.flag("--edu-pair");
    let keyboard = match (args.flag("--keyboard"), args.flag("--usb-keyboard")) {
        (true, true) => return Err("выберите одну клавиатуру: --keyboard или --usb-keyboard".into()),
        (_, true) if gic != 3 => return Err("--usb-keyboard требует GICv3 с ITS".into()),
        (_, true) => Some(qemu::Keyboard::Usb),
        (true, _) => Some(qemu::Keyboard::Virtio),
        _ => None,
    };
    let esp_log = args.flag("--esp-log");
    let kvm = args.flag("--kvm");
    let cpu = match args.value("--cpu")? {
        Some(cpu) if kvm && cpu != "host" => return Err("--kvm требует --cpu host".into()),
        Some(cpu) => cpu,
        None if kvm => "host".into(),
        None => defaults.cpu,
    };
    let el2 = !args.flag("--el1") && cpu != "host";
    let icount = args.flag("--icount");
    if cpu == "host" && icount {
        return Err("--icount требует TCG и несовместим с KVM".into());
    }
    let machine = qemu::Machine {
        cpu,
        smp: args.number("--smp", defaults.smp)?,
        clusters: args.number("--clusters", 0)?,
        numa: args.number("--numa", 0)?,
        gic,
        secure: false,
        el2,
        mem_mib: args.number("--mem", defaults.mem_mib)?,
        append: args.value("--append")?.unwrap_or_default(),
        timeout: Duration::from_secs(u64::from(args.number("--timeout", 150)?)),
        serial: None,
        initrd: None,
        console: None,
        disk: None,
        rng: args.flag("--rng"),
        net_pair: args.flag("--net-pair"),
        gpu: args.flag("--gpu"),
        keyboard,
        uefi: None,
        smmu: args.flag("--smmu") || edu_pair || keyboard == Some(qemu::Keyboard::Usb),
        edu_pair,
        pci_bars: None,
        four_pci_roots: false,
        pci_port: None,
        reboot: false,
        acpi: args.flag("--acpi"),
        serial_steps: &[],
        screenshots: None,
        icount,
    };
    let qr = args.flag("--qr");
    if keyboard.is_some() && (machine.gpu || qr) {
        return Err("проверка экрана использует ramfb и монитор QEMU, несовместима с --gpu и --qr".into());
    }
    let release = args.flag("--release");
    let selftest = args.value("--selftest")?;
    if let Some(list) = &selftest
        && list.split(',').any(|s| s == "fbpanic")
        && (keyboard.is_none() || release || list != "fbpanic")
    {
        return Err("fbpanic требует клавиатуры, отладочного ядра и запуска без других самопроверок".into());
    }
    if machine.smp == 0 || machine.smp > 512 {
        return Err(format!("--smp: {} (1..512)", machine.smp));
    }
    if machine.gic == 2 && machine.smp > 8 {
        return Err("GICv2 поддерживает не больше 8 ЦП-ядер".to_string());
    }
    if machine.numa != 0 && (machine.numa > 64 || !machine.smp.is_multiple_of(machine.numa)
        || machine.mem_mib == 0 || !machine.mem_mib.is_multiple_of(machine.numa))
    {
        return Err("--numa требует 1..64 равных узлов по числу ЦП-ядер и МиБ".to_string());
    }
    Ok(RunOptions {
        level: args.level()?,
        release,
        selftest,
        halt: args.flag("--halt"),
        echo,
        uefi: args.flag("--uefi") || esp_log || machine.acpi || qr || keyboard.is_some(),
        esp_log: esp_log || qr,
        qr,
        service: args.flag("--service") || keyboard.is_some(),
        machine,
    })
}

/// В живой консоли вводом и выводом управляет сам QEMU.
fn console_options(mut args: Args, json: bool) -> Result<RunOptions, String> {
    if json || args.value("--timeout")?.is_some() {
        return Err("console работает до выхода из QEMU, без --json и --timeout".into());
    }
    let mut opts = run_options(&mut args, true)?;
    if !args.finish()?.is_empty() || opts.halt || opts.service || opts.esp_log || opts.machine.gpu {
        return Err("console запускает оболочку UART без автоматических сценариев".into());
    }
    let append = &mut opts.machine.append;
    if append.split_whitespace().any(|a| a.starts_with("aid.init=") || a.starts_with("aid.tty=")) {
        return Err("console задаёт aid.init и aid.tty самостоятельно".into());
    }
    *append = format!("{append} aid.init=service aid.tty=uart").trim().to_string();
    Ok(opts)
}

enum Outcome {
    Report(Report),
    Done(u8),
}

fn dispatch(root: &Path, mut args: Args, json: bool) -> Result<Outcome, String> {
    if args.items.is_empty() {
        println!("{USAGE}");
        return Ok(Outcome::Done(2));
    }
    let cmd = args.items.remove(0);
    let report = match cmd.as_str() {
        "record" | "compare" | "verify" | "host" => {
            let list = |cases: &[matrix::Case]| {
                cases.iter().map(|c| c.name).collect::<Vec<_>>().join(",")
            };
            let python = std::env::var_os("AIDCTL_PYTHON").unwrap_or_else(|| "python3".into());
            let mut child = Command::new(python);
            child.current_dir(root)
                .args(["-B", "tools/evidence.py"])
                .env("AIDCTL_BIN", std::env::current_exe().map_err(|e| e.to_string())?)
                .env("AIDCTL_EDK2", qemu::uefi_firmware().unwrap_or_default())
                .env("AIDCTL_TCG_MATRIX", list(matrix::CASES))
                .env("AIDCTL_KVM_MATRIX", list(matrix::KVM_CASES));
            if json {
                child.arg("--json");
            }
            let status = child.arg(&cmd).args(args.items).status()
                .map_err(|e| format!("{cmd}: не удалось запустить Python 3: {e}"))?;
            return Ok(Outcome::Done(status.code().and_then(|v| v.try_into().ok()).unwrap_or(3)));
        }
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            return Ok(Outcome::Done(0));
        }
        "doctor" => {
            args.finish()?;
            doctor::run(root)
        }
        "check" => {
            args.finish()?;
            check(root)
        }
        "build" => {
            let release = args.flag("--release");
            let levels = match args.value("--level")?.as_deref() {
                None => vec![IsaLevel::A0],
                Some("all") => IsaLevel::ALL.to_vec(),
                Some(v) => vec![
                    IsaLevel::parse(v)
                        .ok_or_else(|| format!("--level: неизвестный уровень «{v}»"))?,
                ],
            };
            args.finish()?;
            kbuild::run(root, &levels, release)
        }
        "qr" => {
            let out = args.value("--out")?;
            let session = args.value("--session")?;
            if let Some(raw) = session.as_deref() {
                let hex = raw
                    .strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .unwrap_or(raw);
                if hex.len() > 8 || hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--session ожидает шестнадцатеричный номер сеанса с экрана".into());
                }
            }
            let inputs = std::mem::take(&mut args.items);
            run::qr_decode(root, &inputs, out.as_deref(), session.as_deref())
        }
        "trace" => {
            let out = args.value("--out")?;
            let inputs = std::mem::take(&mut args.items);
            trace::run(root, &inputs, out.as_deref())
        }
        "diag" => {
            let inputs = std::mem::take(&mut args.items);
            diag::run(root, &inputs, !json)
        }
        "board" => {
            let log = args.value("--log")?.map(|s| root.join(s));
            let paths = args.finish()?;
            let [path] = paths.as_slice() else {
                return Err("команде board нужен один путь к каталогу AID".to_string());
            };
            board::run(&root.join(path), log.as_deref())
        }
        "compare-esp" => {
            let dirs = args.finish()?;
            let [a, b] = dirs.as_slice() else {
                return Err("для сравнения нужны два каталога ESP".into());
            };
            esp::compare(Path::new(a), Path::new(b))
        }
        "image" => {
            let dest = args
                .value("--out")?
                .ok_or("нужен --out с именем нового файла образа")?;
            let dirs = args.finish()?;
            let [input] = dirs.as_slice() else {
                return Err("нужен каталог с EFI и AID".into());
            };
            esp::image(Path::new(input), Path::new(&dest))
        }
        "esp" => {
            let release = args.flag("--release");
            let level = match args.value("--level")?.as_deref() {
                None => IsaLevel::A0,
                Some(v) => IsaLevel::parse(v)
                    .ok_or_else(|| format!("--level: неизвестный уровень «{v}»"))?,
            };
            let out = args.value("--out")?;
            let append = args.value("--append")?.unwrap_or_default();
            args.finish()?;
            run::esp(root, level, release, out.as_deref(), &append)
        }
        "console" => {
            use std::io::IsTerminal;
            let opts = console_options(args, json)?;
            if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
                return Err("console требует терминал ввода и вывода (через SSH используйте -t)".into());
            }
            run::console(root, &opts)
        }
        "run" if args.items.first().is_some_and(|a| a == "all") => {
            args.items.remove(0);
            let release = args.flag("--release");
            args.finish()?;
            run_all(root, release, !json)
        }
        "run" => {
            let image = args.value("--verify-image")?.map(PathBuf::from);
            let opts = run_options(&mut args, !json)?;
            if !args.finish()?.is_empty() {
                return Err("run: неожиданный позиционный аргумент".into());
            }
            if image.is_some() && !opts.esp_log {
                return Err("--verify-image требует --esp-log или --qr".into());
            }
            run::run(root, &opts, image.as_deref())
        }
        "fuzz" => {
            let seed = args.value("--seed")?;
            let time = args.value("--time")?;
            let iters = args.value("--iters")?;
            let threads = args.value("--threads")?;
            let opts = run_options(&mut args, !json)?;
            args.finish()?;
            fuzz_cmd(root, &opts, seed, time, iters, threads)?
        }
        "test" => {
            let release = args.flag("--release");
            let which = args.finish()?;
            if which.len() > 1 {
                return Err("test: выберите один набор (unit|integ|kvm|sdk|wasm|wasm-kvm)".into());
            }
            match which.first().map(String::as_str) {
                None => {
                    let mut r = Report::new("test");
                    r.absorb(test::unit(root));
                    r.absorb(test::integ(root, release, !json));
                    r
                }
                Some("unit") => test::unit(root),
                Some("integ") => test::integ(root, release, !json),
                Some("kvm") => test::kvm(root, release, !json),
                Some(suite @ ("sdk" | "wasm" | "wasm-kvm")) => {
                    test::applications(root, suite, release, !json)
                }
                Some(other) => {
                    return Err(format!("test: неизвестный набор «{other}» (unit|integ|kvm|sdk|wasm|wasm-kvm)"));
                }
            }
        }
        "gdb" => {
            let opts = run_options(&mut args, true)?;
            args.finish()?;
            gdb::run(root, &opts)
        }
        "symbolize" => {
            let level = args.level()?.unwrap_or(IsaLevel::A0);
            let release = args.flag("--release");
            let exact = args.flag("--exact");
            let raw = args.finish()?;
            if raw.is_empty() {
                return Err("symbolize: нужен хотя бы один адрес".to_string());
            }
            let mut addrs = Vec::new();
            for a in &raw {
                let v = symbolize::parse_hex(a)
                    .ok_or_else(|| format!("symbolize: «{a}» — не шестнадцатеричный адрес"))?;
                addrs.push(if exact { v } else { v.saturating_sub(4) });
            }
            symbolize_cmd(root, level, release, &addrs)
        }
        "lab" if args.items.first().is_some_and(|a| a == "bench") => {
            args.items.remove(0);
            let release = !args.flag("--debug");
            let save = args.flag("--save");
            let profile = args.flag("--profile");
            let level = args.level()?.unwrap_or(IsaLevel::A0);
            if !args.finish()?.is_empty() {
                return Err("lab bench: неожиданный аргумент".into());
            }
            lab::bench(root, level, release, save, profile)
        }
        "lab" if args.items.first().is_some_and(|a| a == "trace") => {
            args.items.remove(0);
            let release = !args.flag("--debug");
            let level = args.level()?.unwrap_or(IsaLevel::A0);
            let limit = args.number("--limit", 200_000)?;
            let which = args.finish()?;
            let scenario = match which.first().map(String::as_str) {
                Some(s) => lab::Scenario::parse(s)
                    .ok_or_else(|| {
                        format!("lab trace: неизвестное окно «{s}» (ipc|ring|ipccap|ringipc|sys)")
                    })?,
                None => {
                    return Err("lab trace: нужно окно — ipc, ring, ipccap, ringipc или sys".to_string());
                }
            };
            lab::trace(root, scenario, level, release, limit)
        }
        "lab" => return Err("lab: нужна подкоманда — bench или trace".to_string()),
        "unsafe-audit" => {
            args.finish()?;
            audit::run(root)
        }
        "explain" => return explain(&args.finish()?, json),
        other => return Err(format!("неизвестная команда «{other}»")),
    };
    Ok(Outcome::Report(report))
}

/// Быстрая проверка после правок: модульные тесты, clippy, unsafe-audit.
fn check(root: &Path) -> Report {
    let mut r = Report::new("check");
    r.absorb(test::unit(root));
    r.absorb(clippy(root));
    r.absorb(audit::run(root));
    r
}

fn clippy(root: &Path) -> Report {
    let mut r = Report::new("clippy");
    let jobs = util::jobs().to_string();
    // Списки — не руками: хост — участники рабочего пространства по умолчанию (`default-members`,
    // те же, что у модульных тестов), ядро и EL0 — ядро, библиотеки программ и все программы
    // пакета (`kbuild::PROGRAMS`). Ручной список пропускал новые крейты (`aid-mon`, `aid-uart`,
    // `aid-fbcon`…).
    let mut el0 = vec![
        "-p", "aid-nucleus", "-p", "aid-sys", "-p", "aid-launch",
        "-p", "aid-virtio", "-p", "aidfs-client",
    ];
    for (package, _) in kbuild::PROGRAMS {
        el0.extend(["-p", package]);
    }
    el0.extend(["--target", kbuild::TARGET]);
    let runs: [(&str, Vec<&str>); 3] = [
        ("хост", vec!["--all-targets"]),
        ("ядро и EL0", el0),
        (
            "загрузчик UEFI",
            vec!["-p", "aid-boot", "--target", kbuild::UEFI_TARGET],
        ),
    ];
    for (name, extra) in runs {
        let mut cmd = Command::new(util::cargo());
        cmd.current_dir(root)
            .args(["clippy", "-q", "-j", &jobs])
            .args(&extra)
            .args(["--", "-D", "warnings"]);
        let Some(out) = util::capture(&mut cmd) else {
            r.error(
                "AID-ENV-0001",
                format!("не удалось запустить {}", util::cargo()),
            );
            continue;
        };
        if out.status.success() {
            r.ok(&format!("clippy {name}"), "без замечаний");
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            r.error("AID-BLD-0005", format!("clippy {name}: есть замечания"))
                .details = util::error_lines(&stderr, 16);
        }
    }
    r
}

/// `aidctl fuzz`: прогнать фаззер системных вызовов (`user/fuzz`) по заданному зерну, дольше
/// и с рабочими потоками. Параметры доходят до программы переменными сборки (`AID_FUZZ_*`,
/// их читает `option_env!` в `user/fuzz` и `user/init`): их смена пересобирает обе программы.
/// Повтор падения — `aidctl fuzz --seed <зерно из строки @fuzz>`.
fn fuzz_cmd(
    root: &Path,
    base: &RunOptions,
    seed: Option<String>,
    time: Option<String>,
    iters: Option<String>,
    threads: Option<String>,
) -> Result<Report, String> {
    let secs = match &time {
        Some(t) => t
            .parse::<u64>()
            .map_err(|_| format!("--time: ожидается число секунд, получено «{t}»"))?,
        None => 2,
    };
    let budget_ms = secs.saturating_mul(1000).to_string();
    // SAFETY: aidctl однопоточен до сборки и запуска QEMU; переменные среды задаются процессу
    // до запуска дочернего cargo, других потоков, читающих среду, нет.
    unsafe {
        if let Some(s) = &seed {
            std::env::set_var("AID_FUZZ_SEED", s);
        }
        if time.is_some() {
            std::env::set_var("AID_FUZZ_BUDGET_MS", &budget_ms);
        }
        if let Some(i) = &iters {
            std::env::set_var("AID_FUZZ_ITERS", i);
        }
        if let Some(n) = &threads {
            std::env::set_var("AID_FUZZ_THREADS", n);
        }
    }
    let mut opts = base.clone();
    // init гоняет свои проверки (~10 с), затем фаззер — его бюджет; плюс запас загрузки.
    opts.machine.timeout = opts
        .machine
        .timeout
        .max(Duration::from_secs(secs.saturating_add(90)));
    let mut r = run::run(root, &opts, None);
    check_fuzz(&mut r);
    Ok(r)
}

/// Итог фаззера по журналу прогона: строка `@fuzz` без нарушений и — после выхода init —
/// нулевые счётчики объектов ядра (как в матрице: `run` их сам не сверяет).
fn check_fuzz(r: &mut Report) {
    let events: Vec<qemu::Event> = match r.data.get("log") {
        Some(Json::Arr(lines)) => lines
            .iter()
            .filter_map(|l| match l {
                Json::Str(s) => Some(qemu::Event::parse_all(s)),
                _ => None,
            })
            .flatten()
            .collect(),
        _ => Vec::new(),
    };
    let find = |name: &str, key: &str| {
        events
            .iter()
            .rev()
            .filter(|e| e.name == name)
            .find_map(|e| e.get(key).map(str::to_string))
    };
    let Some(seed) = find("@fuzz", "seed") else {
        r.error("AID-TST-0008", "нет строки @fuzz: фаззер не дошёл до итога");
        return;
    };
    let num = |key: &str| find("@fuzz", key).unwrap_or_else(|| "?".to_string());
    let mut problems = Vec::new();
    for key in ["odd", "bug"] {
        if num(key) != "0" {
            problems.push(format!("@fuzz {key}={}", num(key)));
        }
    }
    // Ни одного вызова — фаззер ничего не проверил (бюджет съели подготовка и зонды).
    if num("calls") == "0" {
        problems.push("@fuzz calls=0: ни одного вызова".to_string());
    }
    // Зонд кода выхода потока (F11): расхождения — код ещё не записан, а `Dead` уже виден.
    if let Some(m) = find("@fuzz-race", "mismatches").filter(|m| m != "0") {
        let probes = find("@fuzz-race", "probes").unwrap_or_else(|| "?".to_string());
        problems.push(format!(
            "гонка кода выхода потока: {m} из {probes} (THREAD_INFO: DEAD раньше кода — thread::mark_dead)"
        ));
    }
    if find("init", "exit").is_some() {
        for (name, key) in [
            ("caps", "revokers"),
            ("sched", "live_threads"),
            ("proc", "live"),
            ("proc", "leaked_pages"),
            ("vm", "memobjs"),
            ("objs", "channels"),
            ("objs", "timers"),
            ("objs", "rings"),
            ("objs", "sleeps"),
            ("objs", "polls"),
            ("objs", "ports"),
        ] {
            match find(name, key) {
                Some(v) if v == "0" => {}
                v => problems.push(format!(
                    "{name}.{key}={}",
                    v.unwrap_or_else(|| "—".to_string())
                )),
            }
        }
    }
    let summary = format!(
        "зерно {seed}, вызовов {}, потоков {}",
        num("calls"),
        num("threads")
    );
    if problems.is_empty() {
        r.ok(
            "фаззер",
            format!("{summary}: нарушений нет, счётчики объектов чистые"),
        );
    } else {
        r.error(
            "AID-TST-0008",
            format!("фаззер ({summary}): нарушения или утечки"),
        )
        .details = problems;
    }
}

fn run_all(root: &Path, release: bool, echo: bool) -> Report {
    let mut r = Report::new("run all");
    r.absorb(doctor::run(root));
    r.absorb(check(root));
    r.absorb(kbuild::run(root, &IsaLevel::ALL, release));
    if qemu::version().is_some() {
        r.absorb(test::integ(root, release, echo));
    }
    r
}

fn symbolize_cmd(root: &Path, level: IsaLevel, release: bool, addrs: &[u64]) -> Report {
    let mut r = Report::new("symbolize");
    let elf = root
        .join("target")
        .join("aid")
        .join(format!("{}.elf", kbuild::artifact_stem(level, release)));
    if !elf.is_file() {
        r.error(
            "AID-BLD-0002",
            format!("нет {} — сначала aidctl build", util::rel(root, &elf)),
        );
        return r;
    }
    if !symbolize::available() {
        r.error("AID-ENV-0005", "addr2line не найден");
        return r;
    }
    let texts = symbolize::lookup(root, &elf, addrs);
    let mut items = Vec::new();
    for (addr, text) in addrs.iter().zip(&texts) {
        r.ok(&format!("{addr:#x}"), text.clone());
        items.push(
            Json::obj()
                .with("addr", format!("{addr:#x}"))
                .with("symbol", text),
        );
    }
    r.data = Json::obj()
        .with("elf", util::rel(root, &elf))
        .with("frames", items);
    r
}

fn explain(codes: &[String], json: bool) -> Result<Outcome, String> {
    let entries: Vec<&catalog::Entry> = if codes.is_empty() {
        catalog::CATALOG.iter().collect()
    } else {
        let mut found = Vec::new();
        for code in codes {
            found.push(
                catalog::lookup(code)
                    .ok_or_else(|| format!("explain: неизвестный код «{code}»"))?,
            );
        }
        found
    };
    if json {
        let list: Vec<Json> = entries
            .iter()
            .map(|e| {
                Json::obj()
                    .with("code", e.code)
                    .with("title", e.title)
                    .with("why", e.why)
                    .with("fix", e.fix)
            })
            .collect();
        println!("{}", Json::Arr(list).pretty());
    } else if codes.is_empty() {
        for e in entries {
            println!("{}  {}", e.code, e.title);
        }
    } else {
        for e in entries {
            println!(
                "{} — {}\n  Почему: {}\n  Как исправить: {}\n",
                e.code, e.title, e.why, e.fix
            );
        }
    }
    Ok(Outcome::Done(0))
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("aidctl: внутренняя ошибка: {info}");
        std::process::exit(3);
    }));
    let mut items: Vec<String> = std::env::args().skip(1).collect();
    let json = match items.iter().position(|a| a == "--json") {
        Some(i) => {
            items.remove(i);
            true
        }
        None => false,
    };
    let root = util::workspace_root();
    let report = match dispatch(&root, Args { items }, json) {
        Ok(Outcome::Report(r)) => r,
        Ok(Outcome::Done(code)) => return ExitCode::from(code),
        Err(msg) => {
            eprintln!("aidctl: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    // elapsed_ms вычисляется при сериализации. В файл и в архив
    // через stdout должен попасть один и тот же снимок, до байта.
    let encoded = report.to_json().pretty();
    let saved = Report::save(&root, &encoded);
    if json {
        println!("{encoded}");
    } else {
        report.print_pretty();
        if let Ok(path) = &saved {
            println!("Отчёт: {}", util::rel(&root, path));
        }
    }
    match saved {
        Ok(_) => ExitCode::from(report.exit_code() as u8),
        Err(e) => {
            eprintln!("aidctl: не удалось сохранить отчёт: {e}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Args {
        Args {
            items: list.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn parse_run_options() {
        let mut a = args(&[
            "--cpu",
            "max",
            "--smp=8",
            "--clusters",
            "2",
            "--el1",
            "--selftest",
            "brk,panic",
            "x",
        ]);
        let o = run_options(&mut a, false).unwrap();
        assert_eq!(
            (
                o.machine.cpu.as_str(),
                o.machine.smp,
                o.machine.clusters,
                o.machine.el2
            ),
            ("max", 8, 2, false)
        );
        assert_eq!(o.selftest.as_deref(), Some("brk,panic"));
        assert_eq!(a.finish().unwrap(), ["x"]);
    }

    #[test]
    fn terminal_is_a_live_uart_without_a_script() {
        let o = console_options(args(&["--kvm", "--smp=2"]), false).unwrap();
        assert_eq!(o.machine.smp, 2);
        assert!(o.machine.serial_steps.is_empty());
        let command = o.machine.console_args(Path::new("Image")).join(" ");
        assert!(command.contains("-accel kvm"));
        assert!(command.contains("aid.init=service aid.tty=uart"));
        assert!(command.contains("-serial chardev:ser0"));
        assert!(command.contains("-chardev stdio,id=ser0,mux=on,signal=off"));
        assert!(console_options(args(&[]), true).is_err());
        for arg in ["--keyboard", "--usb-keyboard", "--timeout=15", "--qr", "--halt",
                    "--append=aid.tty=screen", "--append=aid.init=test", "extra"] {
            assert!(console_options(args(&[arg]), false).is_err(), "{arg}");
        }
    }

    #[test]
    fn kvm_uses_host_cpu_and_el1() {
        for opts in [&["--kvm"][..], &["--cpu=host"], &["--kvm", "--cpu", "host", "--el1"]] {
            let mut a = args(opts);
            let m = run_options(&mut a, false).unwrap().machine;
            assert!(a.finish().unwrap().is_empty());
            assert!(!m.el2);
            let command = m.args(Path::new("Image")).join(" ");
            assert!(command.contains("-accel kvm"));
            assert!(command.contains("-cpu host"));
            assert!(!command.contains("virtualization=on"));
        }
        let m = run_options(&mut args(&[]), false).unwrap().machine;
        let command = m.args(Path::new("Image")).join(" ");
        assert!(command.contains("-cpu cortex-a53"));
        assert!(command.contains("virtualization=on"));
        assert!(!command.contains("kvm"));
        assert!(run_options(&mut args(&["--kvm", "--icount"]), false).is_err());
        assert!(run_options(&mut args(&["--cpu=host", "--icount"]), false).is_err());
        assert!(run_options(&mut args(&["--kvm", "--cpu=max"]), false).is_err());
    }

    #[test]
    fn usage_errors() {
        let k = run_options(&mut args(&["--keyboard"]), true).unwrap();
        assert!(k.machine.keyboard == Some(qemu::Keyboard::Virtio) && k.service && k.uefi);
        let usb = run_options(&mut args(&["--usb-keyboard"]), true).unwrap();
        assert_eq!(usb.machine.keyboard, Some(qemu::Keyboard::Usb));
        assert!(usb.machine.smmu && usb.service && usb.uefi);
        assert!(run_options(&mut args(&["--usb-keyboard", "--keyboard"]), false).is_err());
        assert!(run_options(&mut args(&["--usb-keyboard", "--gic", "2"]), false).is_err());
        assert!(run_options(&mut args(&["--usb-keyboard", "--gpu"]), false).is_err());
        assert!(run_options(&mut args(&["--keyboard", "--qr"]), false).is_err());
        assert!(run_options(&mut args(&["--selftest", "fbpanic"]), false).is_err());
        assert!(run_options(&mut args(&["--keyboard", "--selftest", "fbpanic"]), false).is_ok());
        assert!(run_options(&mut args(&["--keyboard", "--selftest", "fbpanic", "--release"]), false).is_err());
        assert!(run_options(&mut args(&["--keyboard", "--selftest", "brk,fbpanic"]), false).is_err());
        assert!(run_options(&mut args(&["--gic", "4"]), false).is_err());
        assert!(run_options(&mut args(&["--gic", "2", "--smp", "16"]), false).is_err());
        assert!(run_options(&mut args(&["--smp", "abc"]), false).is_err());
        assert!(run_options(&mut args(&["--numa", "3"]), false).is_err());
        assert!(run_options(&mut args(&["--numa", "2", "--mem", "511"]), false).is_err());
        assert_eq!(run_options(&mut args(&["--numa", "2"]), false).unwrap().machine.numa, 2);
        assert!(args(&["--bogus"]).finish().is_err());
        assert!(args(&["--level"]).level().is_err());
    }
}
