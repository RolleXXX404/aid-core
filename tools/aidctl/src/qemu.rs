// SPDX-License-Identifier: Apache-2.0
//! Запуск ядра в QEMU `virt`: параметры, таймаут, захват консоли, события `@aid:`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::util;

/// Адрес загрузки образа в QEMU `virt`: начало ОЗУ + 2 МиБ (text_offset = 0).
pub const LOAD_BASE: u64 = 0x4000_0000 + 0x20_0000;
const GPU: &str = "virtio-gpu-device";

pub fn binary() -> String {
    std::env::var("AID_QEMU").unwrap_or_else(|_| "qemu-system-aarch64".to_string())
}

/// Версия QEMU и строка `--version`.
pub fn version() -> Option<((u32, u32, u32), String)> {
    let line = util::tool_version(&binary(), &["--version"])?;
    Some((util::parse_version(&line)?, line))
}

/// Модели ЦП, которые знает эта QEMU для машины virt.
pub fn cpu_models() -> Option<Vec<String>> {
    let out = util::capture(Command::new(binary()).args(["-machine", "virt", "-cpu", "help"]))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let models: Vec<String> = text
        .lines()
        .filter(|l| l.starts_with(' ') || l.starts_with('\t'))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect();
    (!models.is_empty()).then_some(models)
}

/// Запрос свойств загружает модуль устройства. QEMU 10 даже при
/// `Device ... not found` завершает этот запрос с кодом 0.
pub fn gpu_available() -> bool {
    util::capture(
        Command::new(binary())
            .env("LC_ALL", "C")
            .args(["-machine", "virt", "-device", &format!("{GPU},help")]),
    )
    .is_some_and(|out| {
        out.status.success() && (gpu_help(&out.stdout) || gpu_help(&out.stderr))
    })
}

fn gpu_help(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .lines()
        .any(|line| line.trim().strip_prefix(GPU) == Some(" options:"))
}

/// Устройство ввода экранного терминала.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keyboard {
    Virtio,
    Usb,
}

/// Проверка распределения BAR на корневой шине PCIe в матрице.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciBars {
    High,
    Low,
}

/// Устройства за корневым портом для тестов ADR 076.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciPort {
    Edu,
    EduAndBars,
    EmptyFirst,
    HighBus,
    NoAcs,
    Nvme,
    Switch,
    Msix,
    Usb,
    UsbMsix,
}

/// Параметры машины.
#[derive(Clone, Debug)]
pub struct Machine {
    pub cpu: String,
    pub smp: u32,
    /// 0 — топологию не задавать.
    pub clusters: u32,
    /// Явная разбивка ЦП-ядер и памяти на равные узлы NUMA (0 — по умолчанию QEMU).
    pub numa: u32,
    pub gic: u8,
    /// Расширения безопасности GIC и наличие EL3 в модели virt.
    pub secure: bool,
    /// `virtualization=on`: ядро стартует в EL2.
    pub el2: bool,
    pub mem_mib: u32,
    pub append: String,
    pub timeout: Duration,
    /// Куда вести консоль; `None` — в stdio (её читает aidctl).
    pub serial: Option<String>,
    /// Загрузочный пакет (`-initrd`).
    pub initrd: Option<PathBuf>,
    /// virtio-console: файл ввода и файл вывода (оболочка AID, драйвер в EL0).
    pub console: Option<(PathBuf, PathBuf)>,
    /// virtio-blk: образ проверочного диска (драйвер `vblk` в EL0); на пути UEFI не
    /// подключается — EDK2 искал бы на нём загрузчик.
    pub disk: Option<PathBuf>,
    /// Источник случайных байтов с короткими ответами (virtio-rng).
    pub rng: bool,
    /// Два сетевых устройства, соединённые только друг с другом.
    pub net_pair: bool,
    /// Двумерный вывод virtio-gpu.
    pub gpu: bool,
    /// Сценарий Э5. Монитор проверяет экран и посылает нажатия клавиш.
    pub keyboard: Option<Keyboard>,
    /// Путь UEFI (раздел 5.1): прошивка EDK2 и каталог ESP с `aid-boot` — вместо `-kernel`.
    pub uefi: Option<Uefi>,
    /// SMMUv3 (`iommu=smmuv3`, переводит только PCIe) и устройство `edu` на PCIe — для
    /// самопроверки `smmu` (раздел 12.5).
    pub smmu: bool,
    /// С `smmu`: вместо одной edu — две функции edu в слоте 5 (05.0 и 05.1) с маской RID
    /// `0xfff8` (`aid.pci_rid_mask`, отладочное ядро): общий StreamID и DeviceID, как у функций
    /// одного устройства при `iommu-map-mask` (ADR 042).
    pub edu_pair: bool,
    pub pci_bars: Option<PciBars>,
    /// Дополнительные корни ACPI перед PCI0, где находятся edu и xHCI.
    pub four_pci_roots: bool,
    pub pci_port: Option<PciPort>,
    /// Перезагрузка гостя — не конец прогона (без `-no-reboot`): журнал на ESP
    /// (`aid.log=esp`) сохраняет загрузчик при следующем запуске, после тёплой перезагрузки.
    pub reboot: bool,
    /// С `uefi`: прошивка отдаёт таблицы ACPI, а не DT (как плата в режиме ACPI) — дерево
    /// строит `aid-boot` (ADR 044).
    pub acpi: bool,
    /// Ввод последовательного порта шагами (режим службы init): очередной шаг подаётся в stdin
    /// QEMU, когда строка порта выполнила его условие (`Trigger`). Пусто — stdin закрыт.
    pub serial_steps: &'static [Step],
    /// Снимки экрана (журнал QR-кодами, ADR 049): монитор QEMU на своём сокете, `screendump`
    /// с появления строки-триггера до строки конца.
    pub screenshots: Option<Screens>,
    /// `-icount shift=0` (`ICOUNT`): время гостя детерминировано — инструкция за наносекунду
    /// (калибровка ЦП-ядер без шума TCG, ADR 052).
    pub icount: bool,
}

/// QEMU считает инструкции: 1 нс гостевого времени — одна инструкция.
pub const ICOUNT: [&str; 2] = ["-icount", "shift=0"];

/// Снимки экрана во время прогона.
#[derive(Clone, Debug)]
pub struct Screens {
    /// Каталог снимков (`shot-NNN.ppm`) и сокет монитора.
    pub dir: PathBuf,
    pub socket: PathBuf,
    /// Строка вывода, с которой начать, и строки, на которых остановиться.
    pub trigger: &'static str,
    pub stop: &'static [&'static str],
    pub every: Duration,
    pub max: u32,
}

/// Снимать экран через монитор на `socket`, пока не поднят `stop` (или `max` снимков).
fn take_screens(screens: Screens, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;
    let Ok(mut mon) = UnixStream::connect(&screens.socket) else {
        return;
    };
    // Ответы монитора не нужны — вычерпывать, чтобы QEMU не встал на полном сокете.
    if let Ok(mut rx) = mon.try_clone() {
        std::thread::spawn(move || {
            let mut sink = [0u8; 4096];
            while rx.read(&mut sink).is_ok_and(|n| n > 0) {}
        });
    }
    for n in 0..screens.max {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let path = screens.dir.join(format!("shot-{n:03}.ppm"));
        // Путь — в кавычках: монитор делит аргументы по пробелам (каталог проекта — «AID Core»).
        if writeln!(mon, "screendump \"{}\"", path.display()).is_err() {
            break;
        }
        std::thread::sleep(screens.every);
    }
}

/// Приветствие оболочки в выводе порта (`Trigger::Shell`).
pub const SERIAL_TRIGGER: &str = "оболочка AID";

/// Шаг ввода последовательного порта: что подать и после чего (Э3, ADR 062).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub after: Trigger,
    pub send: Send,
}

/// Условие шага — по целой строке порта, пришедшей после прошлого шага (приглашение оболочки
/// строку не кончает и условием быть не может).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// Очередное приветствие оболочки (`SERIAL_TRIGGER`).
    Shell,
    /// Строка порта с этой подстрокой.
    Line(&'static str),
    /// Подстрока в строке порта, ещё не законченной переводом строки (`plain`): строка ввода, как
    /// её рисует `tty`, — например, после ответа оболочки на Tab (`EDIT`). Законченная строка
    /// тоже годится.
    Typed(&'static str),
    /// Событие ядра `@aid:<имя>` с полем `ключ=значение` (например, `proc-spawn name=hog`).
    /// События программ (`@имя`) не годятся: их пишет кто угодно (S3).
    Event(&'static str, &'static str, &'static str),
    /// Строка второго терминала (virtio-console, файл вывода `Machine::console`) — целиком, как
    /// её видит оператор (`run::screen_lines`): ответ оболочки, а не эхо набранной команды.
    Console(&'static str),
}

/// Что подать в порт.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Send {
    /// Байты как есть: Ctrl+C — `\x03`, Ctrl+D — `\x04`, стрелка — `\x1b[A`. Терминала между
    /// aidctl и QEMU нет, управляющие байты никто не толкует.
    Text(&'static str),
    /// BREAK линии (SAK): через мультиплексор знаков QEMU — `C-a b`.
    Break,
}

impl Step {
    /// Текст после очередного приветствия оболочки.
    pub const fn shell(text: &'static str) -> Step {
        Step { after: Trigger::Shell, send: Send::Text(text) }
    }
}

impl Trigger {
    /// Строка порта (и её события) выполняет условие. Текст ищется в строке без
    /// последовательностей терминала (`plain`).
    pub fn fires(&self, line: &str, events: &[Event]) -> bool {
        match *self {
            Trigger::Shell => plain(line).contains(SERIAL_TRIGGER),
            Trigger::Line(part) | Trigger::Typed(part) => plain(line).contains(part),
            Trigger::Event(name, key, value) => events.iter().any(|e| e.name == name && e.get(key) == Some(value)),
            Trigger::Console(_) => false,
        }
    }
}

/// Строка порта без последовательностей терминала (CSI; ESC со следующим знаком) и возвратов
/// каретки. Сервер терминалов перерисовывает строку ввода последовательностями, а ядро в конце
/// куска драйвера закрывает незаконченное (`ESC \`, ADR 059) — в тексте, который ищут сценарии
/// и вердикты, этого нет. Что видит оператор построчно — `run::screen_lines`.
pub fn plain(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.contains(['\u{1b}', '\r']) {
        return line.into();
    }
    let mut text = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' if chars.peek() == Some(&'[') => {
                chars.next();
                // Параметры и промежуточные — до завершающего знака.
                while chars.next().is_some_and(|p| ('\u{20}'..='\u{3f}').contains(&p)) {}
            }
            '\u{1b}' => {
                chars.next();
            }
            '\r' => {}
            c => text.push(c),
        }
    }
    text.into()
}

impl Send {
    /// Байты для stdin QEMU. С мультиплексором (`mux`) знак `C-a` (0x01) — его команда: в тексте
    /// он удваивается, BREAK — `C-a b`.
    pub fn bytes(&self, mux: bool) -> Vec<u8> {
        match *self {
            Send::Text(text) if mux => text.bytes().flat_map(|b| std::iter::repeat_n(b, if b == 1 { 2 } else { 1 })).collect(),
            Send::Text(text) => text.as_bytes().to_vec(),
            Send::Break => b"\x01b".to_vec(),
        }
    }
}

/// Шаги сценария по ходу вывода порта: не больше одного шага на строку, каждый — после своего
/// условия.
pub struct Feeder {
    steps: &'static [Step],
    next: usize,
    mux: bool,
}

impl Feeder {
    pub fn new(steps: &'static [Step]) -> Feeder {
        Feeder { steps, next: 0, mux: needs_mux(steps) }
    }

    /// Строка порта: что подать в ответ (если условие очередного шага выполнено).
    pub fn on_line(&mut self, line: &str, events: &[Event]) -> Option<Vec<u8>> {
        let step = self.steps.get(self.next).filter(|s| s.after.fires(line, events))?;
        self.next += 1;
        Some(step.send.bytes(self.mux))
    }

    /// Незаконченная строка порта (с её начала): что подать, если очередной шаг ждёт её
    /// (`Trigger::Typed`).
    pub fn on_partial(&mut self, line: &str) -> Option<Vec<u8>> {
        let step = self.steps.get(self.next).filter(|s| matches!(s.after, Trigger::Typed(part) if plain(line).contains(part)))?;
        self.next += 1;
        Some(step.send.bytes(self.mux))
    }

    /// Сколько шагов подано.
    pub fn done(&self) -> usize {
        self.next
    }

    /// Очередной шаг ждёт строку второго терминала: какую.
    pub fn console_wait(&self) -> Option<&'static str> {
        match self.steps.get(self.next)?.after {
            Trigger::Console(line) => Some(line),
            _ => None,
        }
    }

    /// Вывод второго терминала — строками, как видит оператор: что подать в ответ.
    pub fn on_console(&mut self, lines: &[String]) -> Option<Vec<u8>> {
        let want = self.console_wait()?;
        if !lines.iter().any(|l| l.trim() == want) {
            return None;
        }
        let step = self.steps[self.next];
        self.next += 1;
        Some(step.send.bytes(self.mux))
    }
}

/// Сценарию нужен мультиплексор знаков QEMU (есть BREAK).
pub fn needs_mux(steps: &[Step]) -> bool {
    steps.iter().any(|s| s.send == Send::Break)
}

/// Загрузка через UEFI. При проверке журнала в каталоге ESP лежит
/// также образ диска с настоящей FAT32 для записи при перезагрузке.
#[derive(Clone, Debug)]
pub struct Uefi {
    pub firmware: PathBuf,
    pub esp: PathBuf,
}

/// Прошивка EDK2 для `virt` (пакеты Debian/Ubuntu и Fedora).
pub fn uefi_firmware() -> Option<PathBuf> {
    let chosen = std::env::var_os("AID_QEMU_EFI").map(PathBuf::from);
    find_firmware(chosen, &[
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    ])
}

/// Явный выбор привязывает серию к этой прошивке. Ошибка в её пути
/// не должна приводить к запуску с системным вариантом.
fn find_firmware(chosen: Option<PathBuf>, defaults: &[&str]) -> Option<PathBuf> {
    if let Some(path) = chosen {
        let path = path.canonicalize().ok()?;
        return (path.is_file() && path.to_str().is_some()).then_some(path);
    }
    defaults.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Разложить ESP: загрузчик по пути съёмного носителя, ядро, пакет и параметры в `\AID`.
pub fn prepare_esp(
    esp: &Path,
    loader: &Path,
    image: &Path,
    package: &Path,
    cmdline: &str,
) -> std::io::Result<()> {
    if esp.exists() {
        std::fs::remove_dir_all(esp)?;
    }
    write_esp(esp, loader, image, package, cmdline)
}

/// Вызывающий подготовил отдельный пустой каталог для пяти файлов.
pub fn write_esp(
    esp: &Path,
    loader: &Path,
    image: &Path,
    package: &Path,
    cmdline: &str,
) -> std::io::Result<()> {
    let boot = esp.join("EFI").join("BOOT");
    let aid = esp.join("AID");
    std::fs::create_dir_all(&boot)?;
    std::fs::create_dir_all(&aid)?;
    std::fs::copy(loader, boot.join("BOOTAA64.EFI"))?;
    std::fs::copy(image, aid.join("AID.IMG"))?;
    std::fs::copy(package, aid.join("BOOT.PKG"))?;
    std::fs::write(aid.join("CMDLINE.TXT"), cmdline)?;
    Ok(())
}

impl Default for Machine {
    fn default() -> Machine {
        Machine {
            cpu: "cortex-a53".to_string(),
            smp: 4,
            clusters: 0,
            numa: 0,
            gic: 3,
            secure: false,
            el2: true,
            mem_mib: 512,
            append: String::new(),
            // Сторож зависания, не замер: проверки init в госте идут ≈ 50 с, срок — с запасом на
            // нагруженный хост (параллельная сборка — до ×2,5).
            timeout: Duration::from_secs(150),
            serial: None,
            initrd: None,
            console: None,
            disk: None,
            rng: false,
            net_pair: false,
            gpu: false,
            keyboard: None,
            uefi: None,
            smmu: false,
            edu_pair: false,
            pci_bars: None,
            four_pci_roots: false,
            pci_port: None,
            reboot: false,
            acpi: false,
            serial_steps: &[],
            screenshots: None,
            icount: false,
        }
    }
}

impl Machine {
    pub fn args(&self, image: &Path) -> Vec<String> {
        self.args_with_mux(image, needs_mux(self.serial_steps))
    }

    /// Ctrl+C остаётся вводом гостя. Ctrl+A, x завершает QEMU.
    pub fn console_args(&self, image: &Path) -> Vec<String> {
        self.args_with_mux(image, true)
    }

    fn args_with_mux(&self, image: &Path, mux: bool) -> Vec<String> {
        let mut machine = format!("virt,gic-version={}", self.gic);
        if self.el2 {
            machine.push_str(",virtualization=on");
        }
        if self.secure {
            machine.push_str(",secure=on");
        }
        if self.uefi.is_some() && !self.acpi {
            // Прошивка отдаёт DT (как плата в режиме Device Tree), а не таблицы ACPI.
            machine.push_str(",acpi=off");
        }
        if self.pci_bars == Some(PciBars::Low) {
            machine.push_str(",highmem-mmio=off");
        }
        if self.smmu {
            machine.push_str(",iommu=smmuv3");
        }
        let smp = if self.clusters > 1 && self.smp.is_multiple_of(self.clusters) {
            format!(
                "{},sockets=1,clusters={},cores={},threads=1",
                self.smp,
                self.clusters,
                self.smp / self.clusters
            )
        } else {
            self.smp.to_string()
        };
        // BREAK в сценарии — консоль через мультиплексор знаков (`C-a b`), иначе — прямо в stdio:
        // без него `C-a` в выводе и вводе ничего не значит.
        let serial = match self.serial.as_deref() {
            Some(s) => s,
            None if mux => "chardev:ser0",
            None => "stdio",
        };
        // Отладка: `AIDCTL_QEMU_MONITOR=<сокет>` — монитор QEMU на unix-сокете (например, снимок
        // экрана `screendump` при проверке консоли на кадровом буфере). Только для одной машины:
        // параллельные QEMU матрицы делили бы один сокет.
        let monitor = match &self.screenshots {
            Some(s) => format!("unix:{},server=on,wait=off", s.socket.display().to_string().replace(',', ",,")),
            None => std::env::var("AIDCTL_QEMU_MONITOR").map_or_else(
                |_| "none".to_string(),
                |p| format!("unix:{},server=on,wait=off", p.replace(',', ",,")),
            ),
        };
        let mut args: Vec<String> = [
            "-machine",
            &machine,
            "-cpu",
            &self.cpu,
            "-smp",
            &smp,
            "-m",
            &format!("{}M", self.mem_mib),
            "-display",
            "none",
            "-serial",
            serial,
            "-monitor",
            &monitor,
            // Сеть ядру не нужна, а NIC по умолчанию тянет ROM efi-virtio.rom.
            "-nic",
            "none",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Для host явно требуем KVM. Недоступный ускоритель должен прервать запуск.
        if self.cpu == "host" {
            args.extend(["-accel".into(), "kvm".into()]);
        }
        if let Some(cpus) = self.smp.checked_div(self.numa).filter(|&n| n != 0) {
            let mib = self.mem_mib / self.numa;
            for i in 0..self.numa {
                args.push("-object".into());
                args.push(format!("memory-backend-ram,id=ram{i},size={mib}M"));
                args.push("-numa".into());
                args.push(format!("node,nodeid={i},memdev=ram{i},cpus={}-{}", i * cpus, (i + 1) * cpus - 1));
            }
        }
        if mux && self.serial.is_none() {
            // `signal=off`: Ctrl+C из сценария — байт гостю, а не сигнал QEMU.
            args.extend(["-chardev", "stdio,id=ser0,mux=on,signal=off"].map(String::from));
        }
        if !self.reboot {
            args.push("-no-reboot".into());
        }
        if self.icount {
            args.extend(ICOUNT.iter().map(|s| s.to_string()));
        }
        if let Some(uefi) = &self.uefi {
            // Ядро, пакет и параметры — на ESP; их грузит aid-boot.
            args.push("-bios".into());
            args.push(uefi.firmware.display().to_string());
            args.push("-drive".into());
            // С pxb-pcie автоматический выбор шины для ESP может отправить
            // диск на дополнительный корень, где допустимы только мосты.
            let pxb = self.four_pci_roots || self.pci_port == Some(PciPort::HighBus);
            let drive = if pxb { "if=none,id=esp" } else { "if=virtio" };
            let media = if self.reboot {
                crate::esp::log_disk(&uefi.esp).display().to_string()
            } else {
                format!("fat:rw:{}", uefi.esp.display())
            };
            args.push(format!("{drive},format=raw,file={}", media.replace(',', ",,")));
            if pxb {
                args.extend(["-device", "virtio-blk-pci,bus=pcie.0,drive=esp,addr=7.0"].map(String::from));
            }
        } else {
            args.push("-kernel".into());
            args.push(image.display().to_string());
        }
        if let Some(pkg) = self.initrd.as_ref().filter(|_| self.uefi.is_none()) {
            // Загрузочный пакет: QEMU кладёт его в ОЗУ и пишет границы в /chosen.
            args.push("-initrd".into());
            args.push(pkg.display().to_string());
        }
        if let Some((input, output)) = &self.console {
            // Путь UEFI: ввод — FIFO, сценарий в него пишет `feed_console` (см. там).
            let input = if self.uefi.is_some() {
                console_fifo(input)
            } else {
                input.clone()
            };
            // virtio 1.x поверх MMIO; консоль — файлы ввода и вывода.
            for a in [
                "-device",
                "virtio-serial-device",
                "-chardev",
                &format!(
                    "file,id=vcon,path={},input-path={}",
                    output.display(),
                    input.display()
                ),
                "-device",
                "virtconsole,chardev=vcon",
            ] {
                args.push(a.to_string());
            }
        }
        if let Some(disk) = self.disk.as_ref().filter(|_| self.uefi.is_none()) {
            args.push("-drive".into());
            args.push(format!(
                "if=none,id=vblk,format=raw,file={}",
                disk.display()
            ));
            args.push("-device".into());
            args.push("virtio-blk-device,drive=vblk".into());
        }
        if self.rng {
            args.extend([
                "-object",
                "rng-builtin,id=entropy",
                "-device",
                "virtio-rng-device,rng=entropy,max-bytes=32,period=5",
            ].map(String::from));
        }
        if self.net_pair {
            for i in [1, 2] {
                args.push("-netdev".into());
                args.push(format!("hubport,id=net{i},hubid=0"));
                args.push("-device".into());
                args.push(format!("virtio-net-device,netdev=net{i},mac=52:54:00:41:49:0{i}"));
            }
        }
        if self.gpu {
            args.extend(["-device", GPU].map(String::from));
        }
        if self.keyboard == Some(Keyboard::Virtio) {
            args.extend(["-device", "virtio-keyboard-device,id=aid-kbd"].map(String::from));
        }
        if self.console.is_some() || self.disk.is_some() || self.rng || self.net_pair || self.gpu || self.keyboard == Some(Keyboard::Virtio) {
            // Устройства virtio-mmio — только virtio 1.x (драйверы не знают устаревший интерфейс).
            args.push("-global".into());
            args.push("virtio-mmio.force-legacy=false".into());
        }
        if self.uefi.is_some() {
            // Кадровый буфер в ОЗУ: EDK2 отдаёт его как GOP (как плата) — ядро пишет журнал и
            // на экран (ADR 046).
            args.push("-device".into());
            args.push("ramfb".into());
        }
        if let Some(bars) = self.pci_bars {
            // Без подложки: объём BAR2 не увеличивает расход ОЗУ на хосте.
            let size = match bars {
                PciBars::High => "8G",
                PciBars::Low => "2M",
            };
            args.push("-device".into());
            args.push(format!("pci-testdev,membar={size}"));
        }
        let downstream = !matches!(self.pci_port, None | Some(PciPort::Usb | PciPort::UsbMsix | PciPort::Nvme | PciPort::Msix));
        if self.smmu && self.edu_pair {
            args.push("-device".into());
            args.push("edu,addr=5.0,multifunction=on".into());
            args.push("-device".into());
            args.push("edu,addr=5.1".into());
        } else if self.smmu && !downstream {
            // PCI-устройство с DMA за SMMU: самопроверка `smmu` гоняет через него домен.
            args.push("-device".into());
            args.push("edu".into());
        }
        if self.smmu {
            // Мост PCI–PCI (заголовок типа 1) на корневой шине: после регистрации функций
            // фильтр конфигурации не даёт переписать его шины и окна (ADR 042, MDI-04).
            args.push("-device".into());
            // QEMU 11 удалил disable-acs. У IOH3420 изначально нет ACS:
            // init проверяет модель, заголовок и цепочку возможностей через ECAM.
            let model = if self.pci_port == Some(PciPort::NoAcs) {
                "ioh3420"
            } else {
                "pcie-root-port"
            };
            args.push(format!("{model},id=rp0,chassis=1,addr=6.0"));
        }
        if self.pci_port == Some(PciPort::HighBus) {
            args.extend([
                "-device", "pxb-pcie,id=extra,bus=pcie.0,bus_nr=192",
                "-device", "pcie-root-port,id=rp1,bus=extra,chassis=2,addr=1.0,mem-reserve=2M",
            ].map(String::from));
        }
        if self.pci_port == Some(PciPort::EmptyFirst) {
            args.extend(["-device", "pcie-root-port,id=rp1,chassis=2,addr=7.0"].map(String::from));
        }
        if downstream && self.pci_port != Some(PciPort::Switch) {
            let port = if matches!(self.pci_port, Some(PciPort::HighBus | PciPort::EmptyFirst)) {
                "rp1"
            } else {
                "rp0"
            };
            args.push("-device".into());
            args.push(format!("edu,bus={port},addr=0.0"));
        }
        if self.pci_port == Some(PciPort::Switch) {
            // Два коммутатора без ACS за одним изолированным корневым
            // портом и независимый многофункциональный слот за вторым.
            args.extend([
                "-device","x3130-upstream,id=up1,bus=rp0,addr=0.0",
                "-device","xio3130-downstream,id=ds1,bus=up1,addr=1.0,chassis=2,slot=1,hotplug=off",
                "-device","xio3130-downstream,id=ds2,bus=up1,addr=2.0,chassis=3,slot=2,hotplug=off",
                "-device","x3130-upstream,id=up2,bus=ds1,addr=0.0",
                "-device","xio3130-downstream,id=ds3,bus=up2,addr=1.0,chassis=4,slot=3,hotplug=off",
                "-device","xio3130-downstream,id=ds4,bus=up2,addr=2.0,chassis=5,slot=4,hotplug=off",
                "-device","edu,bus=ds3,addr=0.0",
                "-device","pci-testdev,bus=ds4,addr=0.0,membar=8G",
                "-device","pci-testdev,bus=ds2,addr=0.0",
                "-device","pcie-root-port,id=rp1,chassis=6,addr=7.0",
                "-device","pci-testdev,bus=rp1,addr=0.0,multifunction=on",
                "-netdev","hubport,id=isolated,hubid=7",
                "-device","e1000e,bus=rp1,addr=0.1,netdev=isolated,romfile=",
            ].map(String::from));
        }
        if self.pci_port == Some(PciPort::Msix) {
            // Отдельный концентратор без доступа к сети хоста.
            args.extend([
                "-netdev", "hubport,id=isolated,hubid=7",
                "-device", "e1000e,bus=rp0,addr=0.0,netdev=isolated,romfile=",
            ].map(String::from));
        }
        if self.pci_port == Some(PciPort::Nvme) {
            // Без пространства имён и подложки. edu остаётся на шине 0.
            args.extend(["-device", "nvme,bus=rp0,addr=0.0,serial=AID-M3-QEMU-01"].map(String::from));
        }
        if self.pci_port == Some(PciPort::EduAndBars) {
            args.extend([
                "-device", "pcie-root-port,id=rp1,chassis=2,addr=7.0",
                "-device", "pci-testdev,bus=rp1,addr=0.0,membar=8G",
            ].map(String::from));
        }
        // После edu, чтобы проверка возврата первого BAR сравнивала его с началом окна.
        if self.keyboard == Some(Keyboard::Usb) {
            let bus = if matches!(self.pci_port, Some(PciPort::Usb | PciPort::UsbMsix)) { ",bus=rp0,addr=0.0" } else { "" };
            let mode = if self.pci_port == Some(PciPort::UsbMsix) { "msi=off,msix=on" } else { "msi=on,msix=off" };
            args.push("-device".into());
            args.push(format!("nec-usb-xhci,id=xhci,{mode},intrs=1{bus}"));
            args.extend([
                "-device", "usb-kbd,bus=xhci.0,port=1,id=bootkbd",
            ].map(String::from));
        }
        if self.four_pci_roots {
            // EDK2 выделяет окна портам с pci-testdev. В DSDT эти три
            // корня идут перед PCI0. Их функции видны только за портами.
            for (i, bus) in [0x30, 0x60, 0xc0].into_iter().enumerate() {
                let id = i + 1;
                args.extend([
                    "-device".into(),
                    format!("pxb-pcie,id=extra{id},bus=pcie.0,bus_nr={bus}"),
                    "-device".into(),
                    format!("pcie-root-port,id=rp{id},bus=extra{id},chassis={},addr=1.0,mem-reserve=2M", id + 1),
                    "-device".into(),
                    format!("pci-testdev,bus=rp{id}"),
                ]);
            }
            // Вместе с edu и диском на PCI0 будет 19 функций, с xHCI — 20.
            // В очереди канала помещается только 16 записей отчёта pcid.
            for slot in 10..=26 {
                args.push("-device".into());
                args.push(format!("pci-testdev,bus=pcie.0,addr={slot:x}.0"));
            }
        }
        let append = if self.smmu && self.edu_pair {
            format!("{} aid.pci_rid_mask=0xfff8", self.append)
                .trim()
                .to_string()
        } else {
            self.append.clone()
        };
        if !append.is_empty() && self.uefi.is_none() {
            args.push("-append".into());
            args.push(append);
        }
        args
    }
}

/// Машинная строка ядра `@aid:имя ключ=значение …`.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

impl Event {
    /// Событие строки и вложенное: программа EL0 сообщает метрики строкой журнала,
    /// начатой с `@` (`@aid:user text="@ipc fast_ns=…"` → событие `@ipc`). Имя вложенного
    /// начинается с `@` — своё пространство имён: событие ядра (итог прогона) программа
    /// подделать не может (S3).
    pub fn parse_all(line: &str) -> Vec<Event> {
        let Some(ev) = Event::parse(line) else {
            return Vec::new();
        };
        let nested = (ev.name == "user")
            .then(|| ev.get("text").and_then(|t| t.strip_prefix('@')))
            .flatten()
            .and_then(|t| Event::parse(&format!("@aid:{t}")))
            .map(|e| Event {
                name: format!("@{}", e.name),
                ..e
            });
        let mut out = vec![ev];
        out.extend(nested);
        out
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn parse(line: &str) -> Option<Event> {
        let rest = line.trim_end().strip_prefix("@aid:")?;
        let (name, mut rest) = rest.split_once(' ').unwrap_or((rest, ""));
        if name == "cmdline" {
            // В строке параметров табуляция и CR разделяют аргументы,
            // а в журнале они записаны как \u{9} и \r (console::Quoted).
            let mut tokens = aid_diag::text::tokens(line);
            let token = tokens.next()?.ok()?;
            if token.key != "text" || !token.quoted || tokens.next().is_some() {
                return None;
            }
            let mut bytes = vec![0; token.value.len()];
            let size = aid_diag::text::unescape(token.value, &mut bytes)?;
            bytes.truncate(size);
            return Some(Event {
                name: name.to_owned(),
                fields: vec![("text".to_owned(), String::from_utf8(bytes).ok()?)],
            });
        }
        let mut fields = Vec::new();
        loop {
            rest = rest.trim_start();
            let Some((key, after)) = rest.split_once('=') else {
                break;
            };
            let (value, tail) = if let Some(quoted) = after.strip_prefix('"') {
                let mut value = String::new();
                let mut chars = quoted.char_indices();
                let mut end = quoted.len();
                while let Some((i, c)) = chars.next() {
                    match c {
                        '\\' => match chars.next() {
                            Some((_, 'n')) => value.push('\n'),
                            Some((_, other)) => value.push(other),
                            None => {}
                        },
                        '"' => {
                            end = i + 1;
                            break;
                        }
                        c => value.push(c),
                    }
                }
                (value, &quoted[end.min(quoted.len())..])
            } else {
                let (v, tail) = after.split_once(' ').unwrap_or((after, ""));
                (v.to_string(), tail)
            };
            fields.push((key.to_string(), value));
            rest = tail;
        }
        Some(Event {
            name: name.to_string(),
            fields,
        })
    }
}

/// Строка вывода гостя для эха в терминал разработчика: управляющие знаки (кроме табуляции) —
/// записью `\u{…}`. Вывод гостя недоверенный: программа EL0 пишет в порт через
/// `CONSOLE_WRITE` и настоящие последовательности (ADR 059).
pub fn printable(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if c.is_control() && c != '\t' {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Итог запуска.
#[derive(Debug, Default)]
pub struct Outcome {
    pub lines: Vec<String>,
    pub events: Vec<Event>,
    pub exit: Option<i32>,
    pub timed_out: bool,
    /// QEMU остановил aidctl (срок или пауза после итога), а не гость выключил машину сам.
    pub killed: bool,
    pub stderr: String,
    pub spawn_error: Option<String>,
    /// Сколько шагов сценария ввода подано (`Machine::serial_steps`).
    pub steps_done: usize,
    /// Вывод virtio-console после прогона (`Machine::console`; пусто — консоли нет).
    pub console: String,
    /// Только для сценария экранного терминала.
    pub keyboard: Option<Result<(), String>>,
}

impl Outcome {
    pub fn event(&self, name: &str) -> Option<&Event> {
        self.events.iter().find(|e| e.name == name)
    }

    pub fn events_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Event> + 'a {
        self.events.iter().filter(move |e| e.name == name)
    }
}

/// FIFO ввода консоли для пути UEFI.
fn console_fifo(input: &Path) -> PathBuf {
    input.with_extension("fifo")
}

/// После EDK2 в режиме проверок первым пишет init, а в режиме службы
/// сразу оболочка. До этого ввод достался бы самой прошивке.
fn console_ready(output: &str) -> bool {
    output.contains("AID: консоль") || output.contains("оболочка AID")
}

/// Открытие FIFO на запись ждёт, пока QEMU откроет его на чтение (и наоборот).
fn feed_console(input: &Path, output: &Path, deadline: Instant) -> std::io::Result<()> {
    let fifo = console_fifo(input);
    let _ = std::fs::remove_file(&fifo);
    let made = Command::new("mkfifo").arg(&fifo).status()?;
    if !made.success() {
        return Err(std::io::Error::other("mkfifo не удался"));
    }
    let script = std::fs::read(input)?;
    let output = output.to_path_buf();
    std::thread::spawn(move || {
        let Ok(mut fifo) = std::fs::OpenOptions::new().write(true).open(&fifo) else {
            return;
        };
        while Instant::now() < deadline {
            if std::fs::read_to_string(&output).is_ok_and(|s| console_ready(&s)) {
                let _ = fifo.write_all(&script);
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    Ok(())
}

/// Запустить QEMU, вывести консоль (если `echo`) и дождаться выключения или таймаута.
pub fn run(machine: &Machine, image: &Path, extra: &[&str], echo: bool) -> Outcome {
    let mut out = Outcome::default();
    if let (Some(_), Some((input, output))) = (&machine.uefi, &machine.console)
        && let Err(e) = feed_console(input, output, Instant::now() + machine.timeout)
    {
        out.spawn_error = Some(format!("FIFO консоли: {e}"));
        return out;
    }
    let mut cmd = Command::new(binary());
    cmd.args(machine.args(image))
        .args(extra)
        .stdin(if !machine.serial_steps.is_empty() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            out.spawn_error = Some(format!("{}: {e}", binary()));
            return out;
        }
    };
    // Строки порта; незаконченная (`Err`) — после каждого чтения, пока перевода строки нет: её
    // ждут шаги `Trigger::Typed`.
    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    let stdout = child.stdout.take().expect("stdout piped");
    std::thread::spawn(move || {
        let mut reader = stdout;
        let (mut pending, mut chunk) = (Vec::new(), [0u8; 4096]);
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches(['\n', '\r']).to_string();
        loop {
            let n = match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            pending.extend_from_slice(&chunk[..n]);
            while let Some(i) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                if tx.send(Ok(text(&line))).is_err() {
                    return;
                }
            }
            if !pending.is_empty() && tx.send(Err(text(&pending))).is_err() {
                return;
            }
        }
        if !pending.is_empty() {
            let _ = tx.send(Ok(text(&pending)));
        }
    });
    let mut stderr = child.stderr.take().expect("stderr piped");
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let deadline = Instant::now() + machine.timeout;
    let mut done_at: Option<Instant> = None;
    // Ввод порта — после запуска оболочки (раньше его некому читать); QEMU принимает его не
    // быстрее, чем FIFO PL011, так что потерь нет. stdin держится открытым до конца.
    let mut serial = child.stdin.take();
    let mut feeder = Feeder::new(machine.serial_steps);
    let shots_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut shots: Option<std::thread::JoinHandle<()>> = None;
    let mut keyboard: Option<std::thread::JoinHandle<Result<(), String>>> = None;
    let collect = |t: std::thread::JoinHandle<Result<(), String>>| {
        t.join().unwrap_or_else(|_| Err("сценарий клавиатуры аварийно завершился".into()))
    };
    loop {
        if keyboard.as_ref().is_some_and(|t| t.is_finished()) {
            out.keyboard = keyboard.take().map(collect);
            if matches!(out.keyboard, Some(Err(_))) {
                out.killed = true;
                let _ = child.kill();
                break;
            }
        }
        // Даже непрерывная печать не должна обходить сторож прогона.
        if Instant::now() > deadline {
            out.timed_out = done_at.is_none();
            out.killed = true;
            let _ = child.kill();
            break;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Err(partial)) => {
                if let (Some(bytes), Some(pipe)) = (feeder.on_partial(&partial), serial.as_mut()) {
                    use std::io::Write;
                    let _ = pipe.write_all(&bytes).and_then(|()| pipe.flush());
                    out.steps_done = feeder.done();
                }
                continue;
            }
            Ok(Ok(line)) => {
                if echo {
                    println!("│ {}", printable(&line));
                }
                let events = Event::parse_all(&line);
                if events.iter().any(|ev| ev.name == "done") {
                    done_at = Some(Instant::now());
                }
                let input = feeder.on_line(&line, &events);
                out.events.extend(events);
                if let Some(s) = &machine.screenshots {
                    if let Some(keyboard_kind) = machine.keyboard {
                        if keyboard.is_none() && out.keyboard.is_none() && line.contains(s.trigger) {
                            let size = out.events_named("fb").find_map(|e| {
                                Some((e.get("width")?.parse().ok()?, e.get("height")?.parse().ok()?))
                            });
                            let spec = s.clone();
                            keyboard = Some(std::thread::spawn(move || {
                                crate::screen::exercise(spec, size, deadline, keyboard_kind)
                            }));
                        }
                    } else if shots.is_none() && line.contains(s.trigger) {
                        let (s, stop) = (s.clone(), shots_stop.clone());
                        shots = Some(std::thread::spawn(move || take_screens(s, stop)));
                    } else if shots.is_some() && s.stop.iter().any(|m| line.contains(m)) {
                        shots_stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if let (Some(bytes), Some(pipe)) = (input, serial.as_mut()) {
                    use std::io::Write;
                    let _ = pipe.write_all(&bytes).and_then(|()| pipe.flush());
                }
                out.steps_done = feeder.done();
                out.lines.push(line);
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Шаг ждёт ответа второго терминала: его вывод — файл, смотреть раз в такт.
                if let (Some(_), Some((_, output)), Some(pipe)) = (feeder.console_wait(), &machine.console, serial.as_mut()) {
                    let text = String::from_utf8_lossy(&std::fs::read(output).unwrap_or_default()).into_owned();
                    if let Some(bytes) = feeder.on_console(&crate::run::screen_lines(&text)) {
                        use std::io::Write;
                        let _ = pipe.write_all(&bytes).and_then(|()| pipe.flush());
                        out.steps_done = feeder.done();
                    }
                }
                if let Ok(Some(_)) = child.try_wait() {
                    // Дочитать хвост и выйти.
                    while let Ok(got) = rx.recv_timeout(Duration::from_millis(100)) {
                        let Ok(line) = got else { continue };
                        out.events.extend(Event::parse_all(&line));
                        out.lines.push(line);
                    }
                    break;
                }
                // С перезагрузкой гостя итог ядра — не конец: дальше загрузчик сохраняет
                // журнал и выключает машину сам.
                let grace_over = !machine.reboot
                    && done_at.is_some_and(|t| t.elapsed() > Duration::from_secs(3));
                if grace_over {
                    out.timed_out = done_at.is_none();
                    out.killed = true;
                    let _ = child.kill();
                    break;
                }
            }
        }
    }
    shots_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(t) = shots {
        let _ = t.join();
    }
    if machine.keyboard.is_some() && machine.screenshots.is_some() && out.keyboard.is_none() {
        out.keyboard = Some(keyboard.map(collect)
            .unwrap_or_else(|| Err("нет события запуска экранного сценария".into())));
    }
    out.exit = child.wait().ok().and_then(|s| s.code());
    out.stderr = err_thread.join().unwrap_or_default();
    if let Some((_, output)) = &machine.console {
        out.console = String::from_utf8_lossy(&std::fs::read(output).unwrap_or_default()).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpu_probe_requires_options_of_the_requested_model() {
        assert!(gpu_help(b"virtio-gpu-device options:\r\n  blob=<bool>\n"));
        assert!(!gpu_help(b""));
        assert!(!gpu_help(b"virtio-gpu-pci options:\n"));
        assert!(!gpu_help(b"qemu-system-aarch64: -device virtio-gpu-device,help: Device 'virtio-gpu-device' not found\n"));
    }

    #[test]
    fn explicit_firmware_never_falls_back_to_another_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let file = dir.join("Cargo.toml");
        let defaults = ["", file.to_str().unwrap()];
        assert_eq!(find_firmware(None, &defaults), Some(file.clone()));
        let other = dir.join("src/qemu.rs");
        assert_eq!(find_firmware(Some(other.clone()), &defaults), other.canonicalize().ok());
        assert!(find_firmware(Some(dir.to_owned()), &defaults).is_none());
        assert!(find_firmware(Some(file.join("not-a-file")), &defaults).is_none());
        assert!(find_firmware(Some(PathBuf::new()), &defaults).is_none());
    }

    #[test]
    fn console_input_waits_for_the_guest_in_both_uefi_modes() {
        assert!(!console_ready("BdsDxe: loading Boot0001\r\naid-boot: AID UEFI loader\r\n"));
        assert!(console_ready("AID: консоль virtio работает\r\n"));
        assert!(console_ready("\x1b[?25h\r\nоболочка AID — help для списка команд\r\n"));
    }

    #[test]
    fn typed_trigger_fires_on_an_unfinished_line() {
        const STEPS: &[Step] = &[
            Step { after: Trigger::Typed("aid> run "), send: Send::Text("ho\t") },
            Step { after: Trigger::Typed("+trace "), send: Send::Text("\r") },
            Step { after: Trigger::Line("tab 0"), send: Send::Text("x") },
        ];
        let mut f = Feeder::new(STEPS);
        assert_eq!(f.on_partial("\u{1b}[Jaid> ru"), None);
        assert_eq!(f.on_partial("\u{1b}[Jaid> ru\u{1b}[Kn "), Some(b"ho\t".to_vec()));
        // Законченная строка тоже годится; `Line` незаконченной — нет.
        assert_eq!(f.on_line("aid> run hog emit 1 tab +trace ", &[]), Some(b"\r".to_vec()));
        assert_eq!(f.on_partial("tab 0"), None);
        assert_eq!(f.on_line("tab 0", &[]), Some(b"x".to_vec()));
    }

    #[test]
    fn steps_fire_in_order_one_per_line_each_after_its_trigger() {
        const STEPS: &[Step] = &[
            Step::shell("run hog\n"),
            Step { after: Trigger::Event("proc-spawn", "name", "hog"), send: Send::Text("\x03") },
            Step { after: Trigger::Line("hog: код 130"), send: Send::Text("\x04") },
            Step::shell("poweroff\n"),
        ];
        let mut f = Feeder::new(STEPS);
        let mut feed = |line: &str| f.on_line(line, &Event::parse_all(line));
        // Условие будущего шага раньше времени ничего не подаёт.
        assert_eq!(feed("hog: код 130"), None);
        assert_eq!(feed("@aid:proc-spawn pid=5 name=hog caps=3"), None);
        assert_eq!(feed("оболочка AID — help для списка команд"), Some(b"run hog\n".to_vec()));
        // Событие программы (`@имя`) условием ядра не служит; событие с другим значением — тоже.
        assert_eq!(feed(r#"@aid:user name=hog text="@proc-spawn name=hog""#), None);
        assert_eq!(feed("@aid:proc-spawn pid=5 name=mon caps=3"), None);
        assert_eq!(feed("@aid:proc-spawn pid=5 name=hog caps=3"), Some(b"\x03".to_vec()));
        assert_eq!(feed("оболочка AID"), None);
        assert_eq!(feed("hog: код 130"), Some(b"\x04".to_vec()));
        assert_eq!(feed("оболочка AID"), Some(b"poweroff\n".to_vec()));
        assert_eq!(feed("оболочка AID"), None);
        assert_eq!(f.done(), 4);
    }

    #[test]
    fn plain_line_has_no_terminal_sequences() {
        assert_eq!(plain("обычная строка"), "обычная строка");
        // Перерисовка строки ввода, цвет, закрытие ядром незаконченного посреди слова.
        assert_eq!(plain("aid> \r\u{1b}[Kaid> ech"), "aid> aid> ech");
        assert_eq!(plain("\u{1b}[1;31mСамоп\u{1b}\\роверка\u{1b}[0m mem"), "Самопроверка mem");
        assert_eq!(plain("хвост \u{1b}["), "хвост ");
        // Условия шагов ищут текст в такой строке.
        assert!(Trigger::Shell.fires("\u{1b}[?25hоболо\u{1b}\\чка AID — help", &[]));
        assert!(Trigger::Line("aid> echo x").fires("\r\u{1b}[Kaid> echo x", &[]));
    }

    #[test]
    fn console_step_waits_for_a_whole_line_of_the_second_terminal() {
        const STEPS: &[Step] = &[Step::shell("echo один\n"), Step { after: Trigger::Console("два"), send: Send::Text("poweroff\n") }];
        let mut f = Feeder::new(STEPS);
        assert_eq!(f.console_wait(), None);
        assert!(f.on_line("оболочка AID", &[]).is_some());
        assert_eq!(f.console_wait(), Some("два"));
        // Строка порта условием не служит; эхо набранной команды — тоже.
        assert_eq!(f.on_line("два", &[]), None);
        assert_eq!(f.on_console(&["aid> echo два".to_string()]), None);
        assert_eq!(f.on_console(&["echo два".to_string(), " два ".to_string()]), Some(b"poweroff\n".to_vec()));
        assert_eq!((f.done(), f.console_wait()), (2, None));
    }

    #[test]
    fn break_needs_the_mux_and_ctrl_a_is_doubled_there() {
        const PLAIN: &[Step] = &[Step::shell("a\x01b\x03\n")];
        const SAK: &[Step] = &[Step::shell("a\x01b\x03\n"), Step { after: Trigger::Line("готов"), send: Send::Break }];
        // Без BREAK — консоль прямо в stdio, байты как есть.
        let mut plain = Feeder::new(PLAIN);
        assert_eq!(plain.on_line("оболочка AID", &[]), Some(b"a\x01b\x03\n".to_vec()));
        let m = Machine { serial_steps: PLAIN, ..Machine::default() };
        let args = m.args(Path::new("k.img")).join(" ");
        assert!(args.contains("-serial stdio") && !args.contains("mux=on"), "{args}");
        // С BREAK — мультиплексор: `C-a` в тексте удвоен, BREAK — `C-a b`, Ctrl+C — байт гостю.
        let mut sak = Feeder::new(SAK);
        assert_eq!(sak.on_line("оболочка AID", &[]), Some(b"a\x01\x01b\x03\n".to_vec()));
        assert_eq!(sak.on_line("готов", &[]), Some(b"\x01b".to_vec()));
        let m = Machine { serial_steps: SAK, ..Machine::default() };
        let args = m.args(Path::new("k.img")).join(" ");
        assert!(args.contains("-chardev stdio,id=ser0,mux=on,signal=off") && args.contains("-serial chardev:ser0"), "{args}");
        assert!(!args.contains("-serial stdio"), "{args}");
        // Консоль, уведённая в файл, мультиплексором не подменяется.
        let m = Machine { serial_steps: SAK, serial: Some("file:x".into()), ..Machine::default() };
        assert!(!m.args(Path::new("k.img")).join(" ").contains("mux=on"));
    }

    #[test]
    fn cmdline_preserves_quoted_whitespace_and_literal_escapes() {
        let line = r#"@aid:cmdline text="first\u{9}aid.profile=1\raid.ecv=off \\u{9} \"end\"""#;
        assert_eq!(
            Event::parse(line).unwrap().get("text"),
            Some("first\taid.profile=1\raid.ecv=off \\u{9} \"end\"")
        );
        for bad in [
            r#"@aid:cmdline text="aid.profile=1"#,
            r#"@aid:cmdline text="a" text="b""#,
            r#"@aid:cmdline text="\u{d800}""#,
            r#"@aid:cmdline other="a""#,
        ] {
            assert!(Event::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn mutated_cmdline_round_trips_without_extra_events() {
        let seeds = [
            b"aid.sched=baseline\taid.profile=1\raid.ecv=off".to_vec(),
            "тест \"\\\n@aid:done status=ok".as_bytes().to_vec(),
        ];
        aid_mutfuzz::run("cmdline-log", &seeds, 2000, aid_mutfuzz::as_is, |data| {
            let text = String::from_utf8_lossy(data);
            let escaped: String = text.chars().flat_map(char::escape_unicode).collect();
            let events = Event::parse_all(&format!("@aid:cmdline text=\"{escaped}\""));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].get("text"), Some(text.as_ref()));
            let _ = Event::parse_all(&format!("@aid:cmdline text=\"{text}\""));
        });
    }

    #[test]
    fn nested_user_event() {
        let evs = Event::parse_all(r#"@aid:user name=init text="@ipc fast_ns=12 slow_ns=34""#);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[1].name, "@ipc");
        assert_eq!(evs[1].get("slow_ns"), Some("34"));
        // Событие программы — в своём пространстве имён: итог ядра им не подделать (S3).
        let forged = Event::parse_all(r#"@aid:user name=init text="@init exit=0""#);
        assert!(forged.iter().all(|e| e.name != "init"));
        assert_eq!(forged[1].name, "@init");
        assert_eq!(
            Event::parse_all(r#"@aid:user name=init text="привет""#).len(),
            1
        );
    }

    #[test]
    fn echo_does_not_control_developer_terminal() {
        // Поток гостя — недоверенный: эхо в терминал разработчика без управляющих знаков (ESC,
        // C1, BEL, CR), иначе программа гостя могла бы сменить заголовок, писать в буфер обмена
        // (OSC 52) или ждать ответа терминала во вводе.
        assert_eq!(
            printable("a\x1b]52;c;eA==\x07b\r\u{9b}6n\tж"),
            "a\\u{1b}]52;c;eA==\\u{7}b\\u{d}\\u{9b}6n\tж"
        );
        assert_eq!(printable("обычная строка"), "обычная строка");
    }

    #[test]
    fn parse_events() {
        let e =
            Event::parse(r#"@aid:cpu n=0 mpidr=0x0 model="Cortex-A53 r0p4" state=boot"#).unwrap();
        assert_eq!(e.name, "cpu");
        assert_eq!(e.get("model"), Some("Cortex-A53 r0p4"));
        assert_eq!(e.get("state"), Some("boot"));
        let p = Event::parse(r#"@aid:panic core=0x0 msg="a \"b\" \\ c\nd" line=7"#).unwrap();
        assert_eq!(p.get("msg"), Some("a \"b\" \\ c\nd"));
        assert_eq!(p.get("line"), Some("7"));
        assert_eq!(Event::parse("@aid:done").unwrap().fields.len(), 0);
        assert!(Event::parse("обычная строка").is_none());
    }

    #[test]
    fn reboot_uses_a_raw_esp_and_keeps_paths_in_one_drive_option() {
        let mut machine = Machine {
            uefi: Some(Uefi {
                firmware: "efi.fd".into(),
                esp: "путь, с пробелами".into(),
            }),
            ..Machine::default()
        };
        let disk = |m: &Machine| {
            let args = m.args(Path::new("aid.img"));
            args.windows(2).find(|p| p[0] == "-drive").unwrap()[1].clone()
        };
        assert_eq!(disk(&machine), "if=virtio,format=raw,file=fat:rw:путь,, с пробелами");
        machine.reboot = true;
        assert_eq!(disk(&machine), "if=virtio,format=raw,file=путь,, с пробелами/media.img");
    }

    #[test]
    fn extra_pci_roots_leave_the_boot_disk_and_endpoints_on_pci0() {
        let mut machine = Machine {
            uefi: Some(Uefi { firmware: "efi.fd".into(), esp: "esp".into() }),
            acpi: true,
            smmu: true,
            keyboard: Some(Keyboard::Usb),
            ..Machine::default()
        };
        let args = machine.args(Path::new("aid.img")).join(" ");
        assert!(args.contains("-drive if=virtio,") && !args.contains("pxb-pcie"));
        machine.four_pci_roots = true;
        let args = machine.args(Path::new("aid.img"));
        assert!(args.iter().any(|a| a.starts_with("if=none,id=esp,")));
        assert!(args.iter().any(|a| a.starts_with("virtio-blk-pci,bus=pcie.0,drive=esp,")));
        let first = args.iter().position(|a| a.starts_with("pxb-pcie,")).unwrap();
        assert!(args[..first].iter().any(|a| a == "edu"));
        assert!(args[..first].iter().any(|a| a.starts_with("nec-usb-xhci,")));
        assert_eq!(args.iter().filter(|a| a.starts_with("pxb-pcie,")).count(), 3);
        assert_eq!(args.iter().filter(|a| a.starts_with("pci-testdev,bus=pcie.0,")).count(), 17);
    }

    #[test]
    fn downstream_cases_do_not_leave_a_second_edu_on_the_root_bus() {
        for port in [PciPort::Edu, PciPort::EduAndBars, PciPort::EmptyFirst,
            PciPort::HighBus, PciPort::NoAcs, PciPort::Nvme, PciPort::Msix, PciPort::Usb, PciPort::UsbMsix, PciPort::Switch] {
            let args = Machine {
                smmu: true,
                pci_port: Some(port),
                keyboard: matches!(port, PciPort::Usb | PciPort::UsbMsix).then_some(Keyboard::Usb),
                ..Machine::default()
            }.args(Path::new("aid.img"));
            let edu: Vec<_> = args.iter().filter(|a| a.starts_with("edu")).collect();
            assert_eq!(edu.len(), 1);
            let expected = match port {
                PciPort::Usb | PciPort::UsbMsix | PciPort::Nvme | PciPort::Msix => "edu",
                PciPort::Switch => "edu,bus=ds3,addr=0.0",
                PciPort::HighBus | PciPort::EmptyFirst => "edu,bus=rp1,addr=0.0",
                _ => "edu,bus=rp0,addr=0.0",
            };
            assert_eq!(edu[0].as_str(), expected);
            let command = args.join(" ");
            assert!(!command.contains("disable-acs"));
            assert_eq!(command.contains("ioh3420,id=rp0,chassis=1,addr=6.0"), port == PciPort::NoAcs);
            assert_eq!(command.contains("pcie-root-port,id=rp0,"), port != PciPort::NoAcs);
            assert_eq!(command.contains("bus_nr=192"), port == PciPort::HighBus);
            assert_eq!(command.contains("pci-testdev,bus=rp1"), matches!(port,PciPort::EduAndBars|PciPort::Switch));
            assert_eq!(command.contains("nvme,bus=rp0,addr=0.0,serial="), port == PciPort::Nvme);
            assert_eq!(command.contains("intrs=1,bus=rp0"), matches!(port, PciPort::Usb | PciPort::UsbMsix));
            assert_eq!(command.contains("msi=off,msix=on"), port == PciPort::UsbMsix);
            assert_eq!(command.contains("e1000e,bus=rp0"), port == PciPort::Msix);
            assert_eq!(command.contains("hubport,id=isolated"), matches!(port,PciPort::Msix|PciPort::Switch));
            assert_eq!(command.contains("e1000e,bus=rp1,addr=0.1"),port==PciPort::Switch);
            assert_eq!(command.matches("x3130-upstream,").count(),if port==PciPort::Switch {2}else{0});
        }
    }

    #[test]
    fn machine_args() {
        let m = Machine {
            cpu: "max".into(),
            smp: 8,
            clusters: 2,
            append: "aid.selftest=brk".into(),
            ..Machine::default()
        };
        let args = m.args(Path::new("/x/aid.img")).join(" ");
        assert!(args.contains("-machine virt,gic-version=3,virtualization=on"));
        let secure = Machine {
            secure: true,
            ..Machine::default()
        }
        .args(Path::new("/x/aid.img"));
        assert!(
            secure
                .iter()
                .any(|a| a == "virt,gic-version=3,virtualization=on,secure=on")
        );
        assert!(args.contains("-smp 8,sockets=1,clusters=2,cores=4,threads=1"));
        assert!(args.ends_with("-kernel /x/aid.img -append aid.selftest=brk"));
        let numa = Machine { numa: 2, smp: 4, mem_mib: 512, ..Machine::default() }
            .args(Path::new("/x/aid.img")).join(" ");
        assert!(numa.contains("-object memory-backend-ram,id=ram0,size=256M"));
        assert!(numa.contains("-numa node,nodeid=0,memdev=ram0,cpus=0-1"));
        assert!(numa.contains("-numa node,nodeid=1,memdev=ram1,cpus=2-3"));
        let rng = Machine { rng: true, ..Machine::default() }.args(Path::new("/x/aid.img")).join(" ");
        assert!(rng.contains("-device virtio-rng-device,rng=entropy,max-bytes=32,period=5"));
        assert!(rng.contains("virtio-mmio.force-legacy=false"));
        let pair = Machine { net_pair: true, ..Machine::default() }.args(Path::new("/x/aid.img")).join(" ");
        assert_eq!(pair.matches("-netdev hubport,").count(), 2);
        assert_eq!(pair.matches("-device virtio-net-device,").count(), 2);
        for (bars, size) in [(PciBars::High, "8G"), (PciBars::Low, "2M")] {
            let args = Machine { pci_bars: Some(bars), ..Machine::default() }
                .args(Path::new("/x/aid.img")).join(" ");
            assert!(args.contains(&format!("-device pci-testdev,membar={size}")));
            assert_eq!(args.contains(",highmem-mmio=off"), bars == PciBars::Low);
        }
        let smmu = Machine {
            smmu: true,
            ..Machine::default()
        }
        .args(Path::new("/x/aid.img"))
        .join(" ");
        assert!(smmu.contains(",iommu=smmuv3") && smmu.contains("-device edu"));
        assert!(smmu.contains("-device pcie-root-port,id=rp0,chassis=1,addr=6.0"));
        let pair = Machine {
            smmu: true,
            edu_pair: true,
            ..Machine::default()
        }
        .args(Path::new("/x/aid.img"))
        .join(" ");
        assert!(pair.contains("-device edu,addr=5.0,multifunction=on -device edu,addr=5.1"));
        assert!(pair.ends_with("aid.pci_rid_mask=0xfff8"));
        let usb = Machine {
            smmu: true, keyboard: Some(Keyboard::Usb), ..Machine::default()
        }.args(Path::new("/x/aid.img")).join(" ");
        assert!(usb.contains("iommu=smmuv3"));
        assert!(usb.contains("-device nec-usb-xhci,id=xhci,msi=on,msix=off,intrs=1"));
        assert!(usb.contains("-device usb-kbd,bus=xhci.0,port=1,id=bootkbd"));
        assert!(!usb.contains("virtio-keyboard"));
    }
}
