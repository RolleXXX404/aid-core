//! Запуск ядра в QEMU `virt`: параметры, таймаут, захват консоли, события `@aid:`.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::util;

/// Адрес загрузки образа в QEMU `virt`: начало ОЗУ + 2 МиБ (text_offset = 0).
pub const LOAD_BASE: u64 = 0x4000_0000 + 0x20_0000;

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

/// Параметры машины.
#[derive(Clone, Debug)]
pub struct Machine {
    pub cpu: String,
    pub smp: u32,
    /// 0 — топологию не задавать.
    pub clusters: u32,
    pub gic: u8,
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
    /// Путь UEFI (раздел 5.1): прошивка EDK2 и каталог ESP с `aid-boot` — вместо `-kernel`.
    pub uefi: Option<Uefi>,
    /// SMMUv3 (`iommu=smmuv3`, переводит только PCIe) и устройство `edu` на PCIe — для
    /// самопроверки `smmu` (раздел 12.5).
    pub smmu: bool,
    /// С `smmu`: вместо одной edu — две функции edu в слоте 5 (05.0 и 05.1) с маской RID
    /// `0xfff8` (`aid.pci_rid_mask`, отладочное ядро): общий StreamID и DeviceID, как у функций
    /// одного устройства при `iommu-map-mask` (ADR 042).
    pub edu_pair: bool,
    /// Перезагрузка гостя — не конец прогона (без `-no-reboot`): журнал на ESP
    /// (`aid.log=esp`) сохраняет загрузчик при следующем запуске, после тёплой перезагрузки.
    pub reboot: bool,
    /// С `uefi`: прошивка отдаёт таблицы ACPI, а не DT (как плата в режиме ACPI) — дерево
    /// строит `aid-boot` (ADR 044).
    pub acpi: bool,
    /// Ввод последовательного порта по фазам (оболочка на UART, режим службы init): фаза k
    /// подаётся в stdin QEMU при k-м появлении `SERIAL_TRIGGER` в выводе (k-й запуск
    /// оболочки). Пусто — stdin закрыт.
    pub serial_input: &'static [&'static str],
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

/// Строка вывода, после которой подаётся очередная фаза `Machine::serial_input`: приветствие
/// оболочки.
pub const SERIAL_TRIGGER: &str = "оболочка AID";

/// Загрузка через UEFI: прошивка EDK2 и каталог, который QEMU отдаёт ей как диск FAT.
#[derive(Clone, Debug)]
pub struct Uefi {
    pub firmware: PathBuf,
    pub esp: PathBuf,
}

/// Прошивка EDK2 для `virt` (пакеты Debian/Ubuntu и Fedora).
pub fn uefi_firmware() -> Option<PathBuf> {
    [
        "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd",
        "/usr/share/AAVMF/AAVMF_CODE.fd",
        "/usr/share/edk2/aarch64/QEMU_EFI.fd",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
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
            gic: 3,
            el2: true,
            mem_mib: 512,
            append: String::new(),
            timeout: Duration::from_secs(60),
            serial: None,
            initrd: None,
            console: None,
            disk: None,
            uefi: None,
            smmu: false,
            edu_pair: false,
            reboot: false,
            acpi: false,
            serial_input: &[],
            screenshots: None,
            icount: false,
        }
    }
}

impl Machine {
    pub fn args(&self, image: &Path) -> Vec<String> {
        let mut machine = format!("virt,gic-version={}", self.gic);
        if self.el2 {
            machine.push_str(",virtualization=on");
        }
        if self.uefi.is_some() && !self.acpi {
            // Прошивка отдаёт DT (как плата в режиме Device Tree), а не таблицы ACPI.
            machine.push_str(",acpi=off");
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
        let serial = self.serial.as_deref().unwrap_or("stdio");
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
            args.push(format!(
                "if=virtio,format=raw,file=fat:rw:{}",
                uefi.esp.display()
            ));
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
        if self.console.is_some() || self.disk.is_some() {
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
        if self.smmu && self.edu_pair {
            args.push("-device".into());
            args.push("edu,addr=5.0,multifunction=on".into());
            args.push("-device".into());
            args.push("edu,addr=5.1".into());
        } else if self.smmu {
            // PCI-устройство с DMA за SMMU: самопроверка `smmu` гоняет через него домен.
            args.push("-device".into());
            args.push("edu".into());
        }
        if self.smmu {
            // Мост PCI–PCI (заголовок типа 1) на корневой шине: после регистрации функций
            // фильтр конфигурации не даёт переписать его шины и окна (ADR 042, MDI-04).
            args.push("-device".into());
            args.push("pcie-root-port,id=rp0,chassis=1,addr=6.0".into());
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
}

impl Outcome {
    pub fn event(&self, name: &str) -> Option<&Event> {
        self.events.iter().find(|e| e.name == name)
    }

    pub fn events_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Event> + 'a {
        self.events.iter().filter(move |e| e.name == name)
    }
}

/// Запустить QEMU, вывести консоль (если `echo`) и дождаться выключения или таймаута.
/// FIFO ввода консоли для пути UEFI.
fn console_fifo(input: &Path) -> PathBuf {
    input.with_extension("fifo")
}

/// Ввод консоли для пути UEFI. EDK2 сам берёт virtio-console в свои консоли и съел бы
/// сценарий до ядра, поэтому ввод — FIFO, а сценарий пишется в него, только когда в выводе
/// консоли появится строка ядра (`AID:`). Открытие FIFO на запись ждёт, пока QEMU откроет
/// его на чтение (и наоборот).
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
            if std::fs::read_to_string(&output).is_ok_and(|s| s.contains("AID:")) {
                let _ = fifo.write_all(&script);
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    Ok(())
}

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
        .stdin(if !machine.serial_input.is_empty() {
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
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = child.stdout.take().expect("stdout piped");
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut buf = Vec::new();
        while reader.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
            let line = String::from_utf8_lossy(&buf)
                .trim_end_matches(['\n', '\r'])
                .to_string();
            if tx.send(line).is_err() {
                break;
            }
            buf.clear();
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
    let mut phase = 0;
    let shots_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut shots: Option<std::thread::JoinHandle<()>> = None;
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => {
                if echo {
                    println!("│ {}", printable(&line));
                }
                for ev in Event::parse_all(&line) {
                    if ev.name == "done" {
                        done_at = Some(Instant::now());
                    }
                    out.events.push(ev);
                }
                if let Some(s) = &machine.screenshots {
                    if shots.is_none() && line.contains(s.trigger) {
                        let (s, stop) = (s.clone(), shots_stop.clone());
                        shots = Some(std::thread::spawn(move || take_screens(s, stop)));
                    } else if shots.is_some() && s.stop.iter().any(|m| line.contains(m)) {
                        shots_stop.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                if let Some(text) = machine.serial_input.get(phase)
                    && line.contains(SERIAL_TRIGGER)
                {
                    if let Some(pipe) = serial.as_mut() {
                        use std::io::Write;
                        let _ = pipe.write_all(text.as_bytes()).and_then(|()| pipe.flush());
                    }
                    phase += 1;
                }
                out.lines.push(line);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(Some(_)) = child.try_wait() {
                    // Дочитать хвост и выйти.
                    while let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
                        out.events.extend(Event::parse_all(&line));
                        out.lines.push(line);
                    }
                    break;
                }
                // С перезагрузкой гостя итог ядра — не конец: дальше загрузчик сохраняет
                // журнал и выключает машину сам.
                let grace_over = !machine.reboot
                    && done_at.is_some_and(|t| t.elapsed() > Duration::from_secs(3));
                if Instant::now() > deadline || grace_over {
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
    out.exit = child.wait().ok().and_then(|s| s.code());
    out.stderr = err_thread.join().unwrap_or_default();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(args.contains("-smp 8,sockets=1,clusters=2,cores=4,threads=1"));
        assert!(args.ends_with("-kernel /x/aid.img -append aid.selftest=brk"));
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
    }
}
