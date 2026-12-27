// SPDX-License-Identifier: Apache-2.0
//! Лаборатория (AID Labs, разделы 8–9 программы исследований): воспроизводимые замеры и
//! трасса горячих путей.
//!
//! `lab bench` — образ под QEMU с `-icount shift=0`: 1 нс гостевого времени = 1 инструкция, так
//! что метрики init (`@ipc`, `@ipcx`, `@ring`) читаются как число инструкций. Итог сверяется с
//! базовой линией, которую записывает `--save`.
//!
//! `lab trace` — окно исполнения по одной инструкции: точка входа — функция ядра с условием на
//! кадр потока (x0 — его адрес, x[n] — по смещению 8·n) или функция init, которую зовёт только
//! замер; дальше — сырые шаги gdbstub QEMU (пакет `s`), а не `stepi` gdb: тот перешагивает пары
//! LDXR/STXR программно и недосчитывает атомарные операции. Итог — раскладка по функциям и
//! строкам исходника и файлы в `target/aidctl/`.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aid_abi::sys;
use aid_hwgraph::IsaLevel;

use crate::json::Json;
use crate::qemu::{self, Event, Machine, Outcome};
use crate::report::Report;
use crate::{kbuild, run, util};


/// Начало адресов ядра: всё ниже — код EL0.
const KERNEL_VA: u64 = 0xffff_0000_0000_0000;

/// Машина замеров (раздел 8 программы): одно ЦП-ядро cortex-a53, вход в EL2, 512 МиБ.
fn machine(root: &Path, built: &kbuild::Built, append: &str) -> Machine {
    Machine {
        smp: 1,
        icount: true,
        append: append.to_string(),
        timeout: Duration::from_secs(1800),
        initrd: Some(built.package.clone()),
        console: run::console_files(root),
        ..Machine::default()
    }
}

fn lab_dir(root: &Path) -> PathBuf {
    let dir = root.join("target").join("aidctl");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// «1 инструкция», «2 инструкции», «5 инструкций».
fn instructions(n: u64) -> String {
    let word = match (n % 10, n % 100) {
        (1, 11) | (2..=4, 12..=14) | (0 | 5..=9, _) => "инструкций",
        (1, _) => "инструкция",
        _ => "инструкции",
    };
    format!("{n} {word}")
}

// ---------------------------------------------------------------------------------------
// bench
// ---------------------------------------------------------------------------------------

/// Метрики прогона init: ключ (так он пишется в базовую линию) и значение.
fn metrics(out: &Outcome) -> Vec<(&'static str, u64)> {
    let num = |e: Option<&Event>, key: &str| {
        let mut values = e?.fields.iter().filter(|(k, _)| k == key);
        values.next()?.1.parse::<u64>().ok().filter(|_| values.next().is_none())
    };
    let init = |name: &str| {
        let mut samples = out.events.windows(2)
            .filter(|w| w[0].name == "user" && w[0].get("name") == Some("init") && w[1].name == name);
        samples.next().filter(|_| samples.next().is_none()).map(|w| &w[1])
    };
    // `@ipc` — метрика init, `ipc` — счётчики ядра (`fast`, `slow`).
    let user = init("@ipc");
    let kernel = out.event("ipc");
    let ring = init("@ring");
    let mut m = Vec::new();
    for (key, value) in [
        ("ipc", num(user, "fast_ns")),
        ("ipcx", num(init("@ipcx"), "fast_ns")),
        ("ring32", num(ring, "enter32_ns")),
        ("sys32", num(ring, "sys32_ns")),
        ("fixed32", num(ring, "fixed32_ns")),
        ("ipccap", num(init("@ipccap"), "call_ns")),
        ("ringipc", num(init("@ringipc"), "call_ns")),
        ("fast", num(kernel, "fast")),
        ("slow", num(kernel, "slow")),
    ] {
        if let Some(v) = value {
            m.push((key, v));
        }
    }
    m
}

fn baseline_path(root: &Path, level: IsaLevel, release: bool, profile: bool) -> PathBuf {
    let build = if release { "release" } else { "debug" };
    let kind = if profile { "profile" } else { "normal" };
    lab_dir(root).join(format!("bench-baseline-{}-{build}-{kind}.txt", level.name()))
}

/// Базовая линия: строки `ключ=значение`.
fn read_baseline(path: &Path) -> HashMap<String, u64> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            Some((k.trim().to_string(), v.trim().parse().ok()?))
        })
        .collect()
}

fn write_metrics(path: &Path, m: &[(&str, u64)]) -> std::io::Result<()> {
    let text: String = m.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(path, text)
}

/// « (база 3920: −78,0 %)» или пусто; `per` — делитель, если значение дано на операцию, а
/// в базе лежит сумма (пакет из 32 операций).
fn versus(base: &HashMap<String, u64>, key: &str, value: u64, per: u64) -> String {
    match base.get(key).map(|b| b / per.max(1)) {
        Some(b) if b > 0 && b != value => {
            let pct = (value as f64 - b as f64) * 100.0 / b as f64;
            let sign = if pct < 0.0 { "−" } else { "+" };
            format!(" (база {b}: {sign}{:.1} %)", pct.abs()).replace('.', ",")
        }
        Some(_) => " (как в базе)".to_string(),
        None => String::new(),
    }
}

pub fn bench(root: &Path, level: IsaLevel, release: bool, save: bool, profile: bool) -> Report {
    let mut r = Report::new("lab bench");
    if qemu::version().is_none() {
        r.error("AID-ENV-0003", format!("не найден {}", qemu::binary()));
        return r;
    }
    let Some(built) = kbuild::build(root, level, release, &mut r) else {
        return r;
    };
    let machine = machine(root, &built, if profile { "aid.profile=1" } else { "" });
    let out = qemu::run(&machine, &built.image, &[], false);
    if let Some(err) = &out.spawn_error {
        r.error("AID-RUN-0001", err.clone());
        return r;
    }
    if !run::unique_fields(&out, &mut r) {
        return r;
    }
    // Событий `init` несколько (запуск, завершение): код выхода — в том, где есть `exit`.
    let mut exits = out.events_named("init").filter_map(|e| e.get("exit"));
    match exits.next() {
        Some("0") if exits.next().is_none() && !out.timed_out
            && out.events_named("done").count() == 1
            && out.event("done").and_then(|e| e.get("status")) == Some("ok")
            && out.events_named("selftest").all(|e| e.get("result") == Some("ok")) => {
                r.ok("init", "ядро и init подтвердили завершение проверок")
            }
        other => {
            r.error(
                "AID-LAB-0001",
                format!("не подтверждено завершение проверок, первый код init: {}", other.unwrap_or("?")),
            )
            .details = out.lines.iter().rev().take(6).rev().cloned().collect();
        }
    }
    let m = metrics(&out);
    crate::runtime::lifetimes(&out.events, &mut r);
    let get = |key: &str| m.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    for key in [
        "ipc", "ipcx", "ring32", "sys32", "fixed32", "ipccap", "ringipc", "fast", "slow",
    ] {
        if get(key).is_none() || (get(key) == Some(0) && !matches!(key, "fast" | "slow")) {
            r.error("AID-LAB-0002", format!("в выводе нет метрики «{key}»"));
        }
    }
    let baseline = baseline_path(root, level, release, profile);
    let base = read_baseline(&baseline);
    if let (Some(ipc), Some(ipcx)) = (get("ipc"), get("ipcx")) {
        r.ok(
            "IPC: круг call + reply_recv на одном ЦП-ядре",
            format!(
                "{} внутри процесса{}, {} между процессами{}",
                instructions(ipc),
                versus(&base, "ipc", ipc, 1),
                instructions(ipcx),
                versus(&base, "ipcx", ipcx, 1)
            ),
        );
    }
    if let (Some(ring32), Some(sys32)) = (get("ring32"), get("sys32")) {
        let delta = ring32 as f64 * 100.0 / sys32.max(1) as f64 - 100.0;
        r.ok(
            "кольцо против вызовов",
            format!(
                "операция в пакете из 32 — {}{}, вызов — {}{}; изменение числа инструкций {:+.1} %",
                instructions(ring32 / 32),
                versus(&base, "ring32", ring32 / 32, 32),
                instructions(sys32 / 32),
                versus(&base, "sys32", sys32 / 32, 32),
                delta
            )
            .replace(".", ","),
        );
    }
    if let (Some(ring32), Some(fixed32)) = (get("ring32"), get("fixed32")) {
        let delta = fixed32 as f64 * 100.0 / ring32.max(1) as f64 - 100.0;
        // Знак — по факту: на вечных объектах (часах) обычный поиск не удерживает объект, и
        // слот кольца выигрывать перестаёт.
        let sign = if delta < 0.0 { "−" } else { "+" };
        r.ok(
            "зарегистрированный дескриптор",
            format!(
                "операция в пакете из 32 — {}{}; против обычного дескриптора — {sign}{:.1} %",
                instructions(fixed32 / 32),
                versus(&base, "fixed32", fixed32 / 32, 32),
                delta.abs()
            )
            .replace('.', ","),
        );
    }
    if let (Some(cap), Some(ring)) = (get("ipccap"), get("ringipc")) {
        r.ok(
            "IPC: обычный путь и кольцо",
            format!(
                "круг с capability туда и обратно между процессами — {}{}; IPC_CALL из кольца \
                 потоку-серверу — {}{}",
                instructions(cap),
                versus(&base, "ipccap", cap, 1),
                instructions(ring),
                versus(&base, "ringipc", ring, 1)
            ),
        );
    }
    if let (Some(fast), Some(slow)) = (get("fast"), get("slow")) {
        r.ok(
            "быстрый путь IPC",
            format!("{fast} прямых переключений, {slow} отказов за прогон init"),
        );
    }
    let mode = if release { "release" } else { "debug" };
    let dir = lab_dir(root);
    let sessions = match crate::runtime::sessions(&out.events, crate::runtime::Source::Guest) {
        Ok(s) if matches!(&s, Json::Arr(rows) if rows.len()==1)
            && out.event("boot-output").is_some() == profile => s,
        result => {
            r.error("AID-RUN-0015", result.err().unwrap_or_else(|| "неполный замер или другой профиль".to_string()));
            Json::Null
        }
    };
    if !r.has_errors() {
        let _ = write_metrics(&dir.join("bench-last.txt"), &m);
    }
    if save && !r.has_errors() {
        match write_metrics(&baseline, &m) {
            Ok(()) => r.ok(
                "базовая линия",
                format!("записана: {}", util::rel(root, &baseline)),
            ),
            Err(e) => {
                r.error("AID-LAB-0002", format!("базовая линия не записана: {e}"));
            }
        }
    }
    r.data = Json::obj()
        .with("build", mode)
        .with("level", level.name())
        .with("image", built.to_json(root))
        .with("unit", "guest_instructions")
        .with(
            "metrics",
            Json::Obj(
                m.iter()
                    .map(|(k, v)| (k.to_string(), Json::from(*v)))
                    .collect(),
            ),
        )
        .with("machine", run::machine_json(&machine, &built.image))
        .with("sessions", sessions)
        .with("qemu", machine.args(&built.image).join(" "));
    r
}

// ---------------------------------------------------------------------------------------
// trace
// ---------------------------------------------------------------------------------------

/// Какое окно снимать.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Один CLOCK_READ в цикле sys32 с проверкой обоих входов.
    Sys,
    /// Круг IPC: вызов клиента, ответ сервера, до следующего вызова.
    Ipc,
    /// Вход в кольцо с 32 операциями (замер init) и цикл EL0 до следующего входа.
    Ring,
    /// Круг вызова с capability туда и обратно между процессами (обычный путь IPC).
    IpcCap,
    /// Круг `IPC_CALL` из кольца потоку-серверу.
    RingIpc,
}

impl Scenario {
    pub fn parse(s: &str) -> Option<Scenario> {
        match s {
            "sys" => Some(Scenario::Sys),
            "ipc" => Some(Scenario::Ipc),
            "ring" => Some(Scenario::Ring),
            "ipccap" => Some(Scenario::IpcCap),
            "ringipc" => Some(Scenario::RingIpc),
            _ => None,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Scenario::Sys => "системный вызов CLOCK_READ в цикле sys32",
            Scenario::Ipc => "круг IPC (call → reply_recv)",
            Scenario::Ring => "вход в кольцо с 32 операциями и цикл EL0",
            Scenario::IpcCap => "круг вызова с capability между процессами",
            Scenario::RingIpc => "круг IPC_CALL из кольца потоку-серверу",
        }
    }

    /// Где окно начинается.
    fn anchor(self) -> Anchor {
        match self {
            Scenario::Ipc | Scenario::Sys => Anchor::Kernel("aid_user_exception"),
            Scenario::Ring => Anchor::Init("aid_init::bench_ring_enter"),
            Scenario::IpcCap => Anchor::Init("aid_init::bench_cap_call"),
            Scenario::RingIpc => Anchor::Init("aid_init::bench_ring_call"),
        }
    }

    /// Условие gdb на точку входа (`None` — без условия). У IPC — номер вызова в кадре
    /// потока при входе в `aid_user_exception`: x0 — адрес кадра, номер — младшие 16 бит x8.
    fn condition(self) -> Option<String> {
        match self {
            Scenario::Sys | Scenario::Ipc => Some(format!(
                "(*(unsigned long *)($x0 + 64) & 0xffff) == {}",
                if self == Scenario::Ipc { sys::IPC_CALL } else { sys::CLOCK_READ }
            )),
            Scenario::Ring | Scenario::IpcCap | Scenario::RingIpc => None,
        }
    }

    /// Сколько срабатываний пропустить, чтобы путь был прогрет: IPC — внутри первого
    /// ping-pong из 2000 кругов, кольцо — 9 кругов замера из 64 (окно — 10-й), замеры обычного
    /// пути и IPC в кольце — 9 из 200.
    fn skip(self) -> u32 {
        match self {
            Scenario::Ipc => 1000,
            Scenario::Sys => 16,
            Scenario::Ring | Scenario::IpcCap | Scenario::RingIpc => 9,
        }
    }

    /// Сколько раз точка входа сработает ещё до конца окна: у IPC — ответ сервера и новый
    /// вызов (оба — входы в ядро), у кольца — вызов следующего круга.
    fn entries(self) -> u32 {
        match self {
            Scenario::Ipc => 2,
            Scenario::Sys | Scenario::Ring | Scenario::IpcCap | Scenario::RingIpc => 1,
        }
    }
}

/// Точка входа окна: функция ядра или программы init. Условие окна, проверяемое при каждом
/// входе в ядро, стоит остановки QEMU — а тесты init до замера колец входят в ядро десятки
/// тысяч раз, поэтому окно кольца начинается в самой init, в функции, которую зовёт только
/// замер.
enum Anchor {
    Kernel(&'static str),
    Init(&'static str),
}

/// Программы EL0 ядро грузит с этой базы (`IMAGE_BASE` в kernel/nucleus/src/user.rs);
/// трасса сверяет её с журналом загрузки init.
const USER_IMAGE_BASE: u64 = 0x40_0000;

/// Скрипт gdb: условная точка останова, пропуск, затем `stepi` с записью PC до конца окна.
const GDB_SCRIPT: &str = r#"import gdb, os
e = os.environ
gdb.execute("set pagination off")
gdb.execute("set confirm off")
# Условие окна написано на C: образ — на Rust, и без этого gdb разбирал бы его как Rust.
gdb.execute("set language c")
gdb.execute("target remote " + e["AID_TRACE_REMOTE"])
anchor = int(e["AID_TRACE_ANCHOR"], 16)
cond = e.get("AID_TRACE_COND", "")
warm = int(e["AID_TRACE_WARM"], 16)
if warm:
    # В init два цикла по 64 входа в кольцо, затем sys32.
    # Не меняем измеряемый цикл ради точки останова.
    gdb.execute("hbreak *0x%x" % warm)
    gdb.execute("ignore $bpnum 127")
    gdb.execute("continue")
    gdb.execute("delete")
gdb.execute("hbreak *0x%x%s" % (anchor, " if " + cond if cond else ""))
gdb.execute("ignore $bpnum " + e["AID_TRACE_SKIP"])
gdb.execute("continue")
gdb.execute("delete")
entries = int(e["AID_TRACE_ENTRIES"])
limit = int(e["AID_TRACE_LIMIT"])


def packet(text):
    # Сырой пакет протокола gdb: ответ — строка после «received:» в кавычках.
    reply = gdb.execute("maint packet " + text, to_string=True)
    return reply.rsplit("received: ", 1)[-1].strip().strip('"')


def pc():
    # Регистр 32 (0x20) — PC; байты в порядке little-endian.
    return int.from_bytes(bytes.fromhex(packet("p20")), "little")


def check_syscall():
    if not warm:
        return
    frame = int.from_bytes(bytes.fromhex(packet("p0")), "little")
    vector = int.from_bytes(bytes.fromhex(packet("p1")), "little")
    nr = int.from_bytes(bytes.fromhex(packet("m%x,8" % (frame + 64))), "little")
    if vector & 15 != 8 or nr != int(e["AID_TRACE_SYSCALL"]):
        raise gdb.GdbError("expected CLOCK_READ at both ends of sys32 window")


# Шаг — пакетом «s» прямо в gdbstub QEMU: stepi gdb перешагивает пары LDXR/STXR
# программно (точка за последовательностью и continue) и на спин-блокировках
# отпускает машину.
seen = 0
n = 0
check_syscall()
with open(e["AID_TRACE_OUT"], "w") as out:
    while n < limit:
        here = pc()
        if n > 0 and here == anchor:
            seen += 1
            if seen == entries:
                check_syscall()
                print("AID-TRACE-COMPLETE %d" % n)
                break
        out.write("%x\n" % here)
        if not packet("s").startswith(("S", "T")):
            break
        n += 1
gdb.execute("kill")
"#;

/// Функции образа по возрастанию адреса (`nm -n -C`, только код).
fn functions(elf: &Path) -> Vec<(u64, String)> {
    let mut cmd = Command::new("nm");
    cmd.env("LC_ALL", "C")
        .args(["-n", "-C", "--defined-only"])
        .arg(elf);
    let Some(out) = util::capture(&mut cmd).filter(|o| o.status.success()) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let addr = u64::from_str_radix(parts.next()?, 16).ok()?;
            let kind = parts.next()?;
            let name = parts.next()?;
            matches!(kind, "t" | "T" | "W" | "w").then(|| (addr, name.to_string()))
        })
        .collect()
}

/// Функция, в которой лежит адрес: ближайшее начало не выше него.
fn nearest(funcs: &[(u64, String)], addr: u64) -> Option<&str> {
    let i = funcs.partition_point(|(a, _)| *a <= addr).checked_sub(1)?;
    Some(&funcs[i].1)
}

fn find_symbol(funcs: &[(u64, String)], name: &str) -> Option<u64> {
    funcs.iter().find(|(_, n)| n == name).map(|(a, _)| *a)
}

/// Имена кода по адресу: ядро — по его символам, EL0 — по символам init (со сдвигом на
/// базу загрузки).
struct Symbols {
    kernel: Vec<(u64, String)>,
    init: Vec<(u64, String)>,
}

impl Symbols {
    fn name(&self, pc: u64) -> String {
        if pc >= KERNEL_VA {
            return nearest(&self.kernel, pc).unwrap_or("?").to_string();
        }
        match pc
            .checked_sub(USER_IMAGE_BASE)
            .and_then(|off| nearest(&self.init, off))
        {
            Some(name) => format!("EL0 {name}"),
            None => "EL0".to_string(),
        }
    }
}

/// Точка входа ELF64 (`e_entry`).
fn elf_entry(path: &Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.get(..4)? != b"\x7fELF" || *bytes.get(4)? != 2 {
        return None;
    }
    Some(u64::from_le_bytes(bytes.get(24..32)?.try_into().ok()?))
}

/// Для каждого адреса — самое внутреннее место в исходниках проекта (не `core`): цепочка
/// встраивания из `addr2line -i`.
fn source_lines(root: &Path, elf: &Path, pcs: &[u64]) -> HashMap<u64, String> {
    let mut result = HashMap::new();
    if pcs.is_empty() {
        return result;
    }
    let Ok(mut child) = Command::new("addr2line")
        .env("LC_ALL", "C")
        .args(["-a", "-f", "-C", "-i", "-e"])
        .arg(elf)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return result;
    };
    // Адреса — в stdin отдельным потоком: иначе большой вывод забьёт трубу.
    let input: String = pcs.iter().map(|pc| format!("{pc:#x}\n")).collect();
    let mut stdin = child.stdin.take().expect("stdin piped");
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let Ok(out) = child.wait_with_output() else {
        return result;
    };
    let _ = writer.join();
    let prefix = format!("{}/", root.display());
    let mut current: Option<u64> = None;
    let mut function = String::new();
    // После адреса строки идут парами: функция (в имени бывает «::»), затем «файл:строка»;
    // пар столько, сколько уровней встраивания, самый внутренний — первый.
    let mut expect_function = false;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(pc) = line
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        {
            current = Some(pc);
            expect_function = true;
            continue;
        }
        let Some(pc) = current else {
            continue;
        };
        if expect_function {
            function = line.to_string();
            expect_function = false;
            continue;
        }
        expect_function = true;
        if result.contains_key(&pc) {
            continue;
        }
        if let Some(place) = project_place(line, &prefix) {
            result.insert(pc, format!("{place} ({})", short_name(&function)));
        }
    }
    result
}

/// «файл:строка» из строки `addr2line`, если файл — проекта: путь от корня (`prefix`) или
/// относительный (`./…`: так rustc пишет файлы членов workspace); пометка
/// «(discriminator N)» отбрасывается.
fn project_place<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let rel = line
        .strip_prefix(prefix)
        .or_else(|| line.strip_prefix("./"))?;
    rel.split(" (").next()
}

/// Короткое имя функции: `Тип::метод` или `модуль::функция` — без путей крейтов и
/// параметров обобщения (`<aid_sched::RunQueue>::transfer::<…>` → `RunQueue::transfer`).
fn short_name(full: &str) -> String {
    // Убрать «::<…>» — параметры обобщения функции.
    let mut s = String::new();
    let mut depth = 0usize;
    let chars: Vec<char> = full.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if depth == 0 && chars[i] == ':' && chars.get(i + 2) == Some(&'<') {
            depth = 1;
            i += 3;
            continue;
        }
        if depth > 0 {
            match chars[i] {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
            i += 1;
            continue;
        }
        s.push(chars[i]);
        i += 1;
    }
    // «<Тип<…> as Типаж>::метод» → «Тип::метод».
    if let Some(inner) = s.strip_prefix('<') {
        let mut depth = 1usize;
        let end = inner
            .char_indices()
            .find(|&(_, c)| {
                match c {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .map_or(inner.len(), |(i, _)| i);
        let ty = inner[..end].split(" as ").next().unwrap_or("");
        let ty = ty.split('<').next().unwrap_or(ty);
        let ty = ty.rsplit("::").next().unwrap_or(ty);
        s = format!("{ty}{}", &inner[(end + 1).min(inner.len())..]);
    }
    let mut parts: Vec<&str> = s.rsplit("::").take(2).collect();
    parts.reverse();
    parts.join("::")
}

/// «12,3» — доля с запятой.
fn percent(n: u64, total: u64) -> String {
    format!("{:.1}", n as f64 * 100.0 / total.max(1) as f64).replace('.', ",")
}

/// Текст инструкций образа по адресу (`objdump -d`); без objdump — пусто.
fn disassembly(elf: &Path) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    for tool in ["objdump", "aarch64-linux-gnu-objdump", "llvm-objdump"] {
        let mut cmd = Command::new(tool);
        cmd.env("LC_ALL", "C")
            .args(["-d", "--no-show-raw-insn"])
            .arg(elf);
        let Some(out) = util::capture(&mut cmd).filter(|o| o.status.success()) else {
            continue;
        };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some((addr, text)) = line.trim_start().split_once(":\t") else {
                continue;
            };
            if let Ok(a) = u64::from_str_radix(addr, 16) {
                map.insert(a, text.replace('\t', " "));
            }
        }
        break;
    }
    map
}

/// Подождать процесс не дольше `limit`; по истечении — убить.
fn wait_for(child: &mut Child, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(Some(exit)) = child.try_wait() {
            return exit.success();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Счёт по ключу, по убыванию: (ключ, число).
fn ranked<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<(&'a str, u64)> {
    let mut counts: HashMap<&str, u64> = HashMap::new();
    for k in keys {
        *counts.entry(k).or_default() += 1;
    }
    let mut v: Vec<(&str, u64)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v
}

pub fn trace(
    root: &Path,
    scenario: Scenario,
    level: IsaLevel,
    release: bool,
    limit: u32,
) -> Report {
    let mut r = Report::new("lab trace");
    if qemu::version().is_none() {
        r.error("AID-ENV-0003", format!("не найден {}", qemu::binary()));
        return r;
    }
    if util::tool_version("gdb", &["--version"]).is_none() {
        r.error("AID-ENV-0004", "gdb не найден");
        return r;
    }
    let Some(built) = kbuild::build(root, level, release, &mut r) else {
        return r;
    };
    let init_elf = root
        .join("target")
        .join("user")
        .join(kbuild::TARGET)
        .join(if release { "release" } else { "debug" })
        .join("aid-init");
    let syms = Symbols {
        kernel: functions(&built.elf),
        init: functions(&init_elf),
    };
    let (name, anchor) = match scenario.anchor() {
        Anchor::Kernel(name) => (name, find_symbol(&syms.kernel, name)),
        Anchor::Init(name) => (
            name,
            find_symbol(&syms.init, name).map(|a| a + USER_IMAGE_BASE),
        ),
    };
    let Some(anchor) = anchor else {
        r.error("AID-LAB-0003", format!("в образе нет символа {name}"));
        return r;
    };
    let warm = if scenario == Scenario::Sys {
        let Some(pc) = find_symbol(&syms.init, "aid_init::bench_ring_enter") else {
            r.error("AID-LAB-0003", "в init нет точки входа замера кольца");
            return r;
        };
        pc + USER_IMAGE_BASE
    } else {
        0
    };
    let dir = lab_dir(root);
    let (script, trace_file, serial) = (
        dir.join("trace.py"),
        dir.join("trace.txt"),
        dir.join("trace-serial.log"),
    );
    if let Err(e) = std::fs::write(&script, GDB_SCRIPT) {
        r.error("AID-LAB-0003", format!("скрипт gdb не записан: {e}"));
        return r;
    }
    let _ = std::fs::remove_file(&trace_file);
    // Без KASLR код живёт ровно по адресам ELF.
    let mut machine = machine(root, &built, "aid.kaslr=0");
    machine.serial = Some(format!("file:{}", serial.display()));
    let port = 20000 + std::process::id() % 10000;
    let remote = format!("127.0.0.1:{port}");
    let Ok(mut vm) = Command::new(qemu::binary())
        .args(machine.args(&built.image))
        .args(["-gdb", &format!("tcp:{remote}"), "-S"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        r.error("AID-RUN-0001", "QEMU не запустился");
        return r;
    };
    // gdbstub QEMU поднимается не мгновенно.
    std::thread::sleep(Duration::from_millis(500));
    let log_path = dir.join("trace-gdb.log");
    let Ok(gdb_log) = std::fs::File::create(&log_path) else {
        let _ = vm.kill();
        let _ = vm.wait();
        r.error("AID-LAB-0003", "журнал gdb не создан");
        return r;
    };
    let gdb = Command::new("gdb")
        .args(["-q", "-nx", "-batch", "-x"])
        .arg(&script)
        .arg(&built.elf)
        .env("AID_TRACE_REMOTE", &remote)
        .env("AID_TRACE_ANCHOR", format!("{anchor:x}"))
        .env("AID_TRACE_WARM", format!("{warm:x}"))
        .env("AID_TRACE_SYSCALL", sys::CLOCK_READ.to_string())
        .env("AID_TRACE_COND", scenario.condition().unwrap_or_default())
        .env("AID_TRACE_SKIP", scenario.skip().to_string())
        .env("AID_TRACE_ENTRIES", scenario.entries().to_string())
        .env("AID_TRACE_LIMIT", limit.to_string())
        .env("AID_TRACE_OUT", &trace_file)
        .stdin(Stdio::null())
        .stdout(
            gdb_log
                .try_clone()
                .map_or_else(|_| Stdio::null(), Stdio::from),
        )
        .stderr(
            gdb_log
                .try_clone()
                .map_or_else(|_| Stdio::null(), Stdio::from),
        )
        .spawn();
    let finished = match gdb {
        Ok(mut g) => wait_for(&mut g, Duration::from_secs(3600)),
        Err(e) => {
            let _ = vm.kill();
            let _ = vm.wait();
            r.error("AID-ENV-0004", format!("gdb не запустился: {e}"));
            return r;
        }
    };
    let _ = vm.kill();
    let _ = vm.wait();
    let raw = std::fs::read_to_string(&trace_file).unwrap_or_default();
    let pcs: Vec<u64> = raw
        .lines()
        .filter_map(|l| u64::from_str_radix(l.trim(), 16).ok())
        .collect();
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    let complete = finished && pcs.len() == raw.lines().count()
        && log.lines().any(|s| s.trim() == format!("AID-TRACE-COMPLETE {}", pcs.len()));
    if pcs.is_empty() || (!complete && pcs.len() < limit as usize) {
        let lines: Vec<String> = log.lines().map(str::to_string).collect();
        let tail = lines[lines.len().saturating_sub(8)..].to_vec();
        r.error(
            "AID-LAB-0003",
            "gdb не подтвердил конец окна трассы",
        )
        .details = tail;
        return r;
    }
    let logged = std::fs::read_to_string(&serial)
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            let e = Event::parse(l).filter(|e| e.name == "init")?;
            u64::from_str_radix(e.get("entry")?.trim_start_matches("0x"), 16).ok()
        });
    let expected = elf_entry(&init_elf).map(|e| e + USER_IMAGE_BASE);
    if logged.is_none() || logged != expected {
        r.warn(
            "AID-LAB-0007",
            format!("init загружен не по ожидаемой базе: вход {logged:x?}, ждали {expected:x?}"),
        );
    }
    if pcs.len() as u32 >= limit {
        r.warn(
            "AID-LAB-0006",
            format!("окно обрезано на {limit} шагах (--limit)"),
        );
    }
    let total = pcs.len() as u64;
    let el0 = pcs.iter().filter(|&&pc| pc < KERNEL_VA).count() as u64;
    let kernel = total - el0;

    let mut unique: Vec<u64> = pcs.iter().copied().filter(|&pc| pc >= KERNEL_VA).collect();
    unique.sort_unstable();
    unique.dedup();
    let lines = source_lines(root, &built.elf, &unique);
    let insns = disassembly(&built.elf);

    // IPC с capability проходит через другой ELF, загруженный по той
    // же базе. По одному PC нельзя различить адресные пространства.
    let function = |pc| if scenario == Scenario::IpcCap && pc < KERNEL_VA {
        "EL0 (init/echo)".to_string()
    } else {
        syms.name(pc)
    };
    let names: Vec<String> = pcs.iter().map(|&pc| function(pc)).collect();
    let by_function = ranked(names.iter().map(String::as_str));
    let by_line = ranked(pcs.iter().filter(|&&pc| pc >= KERNEL_VA).map(|pc| {
        lines
            .get(pc)
            .map_or("ассемблер или без строк", String::as_str)
    }));
    let mut detail = format!(
        "{}: {} — ядро {kernel}, EL0 {el0}",
        scenario.title(),
        instructions(total)
    );
    if scenario == Scenario::Ring {
        detail.push_str(&format!("; ядра на операцию ≈{}", kernel / 32));
    }
    r.ok("окно трассы", detail);
    r.info("AID-LAB-0004", "по функциям").details = by_function
        .iter()
        .take(20)
        .map(|(f, n)| format!("{n:6} {:>5} %  {f}", percent(*n, total)))
        .collect();
    r.info(
        "AID-LAB-0005",
        "по строкам исходника (самое внутреннее место проекта)",
    )
    .details = by_line
        .iter()
        .take(25)
        .map(|(l, n)| format!("{n:6} {:>5} %  {l}", percent(*n, total)))
        .collect();

    // Файл с разметкой: номер шага, адрес, функция, инструкция, место в исходнике.
    let annot: String = pcs
        .iter()
        .enumerate()
        .map(|(i, pc)| {
            format!(
                "{i:6} {pc:016x} {:40.40} {:44.44} {}\n",
                names[i],
                insns.get(pc).map_or("", String::as_str),
                lines.get(pc).map_or("", String::as_str)
            )
        })
        .collect();
    let annot_file = dir.join("trace-annot.txt");
    let _ = std::fs::write(&annot_file, annot);
    r.ok(
        "файлы",
        format!(
            "{}, {}",
            util::rel(root, &trace_file),
            util::rel(root, &annot_file)
        ),
    );
    let rows = |v: &[(&str, u64)]| {
        v.iter()
            .map(|(k, n)| Json::obj().with("name", *k).with("count", *n))
            .collect::<Vec<_>>()
    };
    r.data = Json::obj()
        .with(
            "scenario",
            match scenario {
                Scenario::Ipc => "ipc",
                Scenario::Sys => "sys",
                Scenario::Ring => "ring",
                Scenario::IpcCap => "ipccap",
                Scenario::RingIpc => "ringipc",
            },
        )
        .with("build", if release { "release" } else { "debug" })
        .with("level", level.name())
        .with("image", built.to_json(root))
        .with("machine", run::machine_json(&machine, &built.image))
        .with("unit", "guest_instructions")
        .with("complete", complete)
        .with("total", total)
        .with("kernel", kernel)
        .with("el0", el0)
        .with("functions", rows(&by_function))
        .with("lines", rows(&by_line));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_accepts_each_sample_from_init_once() {
        let input = |s: &str| Outcome {
            events: s.lines().flat_map(Event::parse_all).collect(),
            ..Outcome::default()
        };
        let ok = "@aid:user name=init text=\"@ipc fast_ns=45\"\n";
        let other = "@aid:user name=echo text=\"@ipc fast_ns=3\"\n";
        assert_eq!(metrics(&input(&format!("{other}{ok}"))), [("ipc", 45)]);
        assert!(metrics(&input(&ok.repeat(2))).is_empty());
        assert!(metrics(&input(other)).is_empty());
        assert!(metrics(&input(&ok.replace("45", "45 fast_ns=5"))).is_empty());
    }

    #[test]
    fn plural_and_versus() {
        assert_eq!(instructions(1), "1 инструкция");
        assert_eq!(instructions(862), "862 инструкции");
        assert_eq!(instructions(870), "870 инструкций");
        assert_eq!(instructions(11), "11 инструкций");
        assert_eq!(instructions(1024), "1024 инструкции");
        let base: HashMap<String, u64> = [("ipc".to_string(), 1000)].into_iter().collect();
        assert_eq!(versus(&base, "ipc", 900, 1), " (база 1000: −10,0 %)");
        assert_eq!(versus(&base, "ipc", 1000, 1), " (как в базе)");
        assert_eq!(versus(&base, "ipc", 25, 32), " (база 31: −19,4 %)");
        assert_eq!(versus(&base, "x", 5, 1), "");
    }

    #[test]
    fn functions_by_address() {
        let syms = Symbols {
            kernel: vec![
                (KERNEL_VA + 0x100, "a".to_string()),
                (KERNEL_VA + 0x200, "b".to_string()),
            ],
            init: vec![(0x1000, "main".to_string())],
        };
        assert_eq!(syms.name(KERNEL_VA + 0x150), "a");
        assert_eq!(syms.name(KERNEL_VA + 0x200), "b");
        assert_eq!(syms.name(KERNEL_VA), "?");
        assert_eq!(syms.name(USER_IMAGE_BASE + 0x1004), "EL0 main");
        assert_eq!(syms.name(0x4000), "EL0");
        let r = ranked(["x", "y", "x"].into_iter());
        assert_eq!(r, vec![("x", 2), ("y", 1)]);
    }

    #[test]
    fn short_names() {
        assert_eq!(short_name("aid_nucleus::ipc::deliver"), "ipc::deliver");
        assert_eq!(
            short_name("<aid_sched::RunQueue>::transfer::<aid_nucleus::sched::Ents>"),
            "RunQueue::transfer"
        );
        assert_eq!(
            short_name("<aid_cap::CSpace<256, aid_nucleus::arch::Nospec>>::index"),
            "CSpace::index"
        );
        assert_eq!(
            short_name("<aid_nucleus::thread::Tcb as core::fmt::Debug>::fmt"),
            "Tcb::fmt"
        );
        assert_eq!(short_name("aid_user_exception"), "aid_user_exception");
        assert_eq!(percent(1, 3), "33,3");
    }

    #[test]
    fn project_places() {
        let prefix = "/w/AID Core/";
        // Член workspace rustc пишет относительным путём, сторонний код — абсолютным.
        assert_eq!(
            project_place("./kernel/nucleus/src/ipc.rs:873 (discriminator 2)", prefix),
            Some("kernel/nucleus/src/ipc.rs:873")
        );
        assert_eq!(
            project_place("/w/AID Core/kernel/sched/src/lib.rs:316", prefix),
            Some("kernel/sched/src/lib.rs:316")
        );
        assert_eq!(project_place("/rustc/58cf/library/core/src/cell.rs:516", prefix), None);
        assert_eq!(project_place("??:0", prefix), None);
    }

    #[test]
    fn scenario_conditions() {
        assert_eq!(Scenario::parse("sys"), Some(Scenario::Sys));
        assert_eq!(Scenario::Sys.entries(), 1);
        assert!(Scenario::Sys.condition().unwrap().ends_with(&format!("== {}", sys::CLOCK_READ)));
        assert_eq!(Scenario::parse("ring"), Some(Scenario::Ring));
        assert_eq!(Scenario::parse("ipccap"), Some(Scenario::IpcCap));
        assert_eq!(Scenario::parse("ringipc"), Some(Scenario::RingIpc));
        assert_eq!(Scenario::parse("x"), None);
        assert_eq!(Scenario::RingIpc.condition(), None);
        assert!(
            Scenario::Ipc
                .condition()
                .is_some_and(|c| c.ends_with(&format!("== {}", sys::IPC_CALL)))
        );
        assert_eq!(Scenario::Ring.condition(), None);
        assert_eq!(Scenario::Ring.skip(), 9);
    }
}
