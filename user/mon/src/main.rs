// SPDX-License-Identifier: Apache-2.0
//! mon — монитор AID (этап Э2, ADR 061; концепт 7.1 и 9.4): разделы снимка состояния ядра
//! (`SYSTEM_SNAPSHOT` по `Diag`), журнал ядра (`LOG_READ`) и хвост самописца (`Trace`) —
//! таблицами по-русски до 80 столбцов (`aid_diag::view`) или машинными строками `@mon section=…`
//! (`--machine`: своё пространство имён программы в журнале). Вывод — в сеанс терминала или в
//! поток конвейера (`aid_sys::io`: подсеанс от оболочки, поток `out` — `mon proc | run hog
//! count`, ADR 063), а без них — в журнал (пакетный режим `aid.mon`: HDMI, журнал в ОЗУ, QR). В
//! сеансе Ctrl+C (`INTR`) — выход с кодом 130: он проверяется между кусками вывода и в слежении за
//! журналом; сеанс оборван или читатель потока ушёл — выход с кодом 129. Права — только
//! переданные явно; без нужного — строка о том, чего нет.
//!
//! Аргументы: команды (`help`, `uptime`, `cpu`, `mem`, `objs`, `proc`, `dev`, `irq`, `pool`,
//! `log`, `trace`, `caps` — свои capabilities и сколько из них можно передать дальше, `all`) и ключи: `--machine`; `log [N]` или `-n N` — записей журнала; `-f [с]` —
//! следить за журналом N секунд, без числа — до Ctrl+C (без сеанса — 10 с, не дольше
//! `FOLLOW_MAX_S`); `trace [N]` — записей самописца на ЦП-ядро; `--then off|reboot` — после
//! отчёта выключить или перезагрузить систему (нужна capability `Power`). Код выхода — число
//! неудавшихся команд; 130 — прерван, 129 — сеанс оборван, 94 — сеанс не начат.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_abi::{Error, args, obj, power, rights, role, sys, vm};
use aid_diag::snap::Snapshot;
use aid_diag::text::Fields;
use aid_sys::io::{Input, Io};
use aid_sys::{call1, exit, ok, start_info, syscall, syscall8};

/// Буфер снимка: 64 КиБ хватает 128 ЦП-ядрам и всем таблицам.
const SNAP_MAX: usize = 64 << 10;

#[repr(align(16))]
struct Buf(UnsafeCell<[u8; SNAP_MAX]>);

// SAFETY: поток у монитора один; буфер берётся одной изменяемой ссылкой в `_start`.
unsafe impl Sync for Buf {}

static SNAP: Buf = Buf(UnsafeCell::new([0; SNAP_MAX]));

/// Ввод-вывод (`aid_sys::io`, ≈7 КиБ буферов) — не на стеке: в отладочной сборке каждая его
/// копия заняла бы на стеке (64 КиБ) свой слот.
struct IoCell(UnsafeCell<Io>);
// SAFETY: поток у монитора один; ячейка берётся одной изменяемой ссылкой в `_start`.
unsafe impl Sync for IoCell {}
static IO: IoCell = IoCell(UnsafeCell::new(Io::new()));

/// Окно для буфера самописца (`trace`).
const TRACE_VA: u64 = vm::MAP_BASE + (2 << 30);
/// Записей журнала по умолчанию.
const LOG_N: u64 = 20;
/// Записей самописца на ЦП-ядро по умолчанию.
const TRACE_N: u64 = 8;
/// Слежение за журналом без сеанса (Ctrl+C нет) — не дольше.
const FOLLOW_MAX_S: u64 = 600;
/// `-f` без числа: в сеансе — до Ctrl+C, без сеанса — столько секунд.
const FOLLOW_UNTIL_INTR: u64 = u64::MAX;
const FOLLOW_DEFAULT_S: u64 = 10;
/// Сколько ждать начала сеанса.
const HELLO_WAIT_NS: u64 = 20_000_000_000;

/// Подождать `ns` без часов: `WAIT_ADDR` со сроком на своём слове.
fn pause(ns: u64) {
    let word = AtomicU64::new(0);
    syscall(sys::WAIT_ADDR, [word.as_ptr() as u64, 0, ns.max(1), 0]);
}

/// Куда идёт вывод.
enum Sink {
    /// Сеанс терминала или поток конвейера (`aid_sys::io`).
    Io(&'static mut Io),
    /// Журнал ядра: по строке (`aid_sys::write`).
    Log(u64),
}

/// Вывод: в сеанс — сообщениями до 1 КиБ, в журнал — по строке.
struct Out {
    sink: Sink,
    buf: [u8; 1024],
    len: usize,
}

impl Out {
    /// Вывод идёт в журнал ядра (пакетный режим).
    fn to_log(&self) -> bool {
        matches!(self.sink, Sink::Log(_))
    }

    /// Буфер полон: отдать целые строки, начатую — оставить (в сеансе кусок вывода кончается
    /// концом строки: строка ядра в общем порту встаёт между кусками и строку не рвёт).
    fn send_lines(&mut self) {
        let Some(end) = self.buf[..self.len].iter().rposition(|&b| b == b'\n').map(|i| i + 1) else {
            return self.send();
        };
        let (len, rest) = (self.len, self.len - end);
        self.len = end;
        self.send();
        self.buf.copy_within(end..len, 0);
        self.len = rest;
    }

    fn send(&mut self) {
        if self.len == 0 {
            return;
        }
        let data = &self.buf[..self.len];
        match &mut self.sink {
            Sink::Io(io) => {
                // Очередь полна — ждать места: вывод не теряется. Оборван — выйти.
                if !io.write(data) {
                    exit(aid_abi::exit::HANGUP as u64);
                }
            }
            Sink::Log(h) => {
                let line = core::str::from_utf8(data).unwrap_or("?");
                aid_sys::write(*h, line.trim_end_matches('\n'));
            }
        }
        self.len = 0;
        self.poll(1);
    }

    fn flush(&mut self) {
        self.send();
    }

    /// События сеанса за `ns` (без сеанса — просто пауза): Ctrl+C — выход с кодом 130, сеанс
    /// оборван — 129; строки и прочее монитору не нужны.
    fn poll(&mut self, ns: u64) {
        match &mut self.sink {
            Sink::Io(io) if io.has_session() => match io.idle(ns) {
                Some(Input::Intr) => exit(aid_abi::exit::INTERRUPTED as u64),
                Some(Input::Closed) => exit(aid_abi::exit::HANGUP as u64),
                _ => {}
            },
            _ => pause(ns),
        }
    }
}

impl Write for Out {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            let n = c.len_utf8();
            if self.len + n > self.buf.len() {
                self.send_lines();
            }
            c.encode_utf8(&mut self.buf[self.len..self.len + n]);
            self.len += n;
            if c == '\n' && matches!(self.sink, Sink::Log(_)) {
                self.send();
            }
        }
        Ok(())
    }
}

/// Capabilities монитора.
#[derive(Clone, Copy, Default)]
struct Caps {
    diag: u64,
    log: u64,
    trace: u64,
    clock: u64,
    power: u64,
}

/// Ключи.
#[derive(Clone, Copy)]
struct Opts {
    machine: bool,
    log_n: u64,
    follow_s: u64,
    trace_n: u64,
    then: Option<u64>,
}

struct Mon<'a> {
    out: Out,
    caps: Caps,
    opts: Opts,
    snap: &'a mut [u8],
    /// Номер следующей записи журнала при запуске: вывод в журнал (пакетный режим) — и в
    /// кольцо, и `log` показывает журнал до монитора, а не его собственный отчёт.
    log_start: u64,
}

const HELP: &str = "mon — монитор AID. Команды: uptime, cpu, mem, objs, proc, dev, irq, pool,
  caps (права монитора), all, help; log [N] [-f [с]] — журнал ядра: N записей
  (или -n N), следить с секунд; trace [N] — самописец, N записей на ЦП-ядро;
  --machine — строки @mon
";

impl Mon<'_> {
    /// Снимок разделов `mask` в буфер; ответ — длина.
    fn fetch(&mut self, mask: u64) -> Result<usize, Error> {
        let r = syscall(
            sys::SYSTEM_SNAPSHOT,
            [self.caps.diag, self.snap.as_mut_ptr() as u64, self.snap.len() as u64, mask],
        );
        if !ok(r) {
            return Err(Error::from_status(r[0] as i64).unwrap_or(Error::Internal));
        }
        Ok((r[1] as usize).min(self.snap.len()))
    }

    /// Команда снимка: таблица или строки `@mon`.
    fn view(&mut self, name: &str) -> bool {
        let Some((mask, render)) = aid_diag::view::command(name) else {
            return false;
        };
        if self.caps.diag == 0 {
            let _ = writeln!(self.out, "{name}: нет capability Diag");
            return false;
        }
        let n = match self.fetch(mask) {
            Ok(n) => n,
            Err(e) => {
                let _ = writeln!(self.out, "{name}: SYSTEM_SNAPSHOT — {}", e.name());
                return false;
            }
        };
        let Ok(s) = Snapshot::parse(&self.snap[..n]) else {
            let _ = writeln!(self.out, "{name}: снимок не разобран");
            return false;
        };
        if self.opts.machine {
            for sec in s.sections() {
                let Some(desc) = sec.desc() else {
                    continue;
                };
                for r in sec.records() {
                    let _ = writeln!(self.out, "@mon {}", Fields(desc, &r));
                }
            }
        } else {
            let _ = render(&mut self.out, &s);
        }
        true
    }

    /// `log`: последние `-n` записей журнала ядра (текст для человека), с `-f` — и новые.
    fn log(&mut self) -> bool {
        use aid_abi::log::LEVEL_TEXT;
        let [st, oldest, next, _] = syscall(sys::LOG_READ, [self.caps.log, 0, 0, 0]);
        if st != 0 {
            let e = Error::from_status(st as i64).unwrap_or(Error::Internal);
            let why = if e == Error::AccessDenied { "нужно право READ у Log" } else { e.name() };
            let _ = writeln!(self.out, "log: {why}");
            return false;
        }
        let end = if self.out.to_log() { self.log_start.min(next) } else { next };
        // Последние `log_n` строк текста (машинные строки — не для человека; длинная строка —
        // несколько записей с `CONT`): первый проход считает строки до `end`, второй печатает
        // хвост — без памяти под список.
        let mut lines = 0u64;
        self.records(oldest, end, 0, false, |_, level, cont, _, _| {
            lines += u64::from(level == LEVEL_TEXT && !cont);
        });
        let skip = lines.saturating_sub(self.opts.log_n);
        // До Ctrl+C — без срока; иначе срок по часам (без часов его не отмерить: `-f` не следит).
        let follow = match self.opts.follow_s {
            0 => 0,
            FOLLOW_UNTIL_INTR => u64::MAX,
            _ if self.caps.clock == 0 => 0,
            s => self.now().saturating_add(s.saturating_mul(1_000_000_000)),
        };
        let (mut seen, mut inside) = (0u64, false);
        self.records(oldest, end, follow, true, |out, level, cont, ms, text| {
            if level != LEVEL_TEXT {
                return;
            }
            if seen >= skip {
                // Продолжение строки — без новой метки времени.
                if !inside {
                    let _ = write!(out, "[{:>6}.{:03}] ", ms / 1000, ms % 1000);
                }
                let _ = out.write_str(core::str::from_utf8(text).unwrap_or("?"));
                if !cont {
                    let _ = out.write_char('\n');
                }
            }
            inside = cont;
            seen += u64::from(!cont);
        });
        true
    }

    /// Записи журнала ядра с `from` по порядку до `end`, а с `follow` ≠ 0 — и новые, до этого
    /// срока (опрос раз в 200 мс): `f(вывод, уровень, продолжение, мс, текст)`. Потерянные
    /// (кольцо обогнало чтение) — строкой, если `report`.
    fn records(&mut self, from: u64, end: u64, follow: u64, report: bool, mut f: impl FnMut(&mut Out, u8, bool, u64, &[u8])) {
        let mut cursor = from;
        let mut text = [0u8; aid_abi::log::TEXT_MAX + 64];
        loop {
            if follow == 0 && cursor >= end {
                break;
            }
            let buf = &mut self.snap[..];
            let [st, after, n, lost] =
                syscall(sys::LOG_READ, [self.caps.log, cursor, buf.as_mut_ptr() as u64, buf.len() as u64]);
            if st != 0 {
                break;
            }
            if lost != 0 && report {
                let _ = writeln!(self.out, "… потеряно записей: {lost}");
            }
            let n = n as usize;
            let mut at = 0;
            while at < n {
                // Записи — подряд; разбор каждой отдельно: буфер не держится заимствованным
                // во время вывода.
                let Some(Ok(r)) = aid_diag::log::records(&self.snap[at..n]).next() else {
                    break;
                };
                let total = aid_diag::log::record_len(r.text.len());
                let len = r.text.len().min(text.len());
                text[..len].copy_from_slice(&r.text[..len]);
                let (level, cont) = (r.meta.level, r.meta.flags & aid_abi::log::CONT != 0);
                let (ms, seq) = (r.meta.time_ns / 1_000_000, r.seq);
                at += total;
                if follow == 0 && seq >= end {
                    break;
                }
                f(&mut self.out, level, cont, ms, &text[..len]);
            }
            let moved = after != cursor;
            cursor = after;
            if follow == 0 {
                if !moved {
                    break;
                }
                continue;
            }
            if follow != u64::MAX && self.now() >= follow {
                break;
            }
            if !moved {
                // Новых записей нет: вывод — в терминал, ждать — слушая Ctrl+C.
                self.out.flush();
                self.out.poll(200_000_000);
            }
        }
    }

    fn now(&self) -> u64 {
        if self.caps.clock == 0 {
            return 0;
        }
        call1(sys::CLOCK_READ, self.caps.clock)[1]
    }

    /// `trace [N]`: последние записи самописца каждого ЦП-ядра.
    fn trace(&mut self) -> bool {
        if self.caps.trace == 0 {
            let _ = writeln!(self.out, "trace: нет capability Trace");
            return false;
        }
        let me = find_self();
        if me == 0 {
            let _ = writeln!(self.out, "trace: нет capability на свой процесс — буфер не отобразить");
            return false;
        }
        let [st, mo, cores, records] = call1(sys::TRACE_INFO, self.caps.trace);
        if st != 0 {
            let e = Error::from_status(st as i64).unwrap_or(Error::Internal);
            let _ = writeln!(self.out, "trace: TRACE_INFO — {}", e.name());
            return false;
        }
        let l = aid_trace::Layout { cores: cores as usize, records: records as u32 };
        let size = (l.size() as u64).next_multiple_of(vm::ALIGN);
        let mapped = ok(syscall8(sys::ASPACE_MAP, [me, mo, TRACE_VA, 0, size, vm::PROT_READ, 0, 0]));
        if !mapped {
            let _ = writeln!(self.out, "trace: буфер не отобразился");
            call1(sys::HANDLE_CLOSE, mo);
            return false;
        }
        let view = TraceView { base: TRACE_VA, len: l.size() };
        let freq = aid_trace::Layout::from_header(&view).map_or(1, |(_, f)| f);
        let _ = writeln!(self.out, "Самописец: последние записи каждого ЦП-ядра (до {})", self.opts.trace_n);
        let out = &mut self.out;
        for c in 0..l.cores {
            let head = view.head(&l, c);
            aid_trace::recent(&view, &l, c, head, self.opts.trace_n, |r| {
                let _ = writeln!(out, "{}", aid_trace::Line { rec: r, freq });
            });
        }
        syscall(sys::ASPACE_UNMAP, [me, TRACE_VA, size, 0]);
        call1(sys::HANDLE_CLOSE, mo);
        true
    }

    /// `caps`: свои capabilities (`HANDLE_LIST`) — что монитору дали и что из этого он может
    /// передать дальше (TRANSFER; родитель отдаёт всё запечатанным, ADR 061). Свой процесс
    /// родитель отдаёт после запуска — при `Trace` дождаться его, как `trace`.
    fn caps(&mut self) -> bool {
        use aid_abi::handle_list::RECORD;
        if self.caps.trace != 0 {
            let _ = find_self();
        }
        let (mut n, mut cursor) = (0usize, 0u64);
        loop {
            let buf = &mut self.snap[n * RECORD..];
            let [st, got, next, _] =
                syscall(sys::HANDLE_LIST, [buf.as_mut_ptr() as u64, buf.len() as u64, cursor, 0]);
            if st != 0 {
                let e = Error::from_status(st as i64).unwrap_or(Error::Internal);
                let _ = writeln!(self.out, "caps: HANDLE_LIST — {}", e.name());
                return false;
            }
            n += got as usize;
            if next == 0 || got == 0 {
                break;
            }
            cursor = next;
        }
        aid_diag::view::caps(&mut self.out, &self.snap[..n * RECORD]).is_ok()
    }

    fn run(&mut self, cmd: &str) -> bool {
        match cmd {
            "help" => {
                let _ = self.out.write_str(HELP);
                true
            }
            "log" => self.log(),
            "trace" => self.trace(),
            "caps" => self.caps(),
            "all" => {
                let mut good = self.caps();
                for c in ["uptime", "cpu", "mem", "objs", "proc", "dev", "irq", "pool"] {
                    good &= self.view(c);
                }
                // Журнал и самописец — если их дали.
                if self.caps.log != 0 {
                    self.log();
                }
                if self.caps.trace != 0 {
                    self.trace();
                }
                good
            }
            other => {
                if self.view(other) {
                    return true;
                }
                if aid_diag::view::command(other).is_none() {
                    let _ = writeln!(self.out, "mon: неизвестная команда «{other}» — help");
                }
                false
            }
        }
    }
}

/// Буфер самописца, отображённый на чтение.
struct TraceView {
    base: u64,
    len: usize,
}

impl aid_trace::Words for TraceView {
    fn load(&self, off: usize) -> Option<u64> {
        if !off.is_multiple_of(8) || off.checked_add(8)? > self.len {
            return None;
        }
        // SAFETY: `base` отображён (чтение) на объект буфера длиной `len`; слово выровнено на 8,
        // ядро пишет его атомарно — и читаем атомарно.
        let w = unsafe { AtomicU64::from_ptr((self.base as usize + off) as *mut u64) };
        Some(w.load(Ordering::Acquire))
    }
}

impl TraceView {
    fn head(&self, l: &aid_trace::Layout, core: usize) -> u64 {
        use aid_trace::Words;
        self.load(l.ctl(core, aid_trace::hdr::CTL_HEAD)).unwrap_or(0)
    }
}

/// Capability на свой процесс (MANAGE): родитель отдаёт её после запуска (`HANDLE_GIVE`) —
/// найти среди своих дескрипторов (`HANDLE_LIST`), подождав её не дольше 200 мс.
fn find_self() -> u64 {
    for _ in 0..50 {
        if let Some(h) = aid_sys::find_handle(obj::PROCESS, rights::MANAGE) {
            return h;
        }
        pause(4_000_000);
    }
    0
}

/// Число из аргумента.
fn number(a: &[u8]) -> Option<u64> {
    core::str::from_utf8(a).ok()?.parse().ok()
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(info) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let mut caps = Caps::default();
    for c in &info.caps[..info.count] {
        let h = u64::from(c.handle);
        match c.kind {
            obj::DIAG => caps.diag = h,
            obj::LOG if caps.log == 0 => caps.log = h,
            obj::TRACE => caps.trace = h,
            obj::CLOCK => caps.clock = h,
            obj::POWER => caps.power = h,
            _ => {}
        }
    }
    // Терминал или поток вывода (свой порт или уведомление `Io` сужает: у монитора нет ничего
    // передаваемого — `mon caps`); без них — журнал.
    let sink = if info.find(obj::CHANNEL).is_some() || info.find_role(role::OUT).is_some() {
        // SAFETY: единственная ссылка на ячейку — поток у монитора один.
        let io = unsafe { &mut *IO.0.get() };
        if !io.open(&info, HELLO_WAIT_NS) {
            exit(94)
        }
        Sink::Io(io)
    } else if caps.log != 0 {
        Sink::Log(caps.log)
    } else {
        exit(91)
    };
    // Ctrl+C есть только у сеанса.
    let in_session = matches!(&sink, Sink::Io(io) if io.has_session());
    let mut opts = Opts { machine: false, log_n: LOG_N, follow_s: 0, trace_n: TRACE_N, then: None };
    let mut cmds: [&[u8]; 24] = [&[]; 24];
    let mut ncmd = 0;
    let mut bad = 0u64;
    let mut it = args::split(info.args()).peekable();
    while let Some(a) = it.next() {
        match a {
            b"--machine" => opts.machine = true,
            b"-n" => opts.log_n = it.next().and_then(number).unwrap_or(LOG_N),
            b"-f" | b"--follow" => {
                opts.follow_s = match it.peek().and_then(|a| number(a)) {
                    Some(s) => {
                        it.next();
                        if in_session { s.max(1) } else { s.clamp(1, FOLLOW_MAX_S) }
                    }
                    None if in_session => FOLLOW_UNTIL_INTR,
                    None => FOLLOW_DEFAULT_S,
                }
            }
            b"--then" => {
                opts.then = match it.next() {
                    Some(b"off") => Some(power::OFF),
                    Some(b"reboot") => Some(power::REBOOT),
                    _ => {
                        bad += 1;
                        None
                    }
                }
            }
            // `log N`, `trace N`: число за командой — сколько записей.
            b"log" | b"trace" => {
                if let Some(n) = it.peek().and_then(|a| number(a)) {
                    it.next();
                    if a == b"log" {
                        opts.log_n = n;
                    } else {
                        opts.trace_n = n;
                    }
                }
                if ncmd < cmds.len() {
                    cmds[ncmd] = a;
                    ncmd += 1;
                }
            }
            cmd => {
                if ncmd < cmds.len() {
                    cmds[ncmd] = cmd;
                    ncmd += 1;
                }
            }
        }
    }
    // SAFETY: единственная ссылка на буфер снимка — поток у монитора один.
    let snap = unsafe { &mut *SNAP.0.get() };
    let log_start = if caps.log != 0 {
        syscall(sys::LOG_READ, [caps.log, 0, 0, 0])[2]
    } else {
        0
    };
    let mut mon = Mon {
        out: Out { sink, buf: [0; 1024], len: 0 },
        caps,
        opts,
        snap,
        log_start,
    };
    if ncmd == 0 {
        cmds[0] = b"help";
        ncmd = 1;
    }
    for cmd in &cmds[..ncmd] {
        // Ctrl+C между командами — не ждать конца следующей.
        mon.out.poll(1);
        let good = core::str::from_utf8(cmd).is_ok_and(|c| mon.run(c));
        bad += u64::from(!good);
    }
    mon.out.flush();
    if let Some(op) = mon.opts.then {
        if mon.caps.power == 0 {
            let _ = mon.out.write_str("mon: --then без capability Power\n");
            mon.out.flush();
            exit(bad + 1)
        }
        // Не возвращается при успехе.
        syscall(sys::POWER, [mon.caps.power, op, 0, 0]);
        let _ = mon.out.write_str("mon: POWER не вышел\n");
        mon.out.flush();
        bad += 1;
    }
    exit(bad)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
