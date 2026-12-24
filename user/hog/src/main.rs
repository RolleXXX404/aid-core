// SPDX-License-Identifier: Apache-2.0
//! hog — программа-пожиратель (раздел 7.2, ADR 057): тратит свой пул до отказа и проверяет,
//! что отказ приходит ровно у лимита и квот, а не раньше и не позже. init запускает её с пулом,
//! вырезанным почти из всего свободного у корневого пула программ, и, пока она держит всё,
//! проверяет, что ядро и сам init продолжают работать.
//!
//! Capabilities: пул (первым — к нему привязан процесс), журнал, конец канала отчёта;
//! свой процесс (MANAGE) init присылает первым сообщением канала — с ним объекты отображаются и
//! заполняются (`POPULATE`: кадры уже оплачены при создании объекта, таблицы страниц
//! списываются с того же пула).
//!
//! Отчёт — сообщение в канал: пять слов `[код, лимит, занято, точек входа, потоков]`; затем
//! программа ждёт ответа init (пустое сообщение) и выходит с тем же кодом. Код 0 — все её
//! проверки прошли; иначе — номер первой проваленной.
//!
//! С аргументом — режимы проверки терминала (Э3, ADR 062; оболочка: `run hog <режим>`). Канал из
//! стартового сообщения тогда — сеанс терминала (`aid_sys::session`):
//! - `cpu` — счёт кусками, между ними — неблокирующее чтение сеанса: Ctrl+C (`INTR`) — выход с
//!   кодом 130 (программа выходит сама);
//! - `cpu --deaf` — счёт без системных вызовов: Ctrl+C она не услышит, и через срок её завершает
//!   поставивший подсеанс (`PROCESS_TERMINATE`, код 137);
//! - `keys` — режим клавиш: каждая клавиша — строкой `KEY <имя> mods=<число>`, Ctrl+C — выход
//!   с кодом 130;
//! - `flood <КиБ>` — столько текста строками как можно быстрее, затем `hog: flood done <байт>`:
//!   обратное давление на медленном порту (вывод не теряется — сеанс ждёт места).
//!
//! Режимы ввода-вывода (Э4, ADR 063; `aid_sys::io`: терминал или поток конвейера `a | b`):
//! - `emit <N> [текст] [cut]` — N строк `<текст> <номер>` в вывод (по умолчанию текст — `hog`;
//!   с `cut` последняя — без перевода строки: конец потока без `\n`);
//! - `count [метка]` — строки ввода до конца (Ctrl+D в терминале, закрытый поток), затем
//!   `hog: [<метка>: ]строк <N>, знаков <M>` в вывод;
//! - `caps` — свои capabilities (`HANDLE_LIST`, как `mon caps`) в вывод: проверка `run … +capability`;
//! - `spin` — счёт без системных вызовов и без ввода-вывода: в конвейере такое звено само не
//!   выходит, его завершает оболочка;
//! - `devices` — сколько устройств видно по переданной capability `Devices` (INSPECT,
//!   `DEVICE_INFO`): `hog: устройств <N>`; без неё — `hog: нет Devices`, код 1;
//! - `idle <мс>` — ждать строку ввода не дольше `мс` тишины: срок вышел — `hog: тишина <мс> мс`
//!   в вывод (срок соблюдается и у звена конвейера без сеанса), ввод кончился — `hog: конец ввода`.
//!
//! Ошибка аргумента режима — строкой в поток ошибок (`err`; в конвейере — оболочке, она отдаёт его
//! в терминал), код 2.
//!
//! Коды режимов терминала: 130 — прерван, 129 — сеанс оборван или читатель потока ушёл, 94 —
//! сеанс не начат (или нет ни сеанса, ни потока вывода), 95 — неизвестный режим, 1 — никто не
//! прервал за срок.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

use aid_abi::term::key;
use aid_abi::term::session::{self as term, FromServer};
use aid_abi::{Error, args, channel, obj, rights, sys, vm};
use aid_sys::io::{Input, Io};
use aid_sys::session::{MSG_MAX, Next, Session};
use aid_sys::{call1, decimal, exit, new_handle, ok, start_info, syscall, syscall8, write, write_parts};

/// Окно отображений пожирателя.
const VA: u64 = vm::MAP_BASE;
/// Регионов процесса не больше 32 (`vm::MAX_REGIONS`): отображаются первые 24 объекта.
const MAPS: usize = 24;
/// Заполняется (`POPULATE`) не больше 512 МиБ: этого хватает, чтобы кадры пула программ
/// выдавались оплаченными целыми кусками, а прогон с ОЗУ в гигабайты не ждал, пока TCG
/// обнулит всё. Деньги тратятся до конца в любом случае.
const POPULATE_MAX: u64 = 512 << 20;
/// Объектов памяти не больше (квота пула — столько же): первый кусок — 1/64 лимита, дальше
/// куски вчетверо меньше, на каждом размере — меньше четырёх объектов.
const OBJS: usize = 128;

fn info(pool: u64) -> (u64, u64) {
    let r = syscall(sys::POOL_INFO, [pool, 0, 0, 0]);
    (r[1], r[2])
}

fn status(r: [u64; 4]) -> i64 {
    r[0] as i64
}

/// Свой процесс: init присылает его первым сообщением канала.
fn receive_self_proc(end: u64) -> u64 {
    let (mut buf, mut caps) = ([0u8; 8], [0u32; 1]);
    let r = syscall8(
        sys::CHANNEL_READ,
        [
            end,
            buf.as_mut_ptr() as u64,
            8,
            caps.as_mut_ptr() as u64,
            1,
            channel::WAIT,
            0,
            0,
        ],
    );
    if !ok(r) || r[2] != 1 {
        return 0;
    }
    let h = u64::from(caps[0]);
    let k = call1(sys::HANDLE_INSPECT, h);
    if ok(k) && k[1] as u16 == obj::PROCESS && k[2] as u32 & rights::MANAGE != 0 {
        h
    } else {
        0
    }
}

extern "C" fn idle(_: u64) -> ! {
    exit(0)
}

/// Точка входа: ядро передаёт в x0 адрес стартового сообщения.
///
/// # Safety
/// `start` указывает на стартовое сообщение (его кладёт в стек ядро, раздел 8.2).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start(start: *const u8) -> ! {
    // SAFETY: адрес стартового сообщения — из x0, как обещает ядро.
    let Some(si) = (unsafe { start_info(start) }) else {
        exit(90)
    };
    let (Some(pool), Some(log)) = (si.find(obj::POOL), si.find(obj::LOG)) else {
        exit(91)
    };
    let (pool, log) = (u64::from(pool), u64::from(log));
    let mut words = args::split(si.args());
    if let Some(mode) = words.next() {
        let (a, b, c) = (words.next(), words.next(), words.next());
        if mode == b"spin" {
            loop {
                spin();
            }
        }
        if matches!(mode, b"emit" | b"count" | b"caps" | b"idle" | b"devices") {
            streams(&si, mode, [a, b, c], log);
        }
        let Some(end) = si.find(obj::CHANNEL) else { exit(94) };
        terminal(mode, a, u64::from(end), log);
    }
    let Some(end) = si.find(obj::CHANNEL) else { exit(91) };
    let end = u64::from(end);
    let me = receive_self_proc(end);
    if me == 0 {
        exit(92);
    }
    write(log, "hog: трачу свой пул до отказа");
    let code = devour(pool, me, log);
    let (limit, used) = info(pool);
    let (eps, threads) = (count_endpoints(), count_threads(me));
    let report = [code, limit, used, eps, threads];
    let mut bytes = [0u8; 40];
    for (c, w) in bytes.chunks_mut(8).zip(report) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    let w = syscall8(
        sys::CHANNEL_WRITE,
        [end, bytes.as_ptr() as u64, 40, 0, 0, 0, 0, 0],
    );
    if !ok(w) {
        exit(93);
    }
    // Держим всё, пока init проверяет систему; его ответ — отпустить.
    let mut buf = [0u8; 8];
    syscall8(
        sys::CHANNEL_READ,
        [end, buf.as_mut_ptr() as u64, 8, 0, 0, channel::WAIT, 0, 0],
    );
    exit(code)
}

/// Сколько ждать начала сеанса и сколько считать, если никто не прервал.
const HELLO_WAIT_NS: u64 = 20_000_000_000;
const CPU_ROUNDS: u32 = 120_000;
/// Оборотов пустого цикла в куске счёта (на плате — доли миллисекунды, под TCG — около неё).
const SPIN: u32 = 200_000;

/// Кусок счёта без системных вызовов.
fn spin() {
    for _ in 0..SPIN {
        core::hint::spin_loop();
    }
}

/// Текст в буфер фиксированного размера (не влезшее отбрасывается).
struct Text<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> core::fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Выход после вывода: всё написанное дошло (`finish`), код `code`.
fn done(io: &mut Io, code: u64) -> ! {
    io.finish(BARRIER_NS);
    exit(code)
}

/// Режимы ввода-вывода (`aid_sys::io`): терминал или потоки конвейера.
fn streams(si: &aid_abi::StartInfo, mode: &[u8], [a, b, c]: [Option<&[u8]>; 3], log: u64) -> ! {
    use core::fmt::Write;
    let mut io = Io::new();
    if !io.open(si, HELLO_WAIT_NS) {
        write(log, "hog: нет ни сеанса, ни потока вывода");
        exit(94)
    }
    let hangup = aid_abi::exit::HANGUP as u64;
    match mode {
        b"emit" => {
            let Some(n) = a.and_then(|n| core::str::from_utf8(n).ok()).and_then(|n| n.parse::<u64>().ok()) else {
                io.error("hog: emit — нужно число строк\n".as_bytes());
                done(&mut io, 2)
            };
            let text = b.and_then(|t| core::str::from_utf8(t).ok()).unwrap_or("hog");
            let cut = c == Some(b"cut");
            for i in 0..n {
                let mut line = Text { buf: [0u8; 128], len: 0 };
                let _ = write!(line, "{text} {i}");
                if !(cut && i + 1 == n) {
                    let _ = writeln!(line);
                }
                if !io.write(&line.buf[..line.len]) {
                    exit(hangup);
                }
                if let Some(Input::Intr) = io.poll() {
                    exit(aid_abi::exit::INTERRUPTED as u64);
                }
            }
            done(&mut io, 0)
        }
        b"devices" => {
            let mut out = Text { buf: [0u8; 128], len: 0 };
            let Some(devs) = si.find(obj::DEVICES) else {
                io.error("hog: нет Devices\n".as_bytes());
                done(&mut io, 1)
            };
            let mut n = 0u64;
            while syscall(sys::DEVICE_INFO, [u64::from(devs), n, 0, 0])[0] == 0 {
                n += 1;
            }
            let _ = writeln!(out, "hog: устройств {n}");
            if !io.write(&out.buf[..out.len]) {
                exit(hangup);
            }
            done(&mut io, 0)
        }
        b"idle" => {
            let ms = a.and_then(|n| core::str::from_utf8(n).ok()).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0).max(1);
            let mut out = Text { buf: [0u8; 128], len: 0 };
            loop {
                match io.next_line(ms * 1_000_000) {
                    Input::Line(_) => continue,
                    Input::Timeout => {
                        let _ = writeln!(out, "hog: тишина {ms} мс");
                        break;
                    }
                    Input::Eof => {
                        let _ = writeln!(out, "hog: конец ввода");
                        break;
                    }
                    Input::Intr => exit(aid_abi::exit::INTERRUPTED as u64),
                    Input::Closed => exit(hangup),
                }
            }
            if !io.write(&out.buf[..out.len]) {
                exit(hangup);
            }
            done(&mut io, 0)
        }
        b"count" => {
            let (mut lines, mut chars) = (0u64, 0u64);
            loop {
                match io.next_line(0) {
                    Input::Line(l) => {
                        lines += 1;
                        chars += l.chars().count() as u64;
                    }
                    Input::Eof => break,
                    Input::Intr => exit(aid_abi::exit::INTERRUPTED as u64),
                    Input::Closed | Input::Timeout => exit(hangup),
                }
            }
            let mut out = Text { buf: [0u8; 128], len: 0 };
            let label = a.and_then(|l| core::str::from_utf8(l).ok());
            let _ = match label {
                Some(l) => writeln!(out, "hog: {l}: строк {lines}, знаков {chars}"),
                None => writeln!(out, "hog: строк {lines}, знаков {chars}"),
            };
            if !io.write(&out.buf[..out.len]) {
                exit(hangup);
            }
            done(&mut io, 0)
        }
        _ => {
            use aid_abi::handle_list::RECORD;
            let mut list = [0u8; RECORD * 32];
            let [st, got, _, _] = syscall(sys::HANDLE_LIST, [list.as_mut_ptr() as u64, list.len() as u64, 0, 0]);
            let mut out = Text { buf: [0u8; 2048], len: 0 };
            if st != 0 || aid_diag::view::caps(&mut out, &list[..(got as usize * RECORD).min(list.len())]).is_err() {
                io.error("hog: HANDLE_LIST не удался\n".as_bytes());
                done(&mut io, 1)
            }
            if !io.write(&out.buf[..out.len]) {
                exit(hangup);
            }
            done(&mut io, 0)
        }
    }
}

/// Сколько ждать подтверждения барьера вывода перед выходом.
const BARRIER_NS: u64 = 2_000_000_000;

/// Режимы проверки терминала (см. описание программы): сеанс — конец канала `end`.
fn terminal(mode: &[u8], flag: Option<&[u8]>, end: u64, log: u64) -> ! {
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    let Some(mut sess) = Session::open(end, port, 0, HELLO_WAIT_NS).filter(|_| port != 0) else {
        write(log, "hog: сеанс терминала не начат");
        exit(94)
    };
    let mut msg = [0u8; MSG_MAX];
    match (mode, flag) {
        (b"cpu", Some(b"--deaf")) => {
            sess.write("hog: считаю и ничего не слушаю\n".as_bytes());
            loop {
                spin();
            }
        }
        (b"cpu", None) => {
            sess.write("hog: считаю, Ctrl+C — выход\n".as_bytes());
            for _ in 0..CPU_ROUNDS {
                spin();
                match sess.wait(&mut msg, 1) {
                    Next::Event(FromServer::Intr) => exit(aid_abi::exit::INTERRUPTED as u64),
                    Next::Closed => exit(aid_abi::exit::HANGUP as u64),
                    _ => {}
                }
            }
            exit(1)
        }
        (b"keys", None | Some(b"marks")) => {
            sess.mode(term::MODE_KEYS, 0);
            if flag.is_some() {
                // Комбинирующий знак в начале второго сообщения.
                sess.write("и".as_bytes());
                sess.write("\u{306} е\u{308} e\u{301} a\u{302}\u{301}\n".as_bytes());
            }
            sess.write("hog: клавиши, Ctrl+C — выход\n".as_bytes());
            loop {
                match sess.wait(&mut msg, 0) {
                    Next::Event(FromServer::Key(k)) => {
                        let mut ch = [0u8; 4];
                        let name = match k.code {
                            key::CHAR => char::from_u32(k.ch).unwrap_or('?').encode_utf8(&mut ch),
                            key::ENTER => "ENTER",
                            key::TAB => "TAB",
                            key::BACKSPACE => "BACKSPACE",
                            key::ESC => "ESC",
                            key::UP => "UP",
                            key::DOWN => "DOWN",
                            key::RIGHT => "RIGHT",
                            key::LEFT => "LEFT",
                            key::HOME => "HOME",
                            key::END => "END",
                            key::INSERT => "INSERT",
                            key::DELETE => "DELETE",
                            key::PAGE_UP => "PAGE_UP",
                            key::PAGE_DOWN => "PAGE_DOWN",
                            _ => "F",
                        };
                        // Строка — одним сообщением: строка ядра в общем порту встаёт только между
                        // кусками вывода и не рвёт её посередине.
                        let mut d = [0u8; 20];
                        let mut line = [0u8; 64];
                        let mut len = 0;
                        for part in ["KEY ", name, " mods=", decimal(u64::from(k.mods), &mut d), "\n"] {
                            let n = part.len().min(line.len() - len);
                            line[len..len + n].copy_from_slice(&part.as_bytes()[..n]);
                            len += n;
                        }
                        sess.write(&line[..len]);
                    }
                    Next::Event(FromServer::Intr) => exit(aid_abi::exit::INTERRUPTED as u64),
                    Next::Closed => exit(aid_abi::exit::HANGUP as u64),
                    _ => {}
                }
            }
        }
        (b"flood", Some(kib)) => {
            let kib = core::str::from_utf8(kib).ok().and_then(|k| k.parse::<u64>().ok()).unwrap_or(0).min(4096);
            // Строка — 100 байт: номер и заполнитель.
            let mut line = [b'x'; 100];
            line[..11].copy_from_slice(b"hog: flood ");
            line[99] = b'\n';
            let (mut sent, mut n) = (0u64, 0u64);
            while sent < kib * 1024 {
                let mut d = [0u8; 20];
                let num = decimal(n, &mut d).as_bytes();
                line[11..11 + num.len()].copy_from_slice(num);
                line[11 + num.len()] = b' ';
                if !sess.write(&line) {
                    exit(aid_abi::exit::HANGUP as u64);
                }
                sent += line.len() as u64;
                n += 1;
            }
            let mut d = [0u8; 20];
            let mut done = [0u8; 64];
            let mut len = 0;
            for part in ["hog: flood done ", decimal(sent, &mut d), "\n"] {
                done[len..len + part.len()].copy_from_slice(part.as_bytes());
                len += part.len();
            }
            sess.write(&done[..len]);
            sess.barrier(0);
            exit(0)
        }
        _ => {
            sess.write("hog: режимы — cpu [--deaf], keys [marks], flood <КиБ>, emit <N> [текст], count, caps\n".as_bytes());
            exit(95)
        }
    }
}

/// Потратить деньги пула объектами памяти (крупными, потом мельче), заполнив первые `MAPS`
/// из них; итог — код первой проваленной проверки (0 — всё верно).
fn devour(pool: u64, me: u64, log: u64) -> u64 {
    // Неожиданный отказ — в журнал: какой вызов, с каким статусом, на каком объекте.
    let note = |what: &str, st: i64, n: usize| {
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        write_parts(
            log,
            &[
                "hog: ",
                what,
                " — статус -",
                decimal(st.unsigned_abs(), &mut a),
                ", объект ",
                decimal(n as u64, &mut b),
            ],
        );
    };
    // Заполненные отображения: адрес и метка.
    let mut mapped = [(0u64, 0u64); MAPS];
    let (mut n, mut maps, mut va, mut populated) = (0usize, 0usize, VA, 0u64);
    let (limit, _) = info(pool);
    let mut size = (limit / 64 / vm::ALIGN * vm::ALIGN).max(32 << 20);
    loop {
        if n == OBJS {
            return 10;
        }
        let (_, before) = info(pool);
        let r = syscall(sys::MEMOBJ_CREATE, [pool, size, 0, 0]);
        if status(r) == Error::NoMemory.status() {
            // Отказ — без частичных изменений.
            if info(pool).1 != before {
                return 11;
            }
            if size == vm::ALIGN {
                break;
            }
            // Мельче вчетверо — по-прежнему кратно 64 КиБ (единица адресов и длин).
            size = (size / 4 / vm::ALIGN * vm::ALIGN).max(vm::ALIGN);
            continue;
        }
        if !ok(r) {
            note("MEMOBJ_CREATE", status(r), n);
            return 12;
        }
        n += 1;
        if info(pool).1 > limit {
            return 13;
        }
        // Заполнить: кадры оплачены при создании, таблицы — с того же пула (их может уже не
        // хватить — тогда отказ отображения без частичных изменений).
        if maps < MAPS && populated + size <= POPULATE_MAX {
            let m = syscall8(
                sys::ASPACE_MAP,
                [
                    me,
                    r[1],
                    va,
                    0,
                    size,
                    vm::PROT_READ | vm::PROT_WRITE | vm::POPULATE,
                    0,
                    0,
                ],
            );
            if ok(m) {
                // Страница — нулевая и записываемая.
                let p = va as *mut u64;
                // SAFETY: регион только что отображён на запись (POPULATE) и принадлежит нам.
                let fresh = unsafe { p.read_volatile() } == 0;
                // SAFETY: как выше.
                unsafe { p.write_volatile(0x4000 + n as u64) };
                if !fresh {
                    return 14;
                }
                mapped[maps] = (va, 0x4000 + n as u64);
                maps += 1;
                va += size;
                populated += size;
            } else if status(m) != Error::NoMemory.status() {
                note("ASPACE_MAP", status(m), n);
                return 15;
            }
        }
    }
    // Деньги кончились: свободного меньше цены самого малого объекта с таблицами под него.
    let (limit, used) = info(pool);
    if used > limit || limit - used >= 8 * vm::ALIGN {
        return 16;
    }
    // Заполненное читается (кадры не отняты).
    for &(at, mark) in &mapped[..maps] {
        // SAFETY: регион по `at` отображён (выше) и не снимался.
        if unsafe { (at as *const u64).read_volatile() } != mark {
            return 17;
        }
    }
    if maps == 0 {
        return 18;
    }
    0
}

/// Точки входа — до исчерпания квоты (NO_RESOURCES, не другой отказ); сколько вышло.
fn count_endpoints() -> u64 {
    let mut n = 0;
    loop {
        let r = call1(sys::ENDPOINT_CREATE, 0);
        if !ok(r) {
            return if status(r) == Error::NoResources.status() {
                n
            } else {
                u64::MAX
            };
        }
        n += 1;
    }
}

/// Потоки — до исчерпания квоты (не запускаются); сколько вышло.
fn count_threads(me: u64) -> u64 {
    let mut n = 0;
    loop {
        // Стек — любой годный адрес: поток не запускается.
        let r = syscall(sys::THREAD_CREATE, [me, idle as *const () as u64, 0x10_0000, 0]);
        if !ok(r) {
            return if status(r) == Error::NoResources.status() {
                n
            } else {
                u64::MAX
            };
        }
        n += 1;
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
