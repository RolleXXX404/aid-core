// SPDX-License-Identifier: Apache-2.0
//! tty — сервер терминалов AID (Э3, ADR 062; концепт TTY 6). Стоит между драйверами консоли
//! (`aid.term.Device`: `uart`, `vcon`) и клиентами (`aid.term.Session`: оболочка и программы);
//! управляет им init (`aid.term.Control`). Вся логика — автомат `aid_term::session::Server`
//! (хост-тесты и модельный фаззер); здесь — только обвязка: дескрипторы, порт, чтение каналов,
//! срок одиночного ESC.
//!
//! Права — конец канала управления, `Log` (WRITE) и `Clock` (READ) из стартового сообщения;
//! концы устройств и корневых сеансов init отдаёт позже (`HANDLE_GIVE` с печатью — без
//! TRANSFER), подсеансы приходят capability сообщения `PUSH`. Capability на процессы, потоки,
//! питание, диагностику и устройства у `tty` быть не должно (концепт 10.3.4): нашлась — выход с
//! кодом 96, не начав работать.
//!
//! Один порт: ключ пакета — конечная точка. Каналы читаются по кругу, не больше `BATCH`
//! сообщений с точки за проход; сообщение сеанса — только когда автомат готов его принять
//! (место в буфере вывода терминала), иначе оно ждёт в канале клиента — это и есть обратное
//! давление. Ввод устройств и управление читаются всегда.
//!
//! Аргумент `--stall` (даёт init по `aid.tty.stall=1`) — не отвечать на `PING`: проверка надзора.
//! Коды выхода: 0 — канал управления закрыт; 90 — нет стартового сообщения; 91 — нет канала
//! управления, часов или порта; 96 — лишняя capability; 97 — init нарушил протокол; 101 — паника.
#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::panic::PanicInfo;

use aid_abi::channel::{CAPS_MAX, DATA_MAX};
use aid_abi::term::{STACK_MAX, TERMINALS_MAX};
use aid_abi::{Error, args, handle_list, obj, port, rights, sys};
use aid_sys::{call1, decimal, exit, new_handle, start_info, syscall, syscall8, write_parts};
use aid_term::session::{Ep, Io, Note, Sent, Server, Source};

/// Сообщений с одной конечной точки за проход (концепт 10.2: терминалы обслуживаются по кругу).
const BATCH: usize = 4;
/// Ключей пакетов порта: управление, устройства, сеансы.
const KEYS: u64 = (1 + TERMINALS_MAX + TERMINALS_MAX * STACK_MAX) as u64;
/// Заметок в журнал не больше (бюджет журнала процесса, ADR 059); остальные — счётом.
const NOTES_MAX: u32 = 8;

const _: () = assert!(KEYS <= 32 && KEYS as usize <= port::OBSERVERS);

struct Shared(UnsafeCell<Server>);

// SAFETY: поток у сервера один; автомат берётся одной изменяемой ссылкой в `_start`.
unsafe impl Sync for Shared {}

static SERVER: Shared = Shared(UnsafeCell::new(Server::new()));

/// Ключ пакета порта конечной точки.
fn key_of(ep: Ep) -> u64 {
    match ep {
        Ep::Control => 0,
        Ep::Device(t) => 1 + u64::from(t),
        Ep::Session(t, s) => (1 + TERMINALS_MAX + usize::from(t) * STACK_MAX + usize::from(s)) as u64,
    }
}

fn ep_of(key: u64) -> Option<Ep> {
    let k = usize::try_from(key).ok()?;
    match k {
        0 => Some(Ep::Control),
        _ if k <= TERMINALS_MAX => Some(Ep::Device((k - 1) as u8)),
        _ if (k as u64) < KEYS => {
            let s = k - 1 - TERMINALS_MAX;
            Some(Ep::Session((s / STACK_MAX) as u8, (s % STACK_MAX) as u8))
        }
        _ => None,
    }
}

fn close(h: u64) {
    call1(sys::HANDLE_CLOSE, h);
}

/// Обвязка автомата: дескрипторы конечных точек и порт.
struct Host {
    log: u64,
    port: u64,
    control: u64,
    devices: [u64; TERMINALS_MAX],
    sessions: [[u64; STACK_MAX]; TERMINALS_MAX],
    /// Точки, в чьих каналах могут быть сообщения: бит — ключ пакета.
    ready: u32,
    /// Capability сообщения `PUSH`, которое сейчас разбирается (0 — нет или уже взята).
    pushed: u64,
    /// Срок одиночного ESC по часам (0 — нет).
    deadline: u64,
    notes: u32,
    /// init нарушил протокол управления.
    violated: bool,
}

impl Host {
    fn slot(&mut self, ep: Ep) -> Option<&mut u64> {
        match ep {
            Ep::Control => Some(&mut self.control),
            Ep::Device(t) => self.devices.get_mut(usize::from(t)),
            Ep::Session(t, s) => self.sessions.get_mut(usize::from(t))?.get_mut(usize::from(s)),
        }
    }

    fn handle(&mut self, ep: Ep) -> u64 {
        self.slot(ep).map_or(0, |h| *h)
    }

    /// Сообщение конечной точки — автомату. Capability берёт только `PUSH` (`adopt`), прочие
    /// закрываются. `false` — работа кончена.
    fn dispatch(&mut self, server: &mut Server, ep: Ep, msg: &[u8], caps: &[u32], now: u64) -> bool {
        self.pushed = match (ep, caps) {
            (Ep::Session(..), [h]) => u64::from(*h),
            _ => 0,
        };
        let offered = self.pushed != 0;
        let alive = match ep {
            Ep::Control => server.control(self, msg, caps.len()),
            Ep::Device(t) => {
                server.device(self, t, msg, caps.len(), now);
                true
            }
            Ep::Session(t, s) => {
                server.session(self, t, s, msg, caps.len());
                true
            }
        };
        // Взятую или отвергнутую `adopt` уже пристроил; остальные — закрыть.
        let handled = offered && self.pushed == 0;
        for &h in caps.iter().skip(usize::from(handled)) {
            close(u64::from(h));
        }
        self.pushed = 0;
        alive
    }

    /// Работа сервера: до закрытия канала управления.
    fn run(&mut self, server: &mut Server, clock: u64) -> ! {
        let mut data = [0u8; DATA_MAX];
        let mut caps = [0u32; CAPS_MAX];
        loop {
            let now = call1(sys::CLOCK_READ, clock)[1];
            for key in 0..KEYS {
                let bit = 1u32 << key;
                let Some(ep) = ep_of(key).filter(|_| self.ready & bit != 0) else { continue };
                for _ in 0..BATCH {
                    // Буфер терминала полон — сообщение сеанса ждёт в канале клиента.
                    if !server.accepts(ep) {
                        break;
                    }
                    let h = self.handle(ep);
                    let r = syscall8(
                        sys::CHANNEL_READ,
                        [h, data.as_mut_ptr() as u64, DATA_MAX as u64, caps.as_mut_ptr() as u64, CAPS_MAX as u64, 0, 0, 0],
                    );
                    if r[0] == 0 {
                        let (len, n) = ((r[1] as usize).min(DATA_MAX), (r[2] as usize).min(CAPS_MAX));
                        if !self.dispatch(server, ep, &data[..len], &caps[..n], now) {
                            self.finish();
                        }
                        continue;
                    }
                    self.ready &= !bit;
                    // Очередь пуста — ждать пакета; иначе собеседник закрыл канал (или точка
                    // уже снята).
                    if r[0] as i64 != Error::WouldBlock.status() && h != 0 && !server.closed(self, ep) {
                        self.finish();
                    }
                    break;
                }
            }
            if !server.settle(self) {
                self.finish();
            }
            // settle мог освободить буфер, передав весь вывод драйверу
            // без WOULD_BLOCK. Тогда нового WRITABLE от драйвера не будет.
            let more = (0..KEYS).any(|key| self.ready & (1 << key) != 0
                && ep_of(key).is_some_and(|ep| server.accepts(ep)));
            let now = call1(sys::CLOCK_READ, clock)[1];
            if self.deadline != 0 && now >= self.deadline {
                server.timeout(self, now);
                continue;
            }
            // Есть что читать — только забрать пакеты, не ждать; иначе — до срока ESC или пакета.
            let wait = match (more, self.deadline) {
                (true, _) => 1,
                (false, 0) => 0,
                (false, d) => d - now,
            };
            let [st, key, info, _] = syscall(sys::PORT_WAIT, [self.port, wait, 0, 0]);
            if st != 0 || key >= KEYS {
                continue;
            }
            let signals = port::signals(info);
            if signals & (port::READABLE | port::PEER_CLOSED) != 0 {
                self.ready |= 1 << key;
            }
            if signals & port::WRITABLE != 0
                && let Some(ep) = ep_of(key)
            {
                server.writable(self, ep);
            }
        }
    }

    /// Канал управления закрыт или init нарушил протокол.
    fn finish(&mut self) -> ! {
        if self.notes > NOTES_MAX && self.log != 0 {
            let mut n = [0u8; 20];
            write_parts(self.log, &["tty: заметок всего — ", decimal(u64::from(self.notes), &mut n)]);
        }
        exit(if self.violated { 97 } else { 0 })
    }
}

impl Io for Host {
    fn send(&mut self, ep: Ep, msg: &[u8]) -> Sent {
        let h = self.handle(ep);
        if h == 0 {
            return Sent::Gone;
        }
        let st = syscall8(sys::CHANNEL_WRITE, [h, msg.as_ptr() as u64, msg.len() as u64, 0, 0, 0, 0, 0])[0] as i64;
        if st == 0 {
            Sent::Ok
        } else if st == Error::WouldBlock.status() {
            // Место появится — придёт пакет `WRITABLE`.
            Sent::Full
        } else {
            Sent::Gone
        }
    }

    fn close(&mut self, ep: Ep) {
        self.ready &= !(1 << key_of(ep));
        if let Some(h) = self.slot(ep) {
            let old = core::mem::take(h);
            if old != 0 {
                close(old);
            }
        }
    }

    fn adopt(&mut self, from: Source, ep: Ep) -> bool {
        let h = match from {
            Source::Given(h) => u64::from(h),
            Source::Pushed => core::mem::take(&mut self.pushed),
        };
        if h == 0 {
            return false;
        }
        let [st, kind, have, _] = call1(sys::HANDLE_INSPECT, h);
        let have = have as u32;
        let rw = rights::READ | rights::WRITE;
        // Отданное init — запечатано: передать конец дальше `tty` не может. Пришедшее
        // сообщением — с TRANSFER (без него не передать).
        let sealed = matches!(from, Source::Pushed) || have & rights::TRANSFER == 0;
        let good = st == 0 && kind == u64::from(obj::CHANNEL) && have & rw == rw && sealed;
        if !good || syscall(sys::PORT_BIND, [self.port, h, key_of(ep), 0])[0] != 0 {
            close(h);
            return false;
        }
        match self.slot(ep) {
            Some(slot) => {
                // Прежний конец точки автомат уже закрыл (`close`).
                *slot = h;
                true
            }
            None => {
                close(h);
                false
            }
        }
    }

    fn timer(&mut self, deadline: Option<u64>) {
        self.deadline = deadline.unwrap_or(0);
    }

    fn note(&mut self, note: Note) {
        self.violated |= matches!(note, Note::Violation(Ep::Control, _));
        self.notes = self.notes.saturating_add(1);
        if self.notes > NOTES_MAX || self.log == 0 {
            return;
        }
        let (what, ep) = match note {
            Note::Violation(ep, _) => ("нарушение протокола, канал закрыт", ep),
            Note::BadHandle(ep) => ("отданное init — не конец канала с READ и WRITE без TRANSFER", ep),
            Note::Dropped(t) => ("ввод отброшен: очередь читателя полна", Ep::Device(t)),
        };
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        match ep {
            Ep::Control => write_parts(self.log, &["tty: ", what, " (управление)"]),
            Ep::Device(t) => write_parts(self.log, &["tty: ", what, " (терминал ", decimal(u64::from(t), &mut a), ")"]),
            Ep::Session(t, s) => write_parts(
                self.log,
                &["tty: ", what, " (терминал ", decimal(u64::from(t), &mut a), ", сеанс ", decimal(u64::from(s), &mut b), ")"],
            ),
        }
    }
}

/// У `tty` нашлась capability, которой быть не должно (концепт 10.3.4): на процесс, поток,
/// питание, диагностику, список устройств — или пул с правом завершать процессы.
fn overprivileged() -> bool {
    const RECORD: usize = handle_list::RECORD;
    let mut buf = [0u8; RECORD * 16];
    let mut cursor = 0u64;
    loop {
        let [st, n, next, _] = syscall(sys::HANDLE_LIST, [buf.as_mut_ptr() as u64, buf.len() as u64, cursor, 0]);
        if st != 0 {
            // Перечня нет — проверить нечем: не работать.
            return true;
        }
        let (records, _) = buf[..(n as usize * RECORD).min(buf.len())].as_chunks::<RECORD>();
        for rec in records {
            let kind = u16::from_le_bytes([rec[4], rec[5]]);
            let have = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
            let forbidden = matches!(kind, obj::PROCESS | obj::THREAD | obj::POWER | obj::DIAG | obj::DEVICES | obj::FRAMEBUFFER)
                || (kind == obj::POOL && have & rights::TERMINATE != 0);
            if forbidden {
                return true;
            }
        }
        if next == 0 {
            return false;
        }
        cursor = next;
    }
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
    let (mut log, mut clock, mut control) = (0, 0, 0);
    for c in &info.caps[..info.count] {
        let h = u64::from(c.handle);
        match c.kind {
            obj::LOG if log == 0 => log = h,
            obj::CLOCK if clock == 0 => clock = h,
            obj::CHANNEL if control == 0 => control = h,
            _ => {}
        }
    }
    if overprivileged() {
        if log != 0 {
            write_parts(log, &["tty: лишняя capability (процесс, поток, питание, диагностика, устройства, экран) — не работаю"]);
        }
        exit(96)
    }
    let port = new_handle(call1(sys::PORT_CREATE, 0));
    if control == 0 || clock == 0 || port == 0 || syscall(sys::PORT_BIND, [port, control, key_of(Ep::Control), 0])[0] != 0 {
        exit(91)
    }
    let stall = args::split(info.args()).any(|a| a == b"--stall");
    // SAFETY: единственная ссылка на автомат — поток у сервера один.
    let server = unsafe { &mut *SERVER.0.get() };
    let mut host = Host {
        log,
        port,
        control,
        devices: [0; TERMINALS_MAX],
        sessions: [[0; STACK_MAX]; TERMINALS_MAX],
        ready: 0,
        pushed: 0,
        deadline: 0,
        notes: 0,
        violated: false,
    };
    server.start(&mut host, stall);
    host.run(server, clock)
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit(101)
}
