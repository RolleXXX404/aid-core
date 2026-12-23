// SPDX-License-Identifier: Apache-2.0
//! Надзор за деревом терминалов и драйверов в отдельном процессе EL0.

#![no_std]
#![forbid(unsafe_code)]

pub mod driver;
mod framebuffer;
mod manager;
pub use manager::inventory;
pub mod mount;
pub mod runtime;
pub mod tty;

/// Управляющий канал к init, права выдаются только супервизору.
pub const CONNECT: [u8; 4] = [1, 0, 0, 0];
pub const QUEUE: u8 = 2;

use aid_abi::{Error, channel, obj, port, process_state, rights, sys};
use aid_sys::{call1, decimal, ipc_raw, new_handle, ok, syscall, write, write_parts};
use core::sync::atomic::Ordering;
use driver::*;
use runtime::*;
use tty::*;

/// Пауза перед повтором в режиме службы: удваивается с каждым сбоем подряд, до предела, —
/// сбой, который не проходит, не заполняет журнал и не исчерпывает объекты памяти (память
/// очередей драйвера без подтверждённого сброса держится, S1).
const SERVICE_RETRY_NS: (u64, u64) = (1_000_000_000, 32_000_000_000);

/// Проживший столько — не «сбой подряд»: пауза перед его перезапуском снова наименьшая.
const SERVICE_STABLE_NS: u64 = 10_000_000_000;

/// Сколько ждать, пока оболочки и драйверы выйдут вслед за сервером терминалов.
const SERVICE_LEAVE_NS: u64 = 5_000_000_000;

/// Сколько ждать после выхода оболочки, пока `tty` сообщит о закрытом корневом сеансе: он
/// сообщает, приняв весь её вывод, а на медленном порту вывод ждёт в канале секунды (буфер `tty`
/// и очередь канала на 115200 бод — около десяти).
const SERVICE_DRAIN_NS: u64 = 30_000_000_000;

/// Живость `tty` (концепт TTY 3.6): `PING` раз в `PING_PERIOD_NS`, ответ — не позже `PONG_WAIT_NS`;
/// нет ответа — `tty` завершается (код 124) и стек терминалов запускается заново: зависший `tty`
/// отменил бы SAK.
const PING_PERIOD_NS: u64 = 5_000_000_000;

const PONG_WAIT_NS: u64 = 2_000_000_000;

/// SAK чаще — новая оболочка с растущей паузой: шум линии (BREAK очередью) не крутит перезапуски.
const SAK_MIN_NS: u64 = 1_000_000_000;

/// Ключи пакетов порта супервизора: сервер терминалов, его канал управления и по два на
/// терминал — драйвер и оболочка (`svc_driver`, `svc_shell`).
const SVC_TTY: u64 = 0;

const SVC_CONTROL: u64 = 1;

const SVC_SEATS: u64 = 2;

const SVC_DMA: u64 = 1 << 63;
/// Уведомления о невозможности сброса по отдельному каналу каждого драйвера.
const SVC_DRIVER_CONTROL: u64 = 1 << 62;
/// Ключ содержит дескриптор процесса тома с поколением.
const SVC_FILES: u64 = 1 << 61;

const fn svc_driver(t: usize) -> u64 {
    SVC_SEATS + 2 * t as u64
}

const fn svc_shell(t: usize) -> u64 {
    SVC_SEATS + 2 * t as u64 + 1
}

/// Процесс `h` завершён (событие о завершении — не запоздавший пакет прежнего процесса с тем же
/// ключом).
fn process_dead(h: u64) -> bool {
    let [st, state, _, _] = call1(sys::PROCESS_INFO, h);
    st == 0 && state == process_state::DEAD
}

/// Снять привязку к порту и закрыть: событие объекта в порт уже не придёт.
fn unbind_close(handles: &[u64]) {
    for &h in handles.iter().filter(|&&h| h != 0) {
        syscall(sys::PORT_BIND, [0, h, 0, 0]);
        close(h);
    }
}

/// Пакет порта `p`, не дольше `timeout_ns` (0 — без срока). Сторож среды гладится (ADR 060):
/// ожидание идёт кусками не длиннее четверти его срока, как `sleep_ns`.
fn port_wait_pet(p: u64, clock: u64, timeout_ns: u64) -> (i64, u64, u16, u16, u32) {
    let ms = WDOG_MS.load(Ordering::Relaxed);
    let chunk = if WDOG_POWER.load(Ordering::Relaxed) != 0 && ms != 0 {
        (ms * 1_000_000 / 4).max(1_000_000)
    } else {
        0
    };
    let t0 = now(clock);
    loop {
        pet();
        let spent = now(clock).saturating_sub(t0);
        if timeout_ns != 0 && spent >= timeout_ns {
            return (Error::TimedOut.status(), 0, 0, 0, 0);
        }
        let left = if timeout_ns == 0 {
            u64::MAX
        } else {
            timeout_ns - spent
        };
        // Сторожа нет — одно ожидание на весь срок (0 — без срока).
        let step = match chunk {
            0 if timeout_ns == 0 => 0,
            0 => left,
            c => c.min(left),
        };
        let r = port_wait(p, step);
        if r.0 != Error::TimedOut.status() || chunk == 0 {
            return r;
        }
    }
}

/// Что супервизор режима службы раздаёт и чем ждёт.
struct Service {
    manager: manager::Manager,
    view: u64,
    fail_driver: bool,
    stall_reset: core::cell::Cell<bool>,
    /// Однократная штатная остановка тома при работающей оболочке.
    stop_volume: core::cell::Cell<bool>,
    log: u64,
    clock: u64,
    topo: u64,
    pkg: u64,
    devs: u64,
    dma: u64,
    power: u64,
    diag: u64,
    trace: u64,
    port: u64,
}

/// Сервер терминалов: процесс, поток и наш конец канала управления.
struct Tty {
    process: u64,
    thread: u64,
    control: u64,
}

/// Проверка живости `tty`: номер последнего `PING`, когда слать следующий, срок ответа (0 —
/// ответ пришёл).
struct Liveness {
    seq: u32,
    next: u64,
    due: u64,
}

/// Терминал режима службы: драйвер устройства и оболочка в корневом сеансе.
struct Seat {
    /// Драйвер устройства — `uart`, `vcon` или пара `kbd` и `fbterm` (`screen`).
    name: &'static str,
    /// Терминал из списка по умолчанию: устройства нет с самого начала, а другой терминал есть —
    /// без этого (`off`), а не повторы. Названный в `aid.tty` ждётся всегда.
    optional: bool,
    off: bool,
    drv: Option<Driver>,
    /// Для screen основной драйвер — kbd. Оба процесса наблюдаются
    /// с одним ключом. Пара fbterm — процесс и поток.
    frame: Option<(u64, u64)>,
    keyboard: Option<u64>,
    /// Когда драйвер запущен: проживший `SERVICE_STABLE_NS` — не сбой подряд.
    since: u64,
    /// Память очередей драйвера, вышедшего без подтверждённого сброса устройства: держится,
    /// пока следующий драйвер не скажет `ready` (S1).
    stale: u64,
    /// У терминала уже было устройство: корневой сеанс открывать можно (`HELLO` ждёт `INFO`).
    wired: bool,
    /// Наш конец корневого сеанса, пока `tty` его не подтвердил (`OPENED`): затем он уходит
    /// оболочке.
    root: u64,
    /// У `tty` есть корневой сеанс терминала: от `OPENED` до `HUNG_UP` (корень закрыт — весь его
    /// вывод `tty` уже принял).
    opened: bool,
    /// Оболочка: процесс, поток и её пул с TERMINATE — дерево сеанса (ADR 062).
    shell: Option<(u64, u64, u64)>,
    /// Собственный том только у названного терминала и только на время сеанса.
    ramfs: bool,
    files: Option<mount::Mount>,
    /// Оболочка вышла, а `tty` о закрытом корне ещё не сообщил: ждать не дольше этого срока.
    drained_by: u64,
    /// Оболочка потеряла канал раньше, чем tty сообщил причину обрыва.
    /// До SAK, HUNG_UP или drained_by отложена только оценка выхода.
    disconnect_at: Option<u64>,
    /// Дерево оболочки завершает супервизор (SAK, закрытый корень, потеря тома): её выход — не сбой.
    hung: bool,
    /// Когда был последний SAK (частота — `SAK_MIN_NS`).
    sak_at: u64,
    /// Не раньше — следующий запуск драйвера и оболочки; пауза после сбоя растёт.
    drv_at: u64,
    drv_retry: u64,
    sh_at: u64,
    sh_retry: u64,
}

impl Seat {
    fn dma_key(&self) -> Option<u64> {
        self.drv.as_ref()?.watch.as_ref().map(FaultRoute::key)
    }

    const fn new(name: &'static str, optional: bool) -> Seat {
        Seat {
            name,
            optional,
            off: false,
            drv: None,
            frame: None,
            keyboard: None,
            since: 0,
            stale: 0,
            wired: false,
            root: 0,
            opened: false,
            shell: None,
            ramfs: false,
            files: None,
            drained_by: 0,
            disconnect_at: None,
            hung: false,
            sak_at: 0,
            drv_at: 0,
            drv_retry: SERVICE_RETRY_NS.0,
            sh_at: 0,
            sh_retry: SERVICE_RETRY_NS.0,
        }
    }

    /// Нужен новый корневой сеанс: устройство было, оболочки и открываемого сеанса нет.
    fn wants_session(&self) -> bool {
        self.wired && self.shell.is_none() && self.root == 0
    }

    /// Нужен драйвер: терминал не выключен, драйвера нет.
    fn wants_driver(&self) -> bool {
        !self.off && self.drv.is_none()
    }

    /// Когда его открывать: не раньше паузы после сбоя, а пока `tty` держит прежний корень —
    /// не раньше срока ожидания. Новый корень заменил бы прежний сразу, и вывод вышедшей
    /// оболочки, ещё не прочитанный `tty` (медленный порт), пропал бы.
    fn session_at(&self) -> u64 {
        if self.opened {
            self.sh_at.max(self.drained_by)
        } else {
            self.sh_at
        }
    }
}

/// Завершить дерево оболочки (её пул) с кодом `HANGUP`: ответ — завершение началось хоть у одного
/// процесса (оболочка могла уже выйти сама).
fn hang_up(pool: u64) -> bool {
    let [st, count, _, _] = syscall(
        sys::PROCESS_TERMINATE,
        [pool, aid_abi::exit::HANGUP as u64, 0, 0],
    );
    st == 0 && count != 0
}

/// Отложить следующую попытку: пауза растёт до предела.
fn backoff(at: &mut u64, retry: &mut u64, now: u64) {
    *at = now.saturating_add(*retry);
    *retry = (*retry * 2).min(SERVICE_RETRY_NS.1);
}

impl Service {
    fn new(info: &aid_abi::StartInfo, log: u64, clock: u64, topo: u64) -> Self {
        let h = |kind| u64::from(info.find(kind).unwrap_or(0));
        Self {
            manager: manager::Manager::new(h(obj::CHANNEL)),
            view: info.caps[..info.count]
                .iter()
                .filter(|c| c.kind == obj::POOL)
                .nth(1)
                .map_or_else(pool, |c| u64::from(c.handle)),
            fail_driver: cfg!(debug_assertions) && info.args() == b"fail-driver\0",
            stop_volume: core::cell::Cell::new(
                cfg!(debug_assertions) && has_arg("aid.ramfs.test=stop"),
            ),
            stall_reset: core::cell::Cell::new(
                cfg!(debug_assertions) && h(obj::CHANNEL) != 0 && has_arg("aid.vcon.reset=stall"),
            ),
            log,
            clock,
            topo,
            pkg: h(obj::BOOT_PACKAGE),
            devs: h(obj::DEVICES),
            dma: h(obj::DMA),
            power: h(obj::POWER),
            diag: h(obj::DIAG),
            trace: h(obj::TRACE),
            port: new_handle(call1(sys::PORT_CREATE, 0)),
        }
    }

    /// О сбое — один раз за серию, а не на каждом повторе.
    fn fail(&self, retry: u64, why: &str) {
        if retry == SERVICE_RETRY_NS.0 {
            write_parts(self.log, &["supervisor: ", why, " — повтор с паузой"]);
        }
    }

    /// Запустить `tty` и дождаться `READY`; его завершение и канал управления — в порт. `stall` —
    /// с `--stall`: на `PING` он не отвечает (проверка надзора, `aid.tty.stall=1`).
    fn start_tty(&self, stall: bool) -> Option<Tty> {
        use aid_abi::term::TERMINALS_MAX;
        use aid_abi::term::control::FromTty;
        let (process, thread, control) =
            tt_start_with(self.log, self.clock, self.pkg, 0, stall, &TTY_QUOTA)?;
        let tty = Tty {
            process,
            thread,
            control,
        };
        let ready = tt_ctl_next(self.clock, control)
            == Some(FromTty::Ready {
                terminals: TERMINALS_MAX as u8,
            });
        let bound = ready
            && ok(syscall(sys::PORT_BIND, [self.port, process, SVC_TTY, 0]))
            && ok(syscall(
                sys::PORT_BIND,
                [self.port, control, SVC_CONTROL, 0],
            ));
        if !bound {
            self.leave(tty, &mut []);
            return None;
        }
        Some(tty)
    }

    /// Оболочка в корневом сеансе `session`. Кошелёк администратора (ADR 061, концепт 9.2, В9):
    /// что оболочка копирует для `mon` (`Log`, `Clock`, `Diag`, `Trace`) — с DUPLICATE и TRANSFER
    /// (копии она запечатывает сама), остальное — запечатанным: сеанс, `Topology`, `Power` (не
    /// передаётся никогда), `BootPackage` и её пул. Ответ — процесс, поток и пул оболочки с
    /// TERMINATE у супервизора. Запуск — целиком или никак: при отказе всё закрыто, конец сеанса тоже.
    fn spawn_shell(&self, session: u64, directory: u64) -> Result<(u64, u64, u64), u64> {
        // Бит 0 маски печати — пул (`spawn_pooled`).
        let (mut gifts, mut n, mut seal) = ([0u32; 11], 0, 1u16);
        let dt = rights::DUPLICATE | rights::TRANSFER;
        // Кошелёк администратора (концепт TTY 9.2): ещё `Devices` и корневой пул — только
        // просмотр (INSPECT); `Devices` оболочка передаёт по `run +devices`, пул — нет.
        for (h, sealed) in [
            (
                new_handle(dup(self.log, rights::WRITE | rights::READ | dt)),
                false,
            ),
            (session, true),
            (new_handle(dup(self.clock, rights::READ | dt)), false),
            (
                new_handle(dup(self.topo, rights::READ | rights::TRANSFER)),
                true,
            ),
            (
                new_handle(dup(self.power, rights::MANAGE | rights::TRANSFER)),
                true,
            ),
            (
                new_handle(dup(self.pkg, rights::READ | rights::TRANSFER)),
                true,
            ),
            (
                if self.diag != 0 {
                    new_handle(dup(self.diag, rights::READ | rights::INSPECT | dt))
                } else {
                    0
                },
                false,
            ),
            (
                if self.trace != 0 {
                    new_handle(dup(self.trace, rights::READ | dt))
                } else {
                    0
                },
                false,
            ),
            (new_handle(dup(self.devs, rights::INSPECT | dt)), false),
            (
                new_handle(dup(self.view, rights::INSPECT | rights::TRANSFER)),
                true,
            ),
            (directory, true),
        ] {
            if h != 0 {
                gifts[n] = h as u32;
                if sealed {
                    seal |= 1 << (n + 1);
                }
                n += 1;
            }
        }
        let gifts = &gifts[..n];
        let (r, pool) = spawn_tree(self.pkg, "shell", gifts, SHELL_LIMIT, &SHELL_QUOTA, 0, seal);
        if !ok(r) {
            for &h in gifts {
                close(u64::from(h));
            }
            return Err(r[0]);
        }
        Ok((r[1], r[2], pool))
    }

    /// Устройство терминала `t`: взять, запустить драйвер, отдать конец его канала `tty`.
    /// `others` — у другого терминала устройство есть или было.
    fn bring_up(&self, tty: &Tty, t: usize, seat: &mut Seat, others: bool) {
        use aid_abi::term::control::ToTty;
        let name = seat.name;
        let mut drv = match self.terminal_driver(seat) {
            Ok(d) => d,
            Err(framebuffer::Failure::Missing(_)) if seat.optional && !seat.wired && others => {
                seat.off = true;
                write_parts(
                    self.log,
                    &["supervisor: терминала ", name, " нет — работаем без него"],
                );
                return;
            }
            Err(reason) => {
                let why = match reason {
                    framebuffer::Failure::Missing(why) => why,
                    framebuffer::Failure::Start => "драйвер консоли не запустился",
                };
                self.fail(seat.drv_retry, why);
                return backoff(&mut seat.drv_at, &mut seat.drv_retry, now(self.clock));
            }
        };
        if self.fail_driver {
            write(self.log, "@supervisor fault=after-ready");
            aid_sys::exit(95);
        }
        // Новый драйвер сказал `ready` — устройство сброшено: память очередей прежнего свободна.
        free_queues(core::mem::take(&mut seat.stale), true);
        let bound = ok(syscall(
            sys::PORT_BIND,
            [self.port, drv.process, svc_driver(t), 0],
        )) && seat
            .frame
            .is_none_or(|(p, _)| ok(syscall(sys::PORT_BIND, [self.port, p, svc_driver(t), 0])))
            && (self.manager.parent == 0
                || ok(syscall(
                    sys::PORT_BIND,
                    [self.port, drv.control, SVC_DRIVER_CONTROL | drv.control, 0],
                )));
        if !bound {
            close(drv.client);
            self.stop_partner(drv.process, drv.thread);
            self.close_frame(seat);
            free_queues(
                drv.memory,
                reset_exit(process_code(self.clock, drv.process, drv.thread)),
            );
            unbind_close(&[drv.process, drv.thread, drv.control]);
            self.fail(seat.drv_retry, "не удалось установить надзор над драйвером");
            return backoff(&mut seat.drv_at, &mut seat.drv_retry, now(self.clock));
        }
        if name == "vcon"
            && self.stall_reset.replace(false)
            && ok(ch_write(drv.control, b"reset-stall", &[]))
        {
            // До нового поколения не открываем tty канал с устройством,
            // которое не подтвердило сброс. Клиент остаётся за нами.
            seat.since = now(self.clock);
            seat.drv = Some(drv);
            return;
        }
        // Конец Device — `tty`, запечатанным; в сообщении — его номер у `tty`. Не отдан —
        // закрыть: драйвер выйдет сам (собеседника нет), повтор — по его завершению.
        let handle = tt_hand(tty.process, drv.client);
        if handle == 0
            || !tt_ctl(
                tty.control,
                ToTty::Device {
                    terminal: t as u8,
                    handle,
                },
            )
        {
            close(drv.client);
        }
        drv.client = 0;
        if seat.opened && name == "vcon" {
            ch_write(drv.control, b"rx-on", &[]);
        }
        seat.since = now(self.clock);
        seat.wired = true;
        seat.drv = Some(drv);
    }

    /// Корневой сеанс терминала `t`: новый канал, один конец — `tty`; оболочка — после
    /// `OPENED`.
    fn open_session(&self, tty: &Tty, t: usize, seat: &mut Seat) {
        use aid_abi::term::control::ToTty;
        if core::mem::take(&mut seat.opened) {
            write(
                self.log,
                "supervisor: tty не сообщил о закрытом корневом сеансе — новый сеанс без ожидания",
            );
        }
        let (ours, handle) = tt_give(tty.process);
        if ours != 0
            && tt_ctl(
                tty.control,
                ToTty::Session {
                    terminal: t as u8,
                    handle,
                },
            )
        {
            seat.root = ours;
            return;
        }
        close(ours);
        self.fail(seat.sh_retry, "корневой сеанс терминала не открыт");
        backoff(&mut seat.sh_at, &mut seat.sh_retry, now(self.clock));
    }

    /// У супервизора остаётся управление томом, у оболочки только
    /// запечатанный вызов. Старый корень не выдаётся новому сеансу.
    fn session_files(&self, seat: &mut Seat) -> Option<u64> {
        if !seat.ramfs {
            return Some(0);
        }
        let m = mount::Mount::session(self.log, self.clock, self.pkg)?;
        let m = seat.files.insert(m);
        let root = m.root(self.clock)?;
        if !ok(syscall(
            sys::PORT_BIND,
            [self.port, m.process(), SVC_FILES | m.process(), 0],
        )) {
            return None;
        }
        let dir = new_handle(dup(root.handle(), rights::WRITE | rights::TRANSFER));
        (dir != 0).then_some(dir)
    }

    fn close_files(&self, seat: &mut Seat) {
        if let Some(m) = seat.files.take() {
            syscall(sys::PORT_BIND, [0, m.process(), 0, 0]);
            if m.stop_session(self.clock) != Some(0) {
                write(self.log, "supervisor: том сеанса завершился с ошибкой");
            }
        }
    }

    /// `tty` подтвердил корневой сеанс терминала `t`: запустить в нём оболочку; virtio-console —
    /// принимать ввод (до того он ждёт в устройстве: читателя не было).
    fn opened(&self, t: usize, seat: &mut Seat) {
        let session = core::mem::take(&mut seat.root);
        if session == 0 {
            return;
        }
        seat.opened = true;
        let launch = match self.session_files(seat) {
            Some(dir) => self.spawn_shell(session, dir),
            None => {
                close(session);
                Err(Error::NoResources.status() as u64)
            }
        };
        match launch {
            Ok(shell) => {
                syscall(sys::PORT_BIND, [self.port, shell.0, svc_shell(t), 0]);
                seat.shell = Some(shell);
                if let Some(m) = &seat.files
                    && self.stop_volume.replace(false)
                {
                    ch_write(m.control(), b"stop", &[]);
                }
                if let Some(drv) = seat.drv.as_ref().filter(|_| seat.name == "vcon") {
                    ch_write(drv.control, b"rx-on", &[]);
                }
            }
            // Конец сеанса закрыт вместе с прочим: `tty` сообщит о закрытом корне.
            Err(st) => {
                self.close_files(seat);
                // Конец сеанса закрыт: `tty` скажет `HUNG_UP` — тогда и новый.
                seat.drained_by = now(self.clock).saturating_add(SERVICE_DRAIN_NS);
                if seat.sh_retry == SERVICE_RETRY_NS.0 {
                    let mut d = [0u8; 20];
                    write_parts(
                        self.log,
                        &[
                            "supervisor: оболочка не запустилась, статус -",
                            decimal(st.wrapping_neg(), &mut d),
                        ],
                    );
                }
                self.fail(seat.sh_retry, "оболочка не запустилась");
                backoff(&mut seat.sh_at, &mut seat.sh_retry, now(self.clock));
            }
        }
    }

    /// Сообщения `tty` по каналу управления. `false` — канал закрыт или нарушен протокол: стек
    /// терминалов — заново.
    fn control(&self, tty: &Tty, seats: &mut [Seat], live: &mut Liveness) -> bool {
        use aid_abi::term::control::{self, FromTty};
        let mut b = [0u8; 64];
        let mut caps = [0u32; channel::CAPS_MAX];
        loop {
            let [st, len, n, _] = ch_read(tty.control, &mut b, &mut caps, 0);
            if st as i64 == Error::WouldBlock.status() {
                return true;
            }
            if st != 0 {
                return false;
            }
            let n = (n as usize).min(caps.len());
            for &h in &caps[..n] {
                close(u64::from(h));
            }
            match control::parse_from_tty(&b[..(len as usize).min(b.len())], n) {
                Ok(FromTty::Opened { terminal, .. }) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        self.opened(usize::from(terminal), seat);
                    }
                }
                // Корня у терминала больше нет: весь его вывод `tty` принял — можно открывать
                // новый. Оболочка ещё жива (закрыла сеанс сама или нарушила протокол) — её
                // дерево завершается: без сеанса ей нечего делать (ADR 062).
                Ok(FromTty::HungUp {
                    terminal,
                    reason: reason @ (control::CLOSED | control::PROTOCOL),
                }) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        seat.opened = false;
                        if let Some((_, _, pool)) = seat.shell {
                            seat.hung |= hang_up(pool);
                        }
                    }
                    if reason == control::PROTOCOL {
                        let mut d = [0u8; 20];
                        write_parts(
                            self.log,
                            &[
                                "supervisor: tty оборвал сеанс терминала ",
                                decimal(u64::from(terminal), &mut d),
                                " — нарушение протокола",
                            ],
                        );
                    }
                }
                Ok(FromTty::Sak(terminal)) => {
                    if let Some(seat) = seats.get_mut(usize::from(terminal)) {
                        self.sak(usize::from(terminal), seat);
                    }
                }
                Ok(FromTty::Pong(seq)) if seq == live.seq => live.due = 0,
                // Ушедшее устройство супервизор видит и сам — по завершению драйвера.
                Ok(_) => {}
                Err(_) => {
                    write(
                        self.log,
                        "supervisor: tty нарушил протокол управления — стек терминалов заново",
                    );
                    return false;
                }
            }
        }
    }

    /// SAK (концепт TTY 3.6): `tty` уже оборвал стек терминала `t`; супервизор завершает дерево сеанса
    /// (пул оболочки — всё, что она запустила, В-Э3-1) и открывает новый корневой сеанс с новой
    /// оболочкой — её запускает супервизор (доверенный путь). SAK чаще
    /// `SAK_MIN_NS` — новая оболочка с растущей паузой.
    fn sak(&self, t: usize, seat: &mut Seat) {
        let mut d = [0u8; 20];
        write_parts(
            self.log,
            &[
                "supervisor: SAK на терминале ",
                decimal(t as u64, &mut d),
                " — дерево сеанса завершается, новая оболочка",
            ],
        );
        seat.opened = false;
        seat.disconnect_at = None;
        if let Some((_, _, pool)) = seat.shell {
            hang_up(pool);
            seat.hung = true;
        }
        let at = now(self.clock);
        if at.saturating_sub(core::mem::replace(&mut seat.sak_at, at)) < SAK_MIN_NS {
            self.fail(seat.sh_retry, "SAK чаще раза в секунду");
            backoff(&mut seat.sh_at, &mut seat.sh_retry, at);
        } else {
            (seat.sh_at, seat.sh_retry) = (at, SERVICE_RETRY_NS.0);
        }
    }

    /// Реагируем только на канал текущего поколения. Сообщения
    /// об отказе и нарушение протокола ведут к остановке одного
    /// драйвера. Ресурсы возвращает обычный путь завершения.
    #[inline(never)]
    fn driver_notice(&self, seats: &[Seat], key: u64) {
        let Some(drv) = seats
            .iter()
            .filter_map(|s| s.drv.as_ref())
            .find(|d| SVC_DRIVER_CONTROL | d.control == key)
        else {
            return;
        };
        if let Some(reason) = stop_notice(drv) {
            write_parts(self.log, &["@driver-stop reason=", reason]);
        }
    }

    /// Драйвер терминала вышел: память очередей — по коду выхода, перезапуск — с паузой.
    fn driver_exit(&self, seat: &mut Seat) {
        let Some(driver) = &seat.drv else { return };
        if !process_dead(driver.process) {
            if !seat.frame.is_some_and(|(p, _)| process_dead(p)) {
                return;
            }
            self.stop_partner(driver.process, driver.thread);
            if !process_dead(driver.process) {
                return;
            }
        }
        self.close_frame(seat);
        let Some(drv) = seat.drv.take() else { return };
        let code = process_code(self.clock, drv.process, drv.thread);
        if reset_exit(code) {
            free_queues(drv.memory, true);
        } else {
            seat.stale = drv.memory;
        }
        unbind_close(&[drv.process, drv.thread, drv.control, drv.client]);
        let t = now(self.clock);
        if t.saturating_sub(seat.since) >= SERVICE_STABLE_NS {
            seat.drv_retry = SERVICE_RETRY_NS.0;
        }
        self.fail(seat.drv_retry, "драйвер консоли вышел");
        backoff(&mut seat.drv_at, &mut seat.drv_retry, t);
    }

    fn failed_shell(&self, seat: &mut Seat, at: u64) {
        self.fail(seat.sh_retry, "оболочка завершилась сбоем");
        backoff(&mut seat.sh_at, &mut seat.sh_retry, at);
    }

    /// Оболочка вышла: корневой сеанс — заново; после её сбоя — с паузой.
    fn shell_exit(&self, seat: &mut Seat) {
        if !seat.shell.is_some_and(|s| process_dead(s.0)) {
            return;
        }
        let Some((process, thread, pool)) = seat.shell.take() else {
            return;
        };
        let code = process_code(self.clock, process, thread);
        // Дерево оболочки завершает супервизор: дочерние процессы (запуски `run`) не переживают её
        // выход. SAK и обрыв сеанса могут вывести оболочку раньше, чем `sak` дойдёт до пула, —
        // поддерево завершается здесь, до закрытия пула (ADR 062).
        hang_up(pool);
        self.close_files(seat);
        for h in [process, thread, pool] {
            close(h);
        }
        let t = now(self.clock);
        seat.drained_by = t.saturating_add(SERVICE_DRAIN_NS);
        if core::mem::take(&mut seat.hung) {
            // Её завершил супервизор (SAK, закрытый корень): срок следующей уже назначен.
        } else if code == Some(0) {
            (seat.sh_at, seat.sh_retry) = (t, SERVICE_RETRY_NS.0);
        } else if code == Some(2) && seat.opened {
            // При SAK tty сначала закрывает каналы. Если оболочка уже
            // вышла на этом закрытии, сообщение SAK ещё может быть в пути.
            seat.disconnect_at = Some(t);
        } else {
            self.failed_shell(seat, t);
        }
    }

    /// Стек терминалов кончился: закрыть управление — `tty` выходит, за ним оболочки (сеанс
    /// оборван) и драйверы (собеседника нет: сброс устройства и выход). Кто не вышел за срок —
    /// `tty` и дерево оболочки завершаются (`PROCESS_TERMINATE`, ADR 062); драйвер не трогаем: не
    /// подтвердив сброс, он обязан держать память очередей (S1).
    fn leave(&self, tty: Tty, seats: &mut [Seat]) {
        use aid_abi::exit;
        close(tty.control);
        if !wait_dead_bounded(self.clock, &[tty.thread], SERVICE_LEAVE_NS) {
            syscall(
                sys::PROCESS_TERMINATE,
                [tty.process, exit::UNRESPONSIVE as u64, 0, 0],
            );
            wait_dead_bounded(self.clock, &[tty.thread], SERVICE_LEAVE_NS);
        }
        unbind_close(&[tty.process, tty.thread]);
        for seat in seats.iter_mut() {
            if let Some((process, thread, pool)) = seat.shell.take() {
                let done = wait_dead_bounded(self.clock, &[thread], SERVICE_LEAVE_NS);
                // Дочерние программы могут ещё жить после выхода самой оболочки.
                hang_up(pool);
                if !done {
                    wait_dead_bounded(self.clock, &[thread], SERVICE_LEAVE_NS);
                }
                unbind_close(&[process, thread, pool]);
            }
            self.close_files(seat);
            close(core::mem::take(&mut seat.root));
            self.close_frame(seat);
            if let Some(drv) = seat.drv.take() {
                if drv.client != 0 {
                    close(drv.client);
                }
                let code = if wait_dead_bounded(self.clock, &[drv.thread], SERVICE_LEAVE_NS) {
                    process_code(self.clock, drv.process, drv.thread)
                } else {
                    self.stop_partner(drv.process, drv.thread);
                    process_code(self.clock, drv.process, drv.thread)
                };
                // Сброс не подтверждён — память очередей держится: дескриптор не закрывается.
                free_queues(drv.memory, reset_exit(code));
                unbind_close(&[drv.process, drv.thread, drv.control]);
            }
        }
        // Пакеты прежнего стека новому не достанутся.
        while port_wait(self.port, 1).0 == 0 {}
    }

    /// Работа стека терминалов — до смерти `tty`: запуск и перезапуск драйвера и оболочки,
    /// события. `tick_ns` — период строки журнала `aid.init.tick` (0 — нет).
    fn serve(&self, tty: &Tty, seats: &mut [Seat], tick_ns: u64) {
        use aid_abi::term::control::ToTty;
        let mut tick_at = now(self.clock).saturating_add(tick_ns);
        let mut live = Liveness {
            seq: 0,
            next: now(self.clock).saturating_add(PING_PERIOD_NS),
            due: 0,
        };
        loop {
            let t0 = now(self.clock);
            if live.due != 0 && t0 >= live.due {
                // Не ответил: завершить и запустить стек терминалов заново.
                write(
                    self.log,
                    "supervisor: tty не ответил на PING — завершается, стек терминалов заново",
                );
                syscall(
                    sys::PROCESS_TERMINATE,
                    [tty.process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0],
                );
                return;
            }
            if live.due == 0 && t0 >= live.next {
                live.seq = live.seq.wrapping_add(1);
                // Очередь полна — тоже повод ждать ответа: `tty`, который не читает управление,
                // не ответит.
                tt_ctl(tty.control, ToTty::Ping(live.seq));
                (live.next, live.due) = (
                    t0.saturating_add(PING_PERIOD_NS),
                    t0.saturating_add(PONG_WAIT_NS),
                );
            }
            for t in 0..seats.len() {
                let others = seats.iter().enumerate().any(|(i, x)| i != t && x.wired);
                let seat = &mut seats[t];
                if seat.wants_driver() && t0 >= seat.drv_at {
                    self.bring_up(tty, t, seat, others);
                }
                if let Some(at) = seat.disconnect_at
                    && (!seat.opened || t0 >= seat.drained_by)
                {
                    // Обрыв без SAK. Паузу отсчитываем от выхода оболочки.
                    seat.disconnect_at = None;
                    self.failed_shell(seat, at);
                }
                if seat.wants_session() && t0 >= seat.session_at() {
                    self.open_session(tty, t, seat);
                }
            }
            if tick_ns != 0 && t0 >= tick_at {
                // Строка ядра в порт между кусками драйвера: проверка перерисовки строки ввода.
                write(self.log, "supervisor: tick");
                tick_at = now(self.clock).saturating_add(tick_ns);
            }
            // Ждать события — не дольше ближайшего срока.
            let mut wake = if tick_ns != 0 { tick_at } else { u64::MAX };
            wake = wake.min(if live.due != 0 { live.due } else { live.next });
            for seat in seats.iter() {
                if seat.wants_driver() {
                    wake = wake.min(seat.drv_at);
                }
                if seat.wants_session() {
                    wake = wake.min(seat.session_at());
                }
            }
            let wait = if wake == u64::MAX {
                0
            } else {
                wake.saturating_sub(now(self.clock)).max(1)
            };
            let (st, key, signals, ..) = port_wait_pet(self.port, self.clock, wait);
            if st != 0 {
                continue;
            }
            match key {
                SVC_TTY if process_dead(tty.process) => return,
                SVC_CONTROL => {
                    if !self.control(tty, seats, &mut live) {
                        return;
                    }
                }
                k if k & SVC_DMA != 0 => {
                    if signals & port::DMA_FAULT != 0 {
                        self.dma_fault(seats, k);
                    }
                }
                k if k & SVC_DRIVER_CONTROL != 0 => {
                    if signals & port::READABLE != 0 {
                        self.driver_notice(seats, k);
                    }
                }
                k if k & SVC_FILES != 0 => {
                    let owner = k & !SVC_FILES;
                    if let Some(seat) = seats
                        .iter_mut()
                        .find(|s| s.files.as_ref().is_some_and(|m| m.process() == owner))
                        && let Some((_, _, pool)) = seat.shell
                        && !seat.hung
                        && process_dead(owner)
                        && hang_up(pool)
                    {
                        // Потеря тома завершает только его сеанс. Учитываем
                        // причину здесь, чтобы не записать второй сбой оболочке.
                        seat.hung = true;
                        self.fail(seat.sh_retry, "том сеанса остановился");
                        backoff(&mut seat.sh_at, &mut seat.sh_retry, now(self.clock));
                    }
                }
                k if k >= SVC_SEATS => {
                    let (t, shell) = (((k - SVC_SEATS) / 2) as usize, (k - SVC_SEATS) % 2 == 1);
                    match seats.get_mut(t) {
                        Some(seat) if shell => self.shell_exit(seat),
                        Some(seat) => self.driver_exit(seat),
                        None => {}
                    }
                }
                _ => {}
            }
        }
    }
}

/// Терминалы режима службы: `aid.tty=<список через запятую>` (`uart`, `vcon`, `screen`; не больше
/// `TERMINALS_MAX`) — каждый ждётся, пока не появится; по умолчанию — UART платы и
/// virtio-console и экран с клавиатурой, какие найдутся (ADR 062, 069).
fn terminals(log: u64) -> ([Seat; aid_abi::term::TERMINALS_MAX], usize) {
    let mut seats = [const { Seat::new("", true) }; aid_abi::term::TERMINALS_MAX];
    let mut buf = [0u8; 1024];
    let mut n = 0;
    if let Some(list) = arg_value("aid.tty", &mut buf) {
        for name in list.split(',').filter(|x| !x.is_empty()) {
            let known = match name {
                "uart" => "uart",
                "vcon" => "vcon",
                "screen" => "screen",
                _ => {
                    write_parts(
                        log,
                        &[
                            "supervisor: aid.tty — неизвестный терминал «",
                            name,
                            "» (есть uart, vcon, screen)",
                        ],
                    );
                    continue;
                }
            };
            if n < seats.len() {
                seats[n] = Seat::new(known, false);
                n += 1;
            }
        }
    }
    if n == 0 {
        seats = [
            Seat::new("uart", true),
            Seat::new("vcon", true),
            Seat::new("screen", true),
        ];
        n = seats.len();
    }
    (seats, n)
}

/// В режиме службы супервизор ведёт терминалы и сеансы на одном
/// порту. После выхода оболочки создаёт новый сеанс. Если вышел
/// драйвер, перезапускает его и вновь подключает к tty, сохраняя
/// сеансы. После потери сервера tty запускает весь стек заново.
/// Повторяющиеся сбои увеличивают паузу (ADR 062 и 080).
pub fn serve(info: &aid_abi::StartInfo, log: u64, clock: u64, topo: u64) -> ! {
    ROOT_POOL.store(
        u64::from(info.find(obj::POOL).unwrap_or(0)),
        Ordering::Relaxed,
    );
    let s = Service::new(info, log, clock, topo);
    // Сторож среды (ADR 060): гладить во всех ожиданиях (`sleep_ns`, `port_wait_pet`).
    // `aid.init.stall=1` — не гладить вовсе: проверка сторожа (кейс матрицы `service-wdog`).
    if has_arg("aid.init.stall=1") {
        write(
            log,
            "supervisor: aid.init.stall=1 — сторож среды не гладится",
        );
    } else {
        let [st, ms, _, _] = syscall(sys::WATCHDOG_PET, [s.power, 0, 0, 0]);
        if st == 0 && ms != 0 {
            WDOG_MS.store(ms, Ordering::Relaxed);
            WDOG_POWER.store(s.power, Ordering::Relaxed);
        }
    }
    // `aid.init.hold=<мс>` — пауза до консоли (кейс `service-pet`: сторож короче паузы — она
    // проходит, только если супервизор гладит его во время ожидания).
    if let Some(ms) = arg_number("aid.init.hold").filter(|&ms| ms > 0) {
        let mut d = [0u8; 20];
        write_parts(
            log,
            &[
                "supervisor: aid.init.hold=",
                decimal(ms, &mut d),
                " мс — пауза со сторожем",
            ],
        );
        sleep_ns(clock, ms.saturating_mul(1_000_000));
    }
    // `aid.init.tick=<мс>` — с этим периодом init пишет строку журнала (кейс `service-redraw`).
    let tick_ns = arg_number("aid.init.tick").map_or(0, |ms| ms.saturating_mul(1_000_000));
    let mut retry = SERVICE_RETRY_NS.0;
    // `aid.tty.stall=1` — первый `tty` не отвечает на `PING` (кейс `service-tty-stall`).
    let mut stall = has_arg("aid.tty.stall=1");
    let mut scan_usb = has_arg("aid.kbd=usb");
    loop {
        pet();
        let started = now(clock);
        match s.start_tty(core::mem::take(&mut stall)) {
            Some(tty) => {
                let (mut seats, n) = terminals(log);
                if let Some(selected) = mount::ram_terminal()
                    && let Some(seat) = seats[..n].iter_mut().find(|s| s.name == selected)
                {
                    seat.ramfs = true;
                }
                if core::mem::take(&mut scan_usb)
                    && seats[..n].iter().any(|seat| seat.name == "screen")
                    && !s.scan_usb_buses()
                {
                    write(log, "supervisor: не удалось обойти PCI для USB-клавиатуры");
                }
                s.serve(&tty, &mut seats[..n], tick_ns);
                s.leave(tty, &mut seats[..n]);
                if now(clock).saturating_sub(started) >= SERVICE_STABLE_NS {
                    retry = SERVICE_RETRY_NS.0;
                }
                s.fail(retry, "сервер терминалов tty вышел");
            }
            None => s.fail(retry, "сервер терминалов tty не запустился"),
        }
        sleep_ns(clock, retry);
        retry = (retry * 2).min(SERVICE_RETRY_NS.1);
    }
}

/// Проверка того же стека драйверов из загрузочной программы.
pub fn verify_screen(
    info: &aid_abi::StartInfo,
    log: u64,
    clock: u64,
    topo: u64,
    check: impl FnMut(&str, bool),
) {
    let service = Service::new(info, log, clock, topo);
    service.screen_test(check);
    close(service.port);
}
