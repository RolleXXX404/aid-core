// SPDX-License-Identifier: Apache-2.0
//! Старт дерева служб, монитор и восстановление дочерних процессов.

#![forbid(unsafe_code)]
use super::*;

// Максимум три терминала, их драйверы и четыре звена каждого
// конвейера. У корня остаются каналы управления и пул devmgr.
const SUPERVISOR_QUOTA: [u32; aid_abi::pool::KINDS] =
    [24, 48, 96, 24, 40, 60, 32, 16, 13, 16, 16, 23];
const MANAGER_QUOTA: [u32; aid_abi::pool::KINDS] = [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
// Три кошелька оболочек, tty, uart, vcon, kbd, fbterm и сам supervisor.
// Одноразовый pcid завершится до запуска первого драйвера.
// Минимальная конфигурация из раздела 2.1 имеет 128 МиБ ОЗУ.
const SUPERVISOR_LIMIT: u64 = 3 * SHELL_LIMIT + 6 * DAEMON_LIMIT;
const MANAGER_LIMIT: u64 = DAEMON_LIMIT;
const DT: u32 = rights::DUPLICATE | rights::TRANSFER;

struct Child {
    process: u64,
    thread: u64,
    tree: u64,
}

impl Child {
    fn stop(self, clock: u64) {
        let target = if self.tree != 0 {
            self.tree
        } else {
            self.process
        };
        syscall(
            sys::PROCESS_TERMINATE,
            [target, aid_abi::exit::HANGUP as u64, 0, 0],
        );
        // При повторном запуске квоты и владение устройствами вернутся
        // только после завершения разбора их прежних процессов.
        wait_dead_bounded(clock, &[self.thread], 2_000_000_000);
        for h in [self.thread, self.process, self.tree]
            .into_iter()
            .filter(|&h| h != 0)
        {
            close(h);
        }
    }
}

struct Root<'a> {
    info: &'a aid_abi::StartInfo,
    log: u64,
    clock: u64,
    manager: Option<Child>,
    fail_manager: bool,
    fail_supervisor: bool,
    queues: [u64; DEVICE_SLOTS],
}

impl Root<'_> {
    fn get(&self, kind: u16) -> u64 {
        u64::from(self.info.find(kind).unwrap_or(0))
    }

    fn supervisor(&mut self) -> Option<(Child, u64)> {
        let [0, end, peer, _] = call1(sys::CHANNEL_CREATE, 0) else {
            return None;
        };
        let gift = |kind, mask| new_handle(dup(self.get(kind), mask | DT));
        let gifts = [
            peer,
            gift(obj::LOG, rights::READ | rights::WRITE),
            gift(obj::CLOCK, rights::READ),
            gift(obj::TOPOLOGY, rights::READ),
            gift(obj::BOOT_PACKAGE, rights::READ),
            gift(obj::POWER, rights::MANAGE),
            gift(obj::DEVICES, rights::INSPECT),
            gift(obj::DMA, rights::MANAGE),
            gift(obj::DIAG, rights::READ | rights::INSPECT),
            gift(obj::TRACE, rights::READ),
            gift(obj::POOL, rights::INSPECT),
        ]
        .map(|h| h as u32);
        let args = aid_abi::args::SpawnBlock::new(if self.fail_supervisor {
            b"fail-driver\0"
        } else {
            b""
        });
        if !gifts.contains(&0) {
            // Собственный пул и канал управления запечатаны. Супервизор
            // выдаёт потомкам только дочерние пулы и копии кошелька.
            let mut limit = SUPERVISOR_LIMIT;
            let mut quota = SUPERVISOR_QUOTA;
            if aid_supervisor::mount::ram_terminal().is_some() {
                // Ещё один fs и два его открытых объекта. В бюджете
                // трёх терминалов есть место для канала управления.
                quota[aid_abi::pool::CHANNEL] += 2;
                quota[aid_abi::pool::PORT] += 1;
                quota[aid_abi::pool::MEMOBJ] += 1;
                limit += DAEMON_LIMIT;
            }
            let (r, tree) = spawn_tree(
                self.get(obj::BOOT_PACKAGE),
                "supervisor",
                &gifts,
                limit,
                &quota,
                aid_abi::args::SpawnBlock::addr_or_zero(args.as_ref()),
                3,
            );
            if let [0, process, thread, _] = r {
                self.fail_supervisor = false;
                return Some((
                    Child {
                        process,
                        thread,
                        tree,
                    },
                    end,
                ));
            }
        }
        for h in gifts {
            if h != 0 {
                close(u64::from(h));
            }
        }
        close(end);
        None
    }

    fn stop_manager(&mut self) {
        if let Some(manager) = self.manager.take() {
            manager.stop(self.clock);
        }
    }

    fn connect(&mut self) -> Result<u64, Error> {
        self.stop_manager();
        let [0, end, peer, _] = call1(sys::CHANNEL_CREATE, 0) else {
            return Err(Error::NoResources);
        };
        let gifts = [
            new_handle(dup(self.log, rights::WRITE | rights::TRANSFER)),
            new_handle(dup(
                self.get(obj::DEVICES),
                rights::INSPECT | rights::MANAGE | rights::TRANSFER,
            )),
            peer,
        ]
        .map(|h| h as u32);
        let args = aid_abi::args::SpawnBlock::new(if self.fail_manager {
            b"fail-claim\0"
        } else {
            b""
        });
        if !gifts.contains(&0)
            && let [0, process, thread, _] = spawn_with_args(
                self.get(obj::BOOT_PACKAGE),
                "devmgr",
                &gifts,
                0,
                0,
                MANAGER_LIMIT,
                &MANAGER_QUOTA,
                aid_abi::args::SpawnBlock::addr_or_zero(args.as_ref()),
                SEAL_ALL,
            )
        {
            self.fail_manager = false;
            self.manager = Some(Child {
                process,
                thread,
                tree: 0,
            });
            return Ok(end);
        }
        for h in gifts {
            if h != 0 {
                close(u64::from(h));
            }
        }
        close(end);
        Err(Error::NoResources)
    }

    /// Прямой DMA переживает смерть драйвера и супервизора. Держим
    /// ссылку в пуле init вплоть до подтверждённого сброса этого же
    /// транспорта. На устройство достаточно одной ссылки независимо
    /// от числа перезапусков. Чтение ошибочного Mmio не означает ноль.
    fn queue(&mut self, slot: u8, class: u8, mmio: u64) -> Result<u64, Error> {
        use aid_abi::{device, manager::Class};
        let class = Class::from_code(class).ok_or(Error::InvalidArgs)?;
        if !matches!(class, Class::Input | Class::Console) {
            return Err(Error::AccessDenied);
        }
        let id = class.virtio().ok_or(Error::InvalidArgs)?;
        let [0, device::VIRTIO_MMIO, base, len] = syscall(
            sys::DEVICE_INFO,
            [self.get(obj::DEVICES), u64::from(slot), 0, 0],
        ) else {
            return Err(Error::WrongType);
        };
        let [0, actual, size, _] = call1(sys::MMIO_REGION, mmio) else {
            return Err(Error::WrongType);
        };
        let read = |offset, expected| matches!(syscall(sys::MMIO_READ,[mmio,offset,4,0]),[0,v,_,_] if v==expected);
        if base != actual || len != size || !read(0, VIRTIO_MAGIC) || !read(8, id) || !read(0x70, 0)
        {
            return Err(Error::BadState);
        }
        let held = self
            .queues
            .get_mut(usize::from(slot))
            .ok_or(Error::OutOfRange)?;
        let memory = new_handle(memobj(vm::ALIGN));
        if memory == 0 {
            return Err(Error::NoMemory);
        }
        let copy = new_handle(dup(
            memory,
            DT | rights::MAP | rights::READ | rights::WRITE | rights::INSPECT,
        ));
        if copy == 0 {
            close(memory);
            return Err(Error::NoResources);
        }
        let old = core::mem::replace(held, memory);
        if old != 0 {
            close(old);
            write(self.log, "@init-queue reset=1 previous=returned");
        }
        Ok(copy)
    }

    fn requests(&mut self, end: u64) {
        use aid_supervisor::{CONNECT, QUEUE};
        use aid_sys::message;
        let mut packet = message::Message::new();
        while packet.read(end, true).is_ok() {
            let Ok(command) = <[u8; 4]>::try_from(packet.data()) else {
                break;
            };
            let result = match (command, packet.caps()) {
                (CONNECT, []) => self.connect(),
                ([QUEUE, slot, class, 0], [mmio]) => self.queue(slot, class, u64::from(*mmio)),
                _ => break,
            };
            packet.clear();
            let [a, b, c, d] = command;
            let response = [a, b, c, d, result.err().map_or(0, |e| e as u8)];
            let sent = match result {
                Ok(h) => {
                    let r = message::send(end, &response, &[h as u32]);
                    if r.is_err() {
                        close(h);
                    }
                    r
                }
                Err(_) => message::send(end, &response, &[]),
            };
            if sent.is_err() {
                break;
            }
        }
        close(end);
    }

    fn run(&mut self) -> ! {
        let mut retry = 1_000_000_000u64;
        loop {
            pet();
            let started = now(self.clock);
            if let Some((child, end)) = self.supervisor() {
                self.requests(end);
                child.stop(self.clock);
                self.stop_manager();
                write(self.log, "@init-restart service=supervisor");
            } else {
                write(self.log, "init: не удалось запустить supervisor");
            }
            if now(self.clock).saturating_sub(started) >= 10_000_000_000 {
                retry = 1_000_000_000;
            }
            sleep_ns(self.clock, retry);
            retry = (retry * 2).min(32_000_000_000);
        }
    }
}

/// Положительные и отрицательные ответы живого менеджера на закрытом
/// канале. Запускаем его тем же путём с теми же правами, что в службе.
pub(super) fn check_manager(t: &mut Checks, info: &aid_abi::StartInfo, log: u64, clock: u64) {
    if !has_arg("aid.devmgr.test=1") {
        return;
    }
    let mut root = Root {
        info,
        log,
        clock,
        manager: None,
        queues: [0; DEVICE_SLOTS],
        fail_manager: false,
        fail_supervisor: false,
    };
    let Ok(peer) = root.connect() else {
        t.check("менеджер устройств запущен", false);
        return;
    };
    let result = aid_supervisor::inventory(
        peer,
        log,
        clock,
        root.get(obj::BOOT_PACKAGE),
        root.get(obj::DMA),
    );
    close(peer);
    let code = root
        .manager
        .as_ref()
        .and_then(|c| process_code(clock, c.process, c.thread));
    root.stop_manager();
    t.check(
        "менеджер: запуски драйверов и возврат устройств",
        result.is_ok(),
    );
    t.check("менеджер: повтор номера закрывает канал", code == Some(94));
    if result.is_ok() && code == Some(94) {
        write(
            log,
            "@devmgr-inventory drivers=4 transports=5 reclaims=4 replay=denied",
        );
    }
}

pub(super) fn start(info: &aid_abi::StartInfo, log: u64, clock: u64) -> ! {
    let get = |kind| u64::from(info.find(kind).unwrap_or(0));
    // Пока управление не передано супервизору, за сторож отвечает
    // init. В ожидании запроса init его не гладит.
    if !has_arg("aid.init.stall=1") {
        let power = get(obj::POWER);
        if let [0, ms, _, _] = call1(sys::WATCHDOG_PET, power) {
            WDOG_MS.store(ms, Ordering::Relaxed);
            WDOG_POWER.store(power, Ordering::Relaxed);
        }
    }
    write(log, "init: режим службы — консоль и оболочка, без проверок");
    // Пакетный монитор (В10): один раз до консоли; `aid.mon.then=off|reboot` — монитор сам
    // завершает работу после отчёта (по умолчанию — `stay`, дальше консоль).
    let mut mon_args = [0u8; 1024];
    if let Some(list) = arg_value("aid.mon", &mut mon_args) {
        let mut then_buf = [0u8; 1024];
        let then =
            arg_value("aid.mon.then", &mut then_buf).filter(|t| matches!(*t, "off" | "reboot"));
        let code = run_mon(
            log,
            clock,
            get(obj::BOOT_PACKAGE),
            get(obj::DIAG),
            get(obj::TRACE),
            get(obj::POWER),
            list,
            then,
        );
        let mut d = [0u8; 20];
        let shown = code.map_or("нет", |c| decimal(c as u64, &mut d));
        write_parts(log, &["init: монитор aid.mon — код ", shown]);
    }
    Root {
        info,
        log,
        clock,
        manager: None,
        queues: [0; DEVICE_SLOTS],
        fail_manager: cfg!(debug_assertions) && has_arg("aid.devmgr.fail=claim"),
        fail_supervisor: cfg!(debug_assertions) && has_arg("aid.supervisor.fail=driver"),
    }
    .run()
}
