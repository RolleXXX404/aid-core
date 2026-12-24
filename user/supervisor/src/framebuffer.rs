// SPDX-License-Identifier: Apache-2.0
//! Экранный терминал, клавиатура и восстановление пары драйверов.

use super::*;
use aid_abi::manager::{Class, SLOTS};

/// Отсутствие необязательного терминала допускается. На ошибке запуска
/// супервизор повторит попытку с обычной паузой.
pub(super) enum Failure {
    Missing(&'static str),
    Start,
}

const NO_DOMAIN: &str = "у xHCI нет домена SMMU";

impl Service {
    /// В проверочном режиме init сам читатель клавиш. На том же канале
    /// сеанса должны прийти REDRAW и подтверждение каждого нового барьера.
    pub(super) fn screen_test(&self, mut check: impl FnMut(&str, bool)) {
        use aid_abi::term::control::FromTty;
        use aid_abi::term::device;
        use aid_abi::term::session::{self, FromClient, FromServer};
        if has_arg("aid.kbd_test=no-smmu") {
            let mut seat = Seat::new("screen", false);
            let refused = match self.keyboard(&mut seat) {
                Err(Failure::Missing(NO_DOMAIN)) => true,
                Ok(d) => {
                    finish_driver(self.clock, d);
                    false
                }
                _ => false,
            };
            check("экран: без домена DMA драйвер xHCI не запущен", refused);
            if refused {
                write(self.log, "USB: отказ без домена SMMU проверен");
            }
            return;
        }
        let Some(tty) = self.start_tty(false) else {
            check("экран: запуск tty", false);
            return;
        };
        let mut seat = Seat::new("screen", false);
        self.bring_up(&tty, 0, &mut seat, false);
        self.open_session(&tty, 0, &mut seat);
        let root = seat.root;
        let mut b = [0; 64];
        let mut hello = |id| {
            let Got::Msg(n) = tt_recv(self.clock, root, &mut b, &mut [], TT_WAIT_NS) else {
                return false;
            };
            matches!(session::parse_from_server(&b[..n], 0), Ok(FromServer::Hello(h))
                if h.id == id && h.kind == device::SCREEN && h.caps == session::CAP_ANSI)
        };
        let live = seat.drv.is_some()
            && matches!(tt_ctl_next(self.clock, tty.control), Some(FromTty::Opened { terminal: 0, id }) if hello(id))
            && tt_cli(
                root,
                FromClient::Mode {
                    mode: session::MODE_KEYS,
                    flags: 0,
                },
                &[],
            )
            && tt_cli(root, FromClient::Write(b"screen\r\n"), &[])
            && tt_cli(root, FromClient::Barrier, &[])
            && tt_expect(self.clock, root, FromServer::Barrier);
        check("экран: клавиатура, вывод и барьер через tty", live);
        if live {
            for (keyboard, pass) in [
                (false, "экран: сеанс пережил завершение fbterm"),
                (
                    true,
                    if has_arg("aid.kbd=usb") {
                        "экран: сеанс пережил завершение usbkbd и смену домена DMA"
                    } else {
                        "экран: сеанс пережил завершение kbd, память удержана до сброса"
                    },
                ),
            ] {
                match self.replace_driver(&tty, &mut seat, keyboard) {
                    Ok(()) => check(pass, true),
                    Err(why) => {
                        check(why, false);
                        break;
                    }
                }
            }
        }
        self.leave(tty, core::slice::from_mut(&mut seat));
        let next = new_handle(call1(sys::FB_CLAIM, self.devs));
        check("экран свободен после выхода стека терминалов", next != 0);
        close(next);
    }

    fn replace_driver(
        &self,
        tty: &Tty,
        seat: &mut Seat,
        keyboard: bool,
    ) -> Result<(), &'static str> {
        use aid_abi::term::control::{self, FromTty};
        use aid_abi::term::session::{FromClient, FromServer};
        let (Some(kbd), Some(frame)) = (seat.drv.as_ref(), seat.frame) else {
            return Err("экран: пара драйверов не запущена");
        };
        let (p, th) = if keyboard {
            (kbd.process, kbd.thread)
        } else {
            frame
        };
        let mem = kbd.memory;
        let index = seat.keyboard;
        let old_key = seat.dma_key();
        let (stopped, code) = if keyboard && has_arg("aid.kbd=usb") {
            let key = old_key.ok_or("экран: домен не привязан к порту")?;
            #[cfg(debug_assertions)]
            if has_arg("aid.usb_dma_probe=1") {
                self.probe_dma(kbd, key)?;
            }
            (
                self.dma_fault(core::slice::from_ref(seat), key),
                i64::from(aid_abi::exit::KILLED),
            )
        } else {
            (ok(syscall(sys::PROCESS_TERMINATE, [p, 77, 0, 0])), 77)
        };
        if !stopped || process_code(self.clock, p, th) != Some(code) {
            return Err("экран: не подтверждено завершение с ожидаемым кодом");
        }
        // Как в serve: поток kbd уже мог выйти, а разбор процесса ещё
        // продолжается. Тогда driver_exit закончит работу по второму событию.
        let until = now(self.clock).saturating_add(TT_WAIT_NS);
        while seat.drv.is_some() {
            let left = until.saturating_sub(now(self.clock));
            if left == 0 {
                return Err("экран: истёк срок выхода пары драйверов");
            }
            match port_wait(self.port, left) {
                (0, SVC_CONTROL, ..) => {}
                (0, key, ..) if key == svc_driver(0) => self.driver_exit(seat),
                _ => return Err("экран: порт не сообщил о завершении драйвера"),
            }
        }
        let queues_ok = if has_arg("aid.kbd=usb") {
            mem == 0 && seat.stale == 0
        } else {
            !keyboard || (mem != 0 && seat.stale == mem)
        };
        if seat.frame.is_some() || !queues_ok {
            return Err("экран: остался fbterm или утрачена память очередей kbd");
        }
        if tt_ctl_next(self.clock, tty.control)
            != Some(FromTty::HungUp {
                terminal: 0,
                reason: control::DEVICE_GONE,
            })
        {
            return Err("экран: нет DEVICE_GONE");
        }
        let root = seat.root;
        let queued = tt_cli(root, FromClient::Write(b"after restart\r\n"), &[]);
        self.bring_up(tty, 0, seat, false);
        if !queued || seat.drv.is_none() || seat.keyboard != index || seat.stale != 0 {
            return Err("экран: не подключена та же клавиатура или потерян вывод");
        }
        if let Some(key) = old_key
            && (seat.dma_key().is_none() || self.dma_fault(core::slice::from_ref(seat), key))
        {
            return Err("экран: прежнее событие DMA принято за отказ нового драйвера");
        }
        if !tt_expect(self.clock, root, FromServer::Redraw) {
            return Err("экран: после перезапуска нет REDRAW");
        }
        if !tt_cli(root, FromClient::Barrier, &[])
            || !tt_expect(self.clock, root, FromServer::Barrier)
        {
            return Err("экран: нет подтверждения вывода новым драйвером");
        }
        Ok(())
    }

    /// Обход PCI изменяет назначения BAR. Повторный запуск драйвера
    /// берёт уже зарегистрированную функцию без повторного обхода.
    pub(super) fn scan_usb_buses(&self) -> bool {
        // После перезапуска супервизора уже опубликованная функция
        // остаётся в ядре. Нельзя заново менять окна работающей шины.
        if (0..DEVICE_SLOTS as u64).any(|i| {
            let r = ipc_raw(sys::DEVICE_INFO, self.devs, [i, 0, 0, 0, 0, 0, 0]);
            r.status == 0
                && r.w[0] == aid_abi::device::PCI
                && r.w[3] >> 32 == u64::from(aid_abi::pci::NEC_XHCI)
        }) {
            return true;
        }
        let mut found = false;
        let mut complete = true;
        for i in pci_hosts(self.devs) {
            found = true;
            // Сбой одного корня не мешает найти xHCI на следующем.
            let Ok(mut grant) = self.grant(Class::PciHost, i as u8, i as u8 + 1) else {
                complete = false;
                continue;
            };
            let [0, first, last, _] = syscall(
                sys::PCI_HOST_INFO,
                [grant.mmio(), aid_abi::pci::BUSES, 0, 0],
            ) else {
                complete = false;
                continue;
            };
            let root = PciRoot {
                mmio: grant.take(0),
                first,
                last,
            };
            complete &= scan_pci(
                self.log,
                self.clock,
                self.pkg,
                root,
                false,
                &mut [(0, 0, 0); DEVICE_SLOTS],
            )
            .is_some();
        }
        found && complete
    }

    /// Реальный отказ на стенде QEMU. Команда xHCI обращается только
    /// к ранее выданному кольцу после завершения DMA_UNMAP. Отдельно
    /// ждём пакет своего порта и ответ наблюдателя в процессе usbkbd.
    #[cfg(debug_assertions)]
    fn probe_dma(&self, driver: &Driver, key: u64) -> Result<(), &'static str> {
        let domain = driver
            .watch
            .as_ref()
            .ok_or("экран: нет домена у usbkbd")?
            .domain();
        let base = aid_usb::xhci::IOVA;
        let size = aid_abi::vm::ALIGN;
        if !matches!(call1(sys::DMA_INFO, domain), [0, 0, _, 1])
            || !ok(syscall(sys::DMA_UNMAP, [domain, base, size, 0]))
            || !ok(ch_write(driver.control, b"check-dma", &[]))
        {
            return Err("экран: не удалось снять окно DMA перед проверкой");
        }
        let deadline = now(self.clock).saturating_add(5_000_000_000);
        loop {
            let left = deadline.saturating_sub(now(self.clock));
            if left == 0 {
                return Err("экран: нет отказа SMMU на порту супервизора");
            }
            match port_wait(self.port, left) {
                (0, SVC_CONTROL, ..) => {}
                (0, k, port::DMA_FAULT, _, addr)
                    if k == key && (base..base + size).contains(&u64::from(addr)) =>
                {
                    break;
                }
                _ => return Err("экран: неожиданный пакет при проверке отказов SMMU"),
            }
        }
        let mut buf = [0; 32];
        if !matches!(tt_recv(self.clock,driver.control,&mut buf,&mut [],5_000_000_000), Got::Msg(n) if &buf[..n]==b"dma-fault")
            || !matches!(call1(sys::DMA_INFO,domain),[0,n,a,0] if n>0 && (base..base+size).contains(&a))
        {
            return Err("экран: xHCI не подтвердил второй путь доставки отказа");
        }
        write(self.log, "@usb-dma driver=1 supervisor=1 unmapped=1");
        Ok(())
    }

    /// Не ждать ответа устройства после отказа DMA. Обычная обработка
    /// смерти процесса снимет пару драйверов и восстановит сеанс.
    pub(super) fn dma_fault(&self, seats: &[Seat], key: u64) -> bool {
        let Some(driver) = seats
            .iter()
            .find(|s| s.dma_key() == Some(key))
            .and_then(|s| s.drv.as_ref())
        else {
            return false;
        };
        write(
            self.log,
            "supervisor: отказ DMA клавиатуры — завершение драйвера",
        );
        ok(syscall(
            sys::PROCESS_TERMINATE,
            [driver.process, aid_abi::exit::KILLED as u64, 0, 0],
        ))
    }

    fn usb_keyboard(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        let class = Class::UsbKeyboard;
        let mut g = self.grant(class, 0, SLOTS).map_err(|why| match why {
            Error::NotFound => Failure::Missing("нет контроллера NEC xHCI на PCI"),
            Error::NotSupported => Failure::Missing(NO_DOMAIN),
            _ => Failure::Start,
        })?;
        let route = FaultRoute::bind(self.port, g.take(2)).map_err(|_| Failure::Start)?;
        let mut driver = start_driver_with(
            self.log,
            self.clock,
            DriverDma::Domain(route.domain()),
            self.pkg,
            class.program(),
            (g.take(0), g.take(1)),
            0,
            &DRIVER_QUOTA,
        )
        .ok_or(Failure::Start)?;
        driver.watch = Some(route);
        seat.keyboard = Some(u64::from(g.slot));
        Ok(driver)
    }

    /// Тип 18 есть и у мыши. Перебираем транспорты, пока kbd не проверит
    /// карту поддержанных клавиш. Память после неподтверждённого сброса
    /// можно отпустить только по готовности того же устройства.
    fn keyboard(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        if has_arg("aid.kbd=usb") {
            return self.usb_keyboard(seat);
        }
        let (mut first, end) = match seat.keyboard {
            Some(i) if seat.stale != 0 => (i as u8, i as u8 + 1),
            _ => (0, SLOTS),
        };
        let class = Class::Input;
        // Только драйвер virtio-input использует отдельное кольцо
        // событий. У USB-клавиатуры остаётся прежняя квота.
        let mut input_quota = DRIVER_QUOTA;
        input_quota[aid_abi::pool::MEMOBJ] = 1;
        input_quota[aid_abi::pool::RING] = 1;
        let mut found = false;
        while first < end {
            let mut grant = match self.grant(class, first, end) {
                Ok(grant) => grant,
                Err(Error::NotFound) => break,
                Err(_) => return Err(Failure::Start),
            };
            found = true;
            first = grant.slot + 1;
            let dma = self.transport(&grant, class).map_err(|_| Failure::Start)?;
            if let Some(drv) = start_driver_with(
                self.log,
                self.clock,
                dma,
                self.pkg,
                class.program(),
                (grant.take(0), grant.take(1)),
                0,
                &input_quota,
            ) {
                seat.keyboard = Some(u64::from(grant.slot));
                return Ok(drv);
            }
        }
        Err(if found {
            Failure::Start
        } else {
            Failure::Missing("клавиатуры virtio-input нет")
        })
    }

    /// От супервизора к fbterm уходят только экран, чтение журнала и два канала
    /// (сначала kbd, затем tty). После запуска их перенос запрещён.
    fn screen(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        let mut grant = self.grant(Class::Screen, 0, 1).map_err(|e| {
            if e == Error::NotFound {
                Failure::Missing("кадрового буфера GOP нет")
            } else {
                Failure::Start
            }
        })?;
        let fb = grant.take(0);
        let mut driver = match self.keyboard(seat) {
            Ok(d) => d,
            Err(e) => {
                close(fb);
                return Err(e);
            }
        };
        free_queues(core::mem::take(&mut seat.stale), true);
        let [status, client, peer, _] = call1(sys::CHANNEL_CREATE, 0);
        let log = new_handle(dup(self.log, rights::READ | rights::TRANSFER));
        let caps = [fb, log, driver.client, peer].map(|h| h as u32);
        let r = if status == 0 && !caps.contains(&0) {
            spawn_with_args(
                self.pkg,
                "fbterm",
                &caps,
                0,
                0,
                DAEMON_LIMIT,
                &TTY_QUOTA,
                0,
                SEAL_ALL,
            )
        } else {
            [Error::NoResources.status() as u64, 0, 0, 0]
        };
        if !ok(r) {
            close(fb);
            close(log);
            if status == 0 {
                close(client);
                close(peer);
            }
            close(driver.client);
            let code = process_code(self.clock, driver.process, driver.thread);
            if reset_exit(code) {
                free_queues(driver.memory, true);
            } else {
                seat.stale = driver.memory;
            }
            unbind_close(&[driver.control, driver.thread, driver.process]);
            return Err(Failure::Start);
        }
        seat.frame = Some((r[1], r[2]));
        driver.client = client;
        write(
            self.log,
            "supervisor: экран и клавиатура — Alt+F1 оболочка, Alt+F2 журнал, Ctrl+Пробел раскладка",
        );
        Ok(driver)
    }

    pub(super) fn terminal_driver(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        let (class, absent) = match seat.name {
            "screen" => return self.screen(seat),
            "uart" => (Class::Uart, "UART консоли с прерыванием нет"),
            "vcon" => (Class::Console, "virtio-console нет"),
            _ => return Err(Failure::Start),
        };
        let mut grant = self.grant(class, 0, SLOTS).map_err(|why| match why {
            Error::NotFound => Failure::Missing(absent),
            _ => Failure::Start,
        })?;
        let dma = if class == Class::Uart {
            DriverDma::Trusted(0)
        } else {
            self.transport(&grant, class).map_err(|_| Failure::Start)?
        };
        start_driver_with(
            self.log,
            self.clock,
            dma,
            self.pkg,
            class.program(),
            (grant.take(0), grant.take(1)),
            0,
            &DRIVER_QUOTA,
        )
        .ok_or(Failure::Start)
    }

    /// Закрытие соседнего канала будит второй процесс. Если он не вышел,
    /// зависший драйвер не должен удержать терминал при повторном пуске.
    pub(super) fn stop_partner(&self, process: u64, thread: u64) {
        const GRACE: u64 = 250_000_000;
        if !process_dead(process) && !wait_dead_bounded(self.clock, &[thread], GRACE) {
            syscall(
                sys::PROCESS_TERMINATE,
                [process, aid_abi::exit::UNRESPONSIVE as u64, 0, 0],
            );
            wait_dead_bounded(self.clock, &[thread], GRACE);
        }
    }

    pub(super) fn close_frame(&self, seat: &mut Seat) {
        if let Some((process, thread)) = seat.frame.take() {
            self.stop_partner(process, thread);
            unbind_close(&[process, thread]);
        }
    }
}
