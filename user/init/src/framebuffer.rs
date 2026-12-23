// SPDX-License-Identifier: Apache-2.0
//! Э5. На прямой загрузке экрана нет, с GOP проверяем и возврат по
//! последней ссылке, и ограничение области записи.

use super::*;
use aid_abi::framebuffer::*;

pub fn test(t: &mut Checks, devs: u64) {
    let claim = |devs| call1(sys::FB_CLAIM, devs);
    let weak = new_handle(dup(devs, rights::INSPECT));
    t.check(
        "FB_CLAIM требует MANAGE",
        weak != 0 && failed_with(claim(weak), Error::AccessDenied),
    );
    close(weak);
    let r = claim(devs);
    if failed_with(r, Error::NotFound) {
        t.check(
            "FB_CLAIM без GOP",
            failed_with(call1(sys::FB_INFO, devs), Error::WrongType),
        );
        return;
    }
    let h = new_handle(r);
    let [st, w, rows, format] = call1(sys::FB_INFO, h);
    t.check(
        "FB_INFO и исключительное владение",
        h != 0
            && st == 0
            && w > 0
            && rows > 0
            && format == XRGB8888
            && failed_with(claim(devs), Error::Busy),
    );
    if h == 0 || w == 0 || rows == 0 {
        close(h);
        return;
    }
    let ro = new_handle(dup(h, rights::INSPECT));
    let px = 0x0012_3456u32;
    let draw = |nr, h, x, y, w, height, src| syscall8(nr, [h, x, y, w, height, src, 0, 0]);
    let ptr = (&px as *const u32) as u64;
    t.check(
        "FB_PRESENT и FB_FILL требуют WRITE",
        ro != 0
            && ok(call1(sys::FB_INFO, ro))
            && failed_with(
                draw(sys::FB_PRESENT, ro, 0, 0, 1, 1, ptr),
                Error::AccessDenied,
            )
            && failed_with(draw(sys::FB_FILL, ro, 0, 0, 1, 1, 0), Error::AccessDenied),
    );
    t.check(
        "FB_PRESENT и FB_FILL проверяют края, размер и адрес до вывода",
        failed_with(draw(sys::FB_FILL, h, w, 0, 1, 1, 0), Error::InvalidArgs)
            && failed_with(
                draw(sys::FB_PRESENT, h, 0, rows, 1, 1, ptr),
                Error::InvalidArgs,
            )
            && failed_with(
                draw(sys::FB_PRESENT, h, u64::MAX, 0, 2, 1, ptr),
                Error::InvalidArgs,
            )
            && failed_with(draw(sys::FB_FILL, h, 0, 0, 0, 1, 0), Error::InvalidArgs)
            && failed_with(
                draw(sys::FB_PRESENT, h, 0, 0, 1, 1, u64::MAX),
                Error::OutOfRange,
            )
            && ok(draw(sys::FB_PRESENT, h, w - 1, rows - 1, 1, 1, ptr))
            && ok(draw(sys::FB_FILL, h, w - 1, rows - 1, 1, 1, 0)),
    );
    close(h);
    let held = failed_with(claim(devs), Error::Busy);
    close(ro);
    let next = new_handle(claim(devs));
    t.check(
        "возврат экрана при закрытии последней копии",
        held && next != 0,
    );
    close(next);
}

/// Отсутствие необязательного терминала допускается. На ошибке запуска
/// супервизор повторит попытку с обычной паузой.
pub(super) enum Failure {
    Missing(&'static str),
    Start,
}

const VIRTIO_INPUT: u64 = 18;
const NO_DOMAIN: &str = "у xHCI нет домена SMMU";

impl Service {
    /// В проверочном режиме init сам читатель клавиш. На том же канале
    /// сеанса должны прийти REDRAW и подтверждение каждого нового барьера.
    pub(super) fn screen_test(&self, t: &mut Checks) {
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
            t.check("экран: без домена DMA драйвер xHCI не запущен", refused);
            if refused {
                write(self.log, "USB: отказ без домена SMMU проверен");
            }
            return;
        }
        let Some(tty) = self.start_tty(false) else {
            t.check("экран: запуск tty", false);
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
        t.check("экран: клавиатура, вывод и барьер через tty", live);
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
                    Ok(()) => t.check(pass, true),
                    Err(why) => {
                        t.check(why, false);
                        break;
                    }
                }
            }
        }
        self.leave(tty, core::slice::from_mut(&mut seat));
        let next = new_handle(call1(sys::FB_CLAIM, self.devs));
        t.check("экран свободен после выхода стека терминалов", next != 0);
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
        let old_key = seat.dma_key;
        // Реальное прерывание DMA_FAULT проверяет edu. Здесь подаём его ключ
        // прямо обработчику супервизора, не меняя таблицу работающего xHCI.
        let (stopped, code) = if keyboard && has_arg("aid.kbd=usb") {
            let key = old_key.ok_or("экран: домен не привязан к порту")?;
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
            && (seat.dma_key.is_none() || self.dma_fault(core::slice::from_ref(seat), key))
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
        let mut found = false;
        let mut complete = true;
        for i in pci_hosts(self.devs) {
            found = true;
            // Сбой одного корня не мешает найти xHCI на следующем.
            let Some(root) = claim_pci_host(self.devs, i) else {
                complete = false;
                continue;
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

    /// Не ждать ответа устройства после отказа DMA. Обычная обработка
    /// смерти процесса снимет пару драйверов и восстановит сеанс.
    pub(super) fn dma_fault(&self, seats: &[Seat], key: u64) -> bool {
        let Some(driver) = seats
            .iter()
            .find(|s| s.dma_key == Some(key))
            .and_then(|s| s.drv.as_ref())
        else {
            return false;
        };
        write(self.log, "init: отказ DMA клавиатуры — завершение драйвера");
        ok(syscall(
            sys::PROCESS_TERMINATE,
            [driver.process, aid_abi::exit::KILLED as u64, 0, 0],
        ))
    }

    fn usb_keyboard(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        // NEC uPD720200, модель nec-usb-xhci. К чужим BAR не обращаемся.
        for i in 0..64 {
            let r = ipc_raw(sys::DEVICE_INFO, self.devs, [i, 0, 0, 0, 0, 0, 0]);
            if r.status != 0 {
                break;
            }
            if r.w[0] != aid_abi::device::PCI || r.w[3] >> 32 != u64::from(super::pci_bars::NEC_XHCI) {
                continue;
            }
            // Без права доверенного DMA. Запуск возможен только за SMMU.
            let [0, m, irq, domain] = syscall(sys::DEVICE_CLAIM, [self.devs, i, 0, 0]) else {
                return Err(Failure::Start);
            };
            if domain == 0 {
                close(m);
                close(irq);
                return Err(Failure::Missing(NO_DOMAIN));
            }
            let key = SVC_DMA | domain;
            if !ok(syscall(sys::PORT_BIND, [self.port, domain, key, 0])) {
                close(m);
                close(irq);
                close(domain);
                return Err(Failure::Start);
            }
            let driver = start_driver_with(
                self.log,
                self.clock,
                DriverDma::Domain(domain),
                self.pkg,
                "usbkbd",
                (m, irq),
                0,
                &DRIVER_QUOTA,
            );
            close(domain);
            let driver = driver.ok_or(Failure::Start)?;
            seat.keyboard = Some(i);
            seat.dma_key = Some(key);
            return Ok(driver);
        }
        Err(Failure::Missing("нет контроллера NEC xHCI на PCI"))
    }

    /// Тип 18 есть и у мыши. Перебираем транспорты, пока kbd не проверит
    /// карту поддержанных клавиш. Память после неподтверждённого сброса
    /// можно отпустить только по готовности того же устройства.
    fn keyboard(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        if has_arg("aid.kbd=usb") {
            return self.usb_keyboard(seat);
        }
        let mut ids = match seat.keyboard {
            Some(i) if seat.stale != 0 => i..i + 1,
            _ => 0..64,
        };
        let mut found = false;
        while let Some((mmio, irq, _)) = claim_virtio_from(self.devs, VIRTIO_INPUT, &mut ids) {
            found = true;
            if let Some(drv) = start_driver_with(
                self.log,
                self.clock,
                DriverDma::Trusted(self.dma),
                self.pkg,
                "kbd",
                (mmio, irq),
                0,
                &DRIVER_QUOTA,
            ) {
                seat.keyboard = Some(ids.start - 1);
                return Ok(drv);
            }
        }
        Err(if found {
            Failure::Start
        } else {
            Failure::Missing("клавиатуры virtio-input нет")
        })
    }

    /// От init к fbterm уходят только экран, чтение журнала и два канала
    /// (сначала kbd, затем tty). После запуска их перенос запрещён.
    fn screen(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        let r = call1(sys::FB_CLAIM, self.devs);
        if failed_with(r, Error::NotFound) {
            return Err(Failure::Missing("кадрового буфера GOP нет"));
        }
        let fb = new_handle(r);
        if fb == 0 {
            return Err(Failure::Start);
        }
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
                CHILD_LIMIT,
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
            "init: экран и клавиатура — Alt+F1 оболочка, Alt+F2 журнал, Ctrl+Пробел раскладка",
        );
        Ok(driver)
    }

    pub(super) fn terminal_driver(&self, seat: &mut Seat) -> Result<Driver, Failure> {
        let pair = match seat.name {
            "screen" => return self.screen(seat),
            "uart" => {
                claim_uart(self.devs).ok_or(Failure::Missing("UART консоли с прерыванием нет"))?
            }
            _ => claim_virtio(self.devs, VIRTIO_CONSOLE)
                .map(|(m, irq, _)| (m, irq))
                .ok_or(Failure::Missing("virtio-console нет"))?,
        };
        start_driver_with(
            self.log,
            self.clock,
            DriverDma::Trusted(self.dma),
            self.pkg,
            seat.name,
            pair,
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
